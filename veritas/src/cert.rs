use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use borsh::{BorshDeserialize, BorshSerialize};
use risc0_zkvm::Receipt;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use spacedb::subtree::{SubTree, SubtreeIter};
use spacedb::{Hash, NodeHasher, Sha256Hasher};
use spaces_nums::num_id::NumId;
use spaces_nums::{
    ChainProofRequest, Commitment, CommitmentKey, CommitmentTipKey, NumKeyKind, NumOut, NumericKey,
    snumeric::SNumeric,
};
use spaces_protocol::SpaceOut;
use spaces_protocol::bitcoin::ScriptBuf;
use spaces_protocol::hasher::{KeyHasher, OutpointKey};
use spaces_protocol::slabel::SLabel;
use spaces_protocol::sname::{NameLike, SName, Subname};
use std::fmt;
use std::io::{Read, Write};

/// Current certificate version.
pub const CERTIFICATE_VERSION: u8 = 0;

/// Magic bytes identifying a `.spacecert` file.
const CHAIN_MAGIC: &[u8; 4] = b"SCRT";
/// Current chain container version.
const CHAIN_VERSION: u8 = 1;

/// A chain of certificates bundled into a single `.spacecert` file.
///
/// Wire format:
/// ```text
/// [4B magic "SCRT"] [1B version] [1B subject_len][subject bytes]
///   [2B cert_count] [4B len][cert bytes]...
/// ```
///
/// Root certificate comes first, followed by leaves in depth order.
#[derive(Clone)]
pub struct CertificateChain {
    subject: SName,
    certs: Vec<Certificate>,
}

impl CertificateChain {
    pub fn new(subject: SName, certs: Vec<Certificate>) -> Self {
        Self { subject, certs }
    }

    pub fn subject(&self) -> &SName {
        &self.subject
    }

    pub fn certs(&self) -> &[Certificate] {
        &self.certs
    }

    pub fn into_certs(self) -> Vec<Certificate> {
        self.certs
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(CHAIN_MAGIC);
        buf.push(CHAIN_VERSION);
        let subject_bytes = self.subject.to_bytes();
        let subject_len = u8::try_from(subject_bytes.len()).expect("subject length fits in u8");
        buf.push(subject_len);
        buf.extend_from_slice(subject_bytes);
        let count = u16::try_from(self.certs.len()).expect("certificate count fits in u16");
        buf.extend_from_slice(&count.to_le_bytes());
        for cert in &self.certs {
            let cert_bytes = cert.to_bytes();
            let len = cert_bytes.len() as u32;
            buf.extend_from_slice(&len.to_le_bytes());
            buf.extend_from_slice(&cert_bytes);
        }
        buf
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, std::io::Error> {
        use std::io::{Error, ErrorKind};

        if bytes.len() < 7 {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "too short for chain header",
            ));
        }
        if &bytes[0..4] != CHAIN_MAGIC {
            return Err(Error::new(ErrorKind::InvalidData, "invalid magic bytes"));
        }
        let version = bytes[4];
        if version != CHAIN_VERSION {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!("unsupported chain version: {}", version),
            ));
        }
        let subject_len = bytes[5] as usize;
        if 6 + subject_len + 2 > bytes.len() {
            return Err(Error::new(ErrorKind::UnexpectedEof, "truncated subject"));
        }
        let subject = SName::try_from(&bytes[6..6 + subject_len])
            .map_err(|e| Error::new(ErrorKind::InvalidData, format!("invalid subject: {}", e)))?;
        let mut offset = 6 + subject_len;
        let count = u16::from_le_bytes([bytes[offset], bytes[offset + 1]]) as usize;
        offset += 2;
        let mut certs = Vec::with_capacity(count);
        for _ in 0..count {
            if offset + 4 > bytes.len() {
                return Err(Error::new(
                    ErrorKind::UnexpectedEof,
                    "truncated cert length",
                ));
            }
            let len = u32::from_le_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            ]) as usize;
            offset += 4;
            if offset + len > bytes.len() {
                return Err(Error::new(ErrorKind::UnexpectedEof, "truncated cert data"));
            }
            let cert = Certificate::from_slice(&bytes[offset..offset + len])?;
            certs.push(cert);
            offset += len;
        }
        if offset != bytes.len() {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "trailing data after certificate chain",
            ));
        }
        Ok(Self { subject, certs })
    }
}

/// Offline certificate for space keyname ownership.
///
/// Contains data not recoverable from on-chain state:
/// - ZK receipt (root certs, from the operator)
/// - Keyname subtree proofs (from the operator's off-chain tree)
/// - Signatures and identity information
///
/// On-chain proofs (spaces tree, nums tree) are recovered from a
/// spaced client and combined with the certificate during verification.
///
/// Types:
/// - **Root** (`Witness::Root`) — top-level spaces (e.g., `@bitcoin`)
/// - **Leaf** (`Witness::Leaf`) — keynames under a space (e.g., `alice@bitcoin`)
///   - Final: committed to the operator's tree (inclusion proof)
///   - Temporary: authorized by parent signature (exclusion proof)
#[derive(Clone, Serialize, Deserialize)]
pub struct Certificate {
    /// Certificate format version for future compatibility.
    pub version: u8,
    /// The space keyname this certificate attests to.
    pub subject: SName,
    /// The witness proving this certificate's validity.
    pub witness: Witness,
}

/// Witness for a certificate, containing only non-recoverable proof data.
#[derive(Clone, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)] // boxing the Receipt would change the wire format
pub enum Witness {
    /// Root certificate for a top-level space.
    Root {
        /// ZK receipt proving commitment validity. May prove a NEWER commitment
        /// than the certificate's `commitment_root` (recursive coverage).
        receipt: Option<Receipt>,
    },
    /// Leaf certificate for a delegated keyname.
    Leaf {
        /// The genesis script pubkey the keyname was initialized with.
        /// This key may have been rotated on-chain since creation.
        genesis_spk: ScriptBuf,
        /// Keyname subtree proof:
        /// - For final certs (signature is None): inclusion proof
        /// - For temporary certs (signature is Some): exclusion proof
        #[serde(alias = "handles")]
        keynames: KeynameSubtree,
        /// Present for temporary certificates — a schnorr signature from
        /// the parent delegate/owner authorizing this keyname.
        /// None for final certificates (committed to operator's tree).
        signature: Option<Signature>,
    },
}

impl Certificate {
    /// Creates a new certificate with the current version.
    pub fn new(subject: SName, witness: Witness) -> Self {
        Self {
            version: CERTIFICATE_VERSION,
            subject,
            witness,
        }
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, std::io::Error> {
        borsh::from_slice(bytes)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        borsh::to_vec(self).expect("certificate serialization should not fail")
    }

    /// Returns true if this is a leaf certificate.
    pub fn is_leaf(&self) -> bool {
        matches!(self.witness, Witness::Leaf { .. })
    }

    /// Returns true if this is a temporary leaf certificate.
    /// Root certificates are never temporary.
    pub fn is_temporary(&self) -> bool {
        matches!(
            self.witness,
            Witness::Leaf {
                signature: Some(_),
                ..
            }
        )
    }

    /// Returns true if this is a final certificate.
    /// Root certificates are always final. Leaf certificates are final
    /// when committed (no signature).
    pub fn is_final(&self) -> bool {
        match &self.witness {
            Witness::Root { .. } => true,
            Witness::Leaf { signature, .. } => signature.is_none(),
        }
    }

    /// Returns the genesis script pubkey if this is a leaf certificate.
    pub fn genesis_spk(&self) -> Option<&ScriptBuf> {
        match &self.witness {
            Witness::Leaf { genesis_spk, .. } => Some(genesis_spk),
            _ => None,
        }
    }

    /// Returns the NumId derived from the genesis script pubkey if this is a leaf certificate.
    pub fn num_id(&self) -> Option<NumId> {
        self.genesis_spk()
            .map(|spk| NumId::from_spk::<KeyHash>(spk.clone()))
    }
}

pub trait ChainProofRequestUtils {
    fn add(&mut self, cert: &Certificate);
    fn from_certificates<'a>(certs: impl Iterator<Item = &'a Certificate>) -> Self;

    fn add_subtree(&mut self, space: &SLabel, keynames: &KeynameSubtree);

    fn add_space(&mut self, space: SLabel);

    fn add_num_id(&mut self, num_id: NumId);

    fn add_numeric(&mut self, numeric: SNumeric);
}

impl ChainProofRequestUtils for ChainProofRequest {
    /// Add keys needed to verify a certificate.
    fn add(&mut self, cert: &Certificate) {
        let Some(space) = cert.subject.space() else {
            return;
        };

        // Space proof (named spaces go in spaces tree, numeric in nums tree)
        self.add_space(space.clone());

        // Registry key for commitment tip
        let registry_key = CommitmentTipKey::from_slabel::<KeyHash>(&space);
        if !self
            .nums
            .iter()
            .any(|k| matches!(k, NumKeyKind::CommitmentTip(r) if *r == registry_key))
        {
            self.nums.push(NumKeyKind::CommitmentTip(registry_key));
        }

        match &cert.witness {
            Witness::Root { receipt } => {
                // Extract tip root from receipt journal to request its commitment key
                if let Some(receipt) = receipt {
                    if let Ok(zkc) = receipt.journal.decode::<libveritas_zk::guest::Commitment>() {
                        let ck = CommitmentKey::new::<KeyHash>(&space, zkc.final_root);
                        if !self
                            .nums
                            .iter()
                            .any(|k| matches!(k, NumKeyKind::Commitment(c) if *c == ck))
                        {
                            self.nums.push(NumKeyKind::Commitment(ck));
                        }
                    }
                }
            }
            Witness::Leaf {
                genesis_spk,
                keynames,
                ..
            } => {
                // Commitment key for epoch root (only if tree is non-empty)
                if !keynames.0.is_empty() {
                    if let Ok(root) = keynames.compute_root() {
                        let ck = CommitmentKey::new::<KeyHash>(&space, root);
                        if !self
                            .nums
                            .iter()
                            .any(|k| matches!(k, NumKeyKind::Commitment(c) if *c == ck))
                        {
                            self.nums.push(NumKeyKind::Commitment(ck));
                        }
                    }
                }

                // NumId key for key rotation lookup
                let num_id = NumId::from_spk::<KeyHash>(genesis_spk.clone());
                if !self
                    .nums
                    .iter()
                    .any(|k| matches!(k, NumKeyKind::Id(s) if *s == num_id))
                {
                    self.nums.push(NumKeyKind::Id(num_id));
                }
            }
        }
    }

    /// Build from an iterator of certificates.
    fn from_certificates<'a>(certs: impl Iterator<Item = &'a Certificate>) -> Self {
        let mut req = Self {
            spaces: vec![],
            nums: vec![],
        };
        for cert in certs {
            req.add(cert);
        }
        req
    }

    /// Add keys from a keyname subtree for a space.
    ///
    /// Iterates the subtree to extract genesis_spk values and compute num ID keys.
    fn add_subtree(&mut self, space: &SLabel, keynames: &KeynameSubtree) {
        // Space proof (named spaces go in spaces tree, numeric in nums tree)
        self.add_space(space.clone());

        // Registry key for commitment tip
        let registry_key = CommitmentTipKey::from_slabel::<KeyHash>(space);
        if !self
            .nums
            .iter()
            .any(|k| matches!(k, NumKeyKind::CommitmentTip(r) if *r == registry_key))
        {
            self.nums.push(NumKeyKind::CommitmentTip(registry_key));
        }

        if keynames.0.is_empty() {
            return;
        }

        // Commitment key for subtree root
        if let Ok(root) = keynames.compute_root() {
            let ck = CommitmentKey::new::<KeyHash>(space, root);
            if !self
                .nums
                .iter()
                .any(|k| matches!(k, NumKeyKind::Commitment(c) if *c == ck))
            {
                self.nums.push(NumKeyKind::Commitment(ck));
            }
        }

        // NumId keys from all keynames in subtree
        for (_, value) in keynames.0.iter() {
            if let Ok(keyname_out) = KeynameOut::from_slice(value) {
                let num_id = NumId::from_spk::<KeyHash>(keyname_out.spk);
                if !self
                    .nums
                    .iter()
                    .any(|k| matches!(k, NumKeyKind::Id(s) if *s == num_id))
                {
                    self.nums.push(NumKeyKind::Id(num_id));
                }
            }
        }
    }

    fn add_space(&mut self, space: SLabel) {
        if space.is_numeric() {
            let numeric: SNumeric = space.try_into().expect("valid numeric");
            if !self
                .nums
                .iter()
                .any(|k| matches!(k, NumKeyKind::Num(n) if *n == numeric))
            {
                self.nums.push(NumKeyKind::Num(numeric));
            }
            return;
        }

        if !self.spaces.iter().any(|s| s == &space) {
            self.spaces.push(space);
        }
    }

    fn add_num_id(&mut self, num_id: NumId) {
        self.nums.push(NumKeyKind::Id(num_id));
    }

    fn add_numeric(&mut self, numeric: SNumeric) {
        self.nums.push(NumKeyKind::Num(numeric));
    }
}

/// A 64-byte Schnorr signature.
#[derive(Clone, Copy, BorshSerialize, BorshDeserialize)]
pub struct Signature(pub [u8; 64]);

impl Serialize for Signature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for Signature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = <Vec<u8> as Deserialize>::deserialize(deserializer)?;
        if bytes.len() != 64 {
            return Err(serde::de::Error::custom(format!(
                "expected 64 bytes, got {}",
                bytes.len()
            )));
        }
        let mut arr = [0u8; 64];
        arr.copy_from_slice(&bytes);
        Ok(Signature(arr))
    }
}

#[derive(Clone, BorshSerialize, BorshDeserialize)]
pub struct SpacesSubtree(pub SubTree<Sha256Hasher>);
#[derive(Clone, BorshSerialize, BorshDeserialize)]
pub struct NumsSubtree(pub SubTree<Sha256Hasher>);
#[derive(Clone, BorshSerialize, BorshDeserialize)]
pub struct KeynameSubtree(pub SubTree<Sha256Hasher>);

pub enum SpacesValue {
    UTXO(SpaceOut),
    Space(SLabel),
    Unknown(Vec<u8>),
}

pub enum NumsValue {
    UTXO(NumOut),
    CommitmentTip(Hash),
    Commitment(Commitment),
    Unknown(Vec<u8>),
}

/// A keyname entry in the keyname subtree: name + genesis script pubkey.
#[derive(Clone)]
pub struct KeynameOut {
    pub name: SLabel,
    pub spk: ScriptBuf,
}

impl KeynameOut {
    pub fn to_vec(&self) -> Vec<u8> {
        borsh::to_vec(self).expect("keyname out serialization should not fail")
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, std::io::Error> {
        borsh::from_slice(bytes)
    }
}

impl BorshSerialize for KeynameOut {
    fn serialize<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        BorshSerialize::serialize(&self.name, writer)?;
        BorshSerialize::serialize(&self.spk.as_bytes().to_vec(), writer)
    }
}

impl BorshDeserialize for KeynameOut {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        let name = SLabel::deserialize_reader(reader)?;
        let spk_bytes: Vec<u8> = Vec::deserialize_reader(reader)?;
        Ok(KeynameOut {
            name,
            spk: ScriptBuf::from_bytes(spk_bytes),
        })
    }
}

impl KeynameSubtree {
    pub fn empty() -> Self {
        Self(SubTree::empty())
    }

    pub fn merge(self, other: Self) -> Result<Self, spacedb::Error> {
        let subtree = self.0.merge(other.0.clone())?;
        Ok(Self(subtree))
    }

    pub fn compute_root(&self) -> Result<Hash, SubtreeError> {
        Ok(self.0.compute_root()?)
    }

    pub fn inner(&mut self) -> &mut SubTree<Sha256Hasher> {
        &mut self.0
    }

    /// Whether the subtree provably contains a keyname with this name,
    /// regardless of which genesis script pubkey it is bound to.
    /// Use this for exclusion proofs — a name bound to a different key
    /// is still taken.
    pub fn contains_name(&self, label: &Subname) -> Result<bool, SubtreeError> {
        let key = Sha256Hasher::hash(label.as_slabel().as_ref());
        Ok(self.0.contains(&key)?)
    }

    pub fn contains_subspace(
        &self,
        label: &Subname,
        genesis_spk: &ScriptBuf,
    ) -> Result<bool, SubtreeError> {
        let key = Sha256Hasher::hash(label.as_slabel().as_ref());

        if !self.0.contains(&key)? {
            return Ok(false);
        }

        let matches = self.0.iter().any(|(k, v)| {
            *k == key
                && KeynameOut::from_slice(v)
                    .is_ok_and(|h| h.spk.as_bytes() == genesis_spk.as_bytes())
        });
        Ok(matches)
    }
}

pub struct KeyHash;

impl KeyHasher for KeyHash {
    fn hash(data: &[u8]) -> spaces_protocol::hasher::Hash {
        Sha256Hasher::hash(data)
    }
}

impl SpacesSubtree {
    pub fn empty() -> Self {
        Self(SubTree::empty())
    }

    pub fn merge(self, other: Self) -> Result<Self, spacedb::Error> {
        let subtree = self.0.merge(other.0.clone())?;
        Ok(Self(subtree))
    }

    pub fn iter(&self) -> SpacesIter<'_> {
        SpacesIter {
            inner: self.0.iter(),
        }
    }

    pub fn inner(&mut self) -> &mut SubTree<Sha256Hasher> {
        &mut self.0
    }

    pub fn compute_root(&self) -> Result<Hash, SubtreeError> {
        Ok(self.0.compute_root()?)
    }

    /// Retrieves a UTXO leaf within the subtree specified the outpoint hash
    pub fn get_utxo(&self, utxo_key: &Hash) -> Option<SpaceOut> {
        let (_, value) = self.0.iter().find(|(k, _)| *k == utxo_key)?;
        let utxo: SpaceOut = borsh::from_slice(value).ok()?;
        Some(utxo)
    }

    /// Retrieves a UTXO leaf containing the specified space
    pub fn find_space(&self, space: &SLabel) -> Option<SpaceOut> {
        for (_, v) in self.iter() {
            match v {
                SpacesValue::UTXO(utxo) => {
                    if utxo
                        .space
                        .as_ref()
                        .is_some_and(|s| s.name.as_ref() == space.as_ref())
                    {
                        return Some(utxo);
                    }
                }
                _ => continue,
            }
        }
        None
    }
}

impl NumsSubtree {
    pub fn empty() -> Self {
        Self(SubTree::empty())
    }

    pub fn merge(self, other: Self) -> Result<Self, spacedb::Error> {
        let subtree = self.0.merge(other.0.clone())?;
        Ok(Self(subtree))
    }

    pub fn iter(&self) -> NumsIter<'_> {
        NumsIter {
            inner: self.0.iter(),
        }
    }

    pub fn inner(&mut self) -> &mut SubTree<Sha256Hasher> {
        &mut self.0
    }

    pub fn compute_root(&self) -> Result<Hash, SubtreeError> {
        Ok(self.0.compute_root()?)
    }

    pub fn has_commitments(&self, space: &SLabel) -> Result<bool, SubtreeError> {
        let key: Hash = CommitmentTipKey::from_slabel::<KeyHash>(space).into();
        Ok(self.0.contains(&key)?)
    }

    pub fn get_latest_commitment_root(&self, space: &SLabel) -> Result<Option<Hash>, SubtreeError> {
        let key: Hash = CommitmentTipKey::from_slabel::<KeyHash>(space).into();

        // Find the commitment tip entry
        for (k, value) in self.iter() {
            if k == key {
                if let NumsValue::CommitmentTip(tip_root) = value {
                    return Ok(Some(tip_root));
                }
            }
        }
        // Tip not found in proof - check if it provably doesn't exist
        if self.0.contains(&key)? {
            // Key exists but we didn't find it in iteration - incomplete proof
            Err(SubtreeError::IncompleteProof {
                reason: "commitment tip key present but value missing".to_string(),
            })
        } else {
            // No commitments exist for this space
            Ok(None)
        }
    }

    /// Checks if the given state_root is the latest commitment for the space.
    ///
    /// Returns:
    /// - `Ok(true)` if the commitment tip for this space matches state_root
    /// - `Ok(false)` if the commitment tip exists but doesn't match
    /// - `Err` if the tip cannot be proven
    pub fn is_latest_commitment(
        &self,
        space: &SLabel,
        state_root: Hash,
    ) -> Result<bool, SubtreeError> {
        let key: Hash = CommitmentTipKey::from_slabel::<KeyHash>(space).into();

        // Find the commitment tip entry
        for (k, value) in self.iter() {
            if k == key {
                if let NumsValue::CommitmentTip(tip_root) = value {
                    return Ok(tip_root == state_root);
                }
            }
        }

        // Tip not found in proof - check if it provably doesn't exist
        if self.0.contains(&key)? {
            // Key exists but we didn't find it in iteration - incomplete proof
            Err(SubtreeError::IncompleteProof {
                reason: "commitment tip key present but value missing".to_string(),
            })
        } else {
            // No commitments exist for this space
            Err(SubtreeError::KeyNotProvable { key })
        }
    }

    /// Finds a NumOut by its numeric.
    ///
    /// Returns:
    /// - `Ok(Some(numout))` if found
    /// - `Ok(None)` if provably not in tree
    /// - `Err` if proof is malformed or incomplete
    pub fn find_numeric(&self, numeric: &SNumeric) -> Result<Option<NumOut>, SubtreeError> {
        // Search for UTXO containing this numeric. We iterate rather than doing a direct
        // key lookup to avoid requiring an additional num->outpoint leaf in the proof.
        for (_, value) in self.iter() {
            if let NumsValue::UTXO(numout) = value {
                if &numout.num.name == numeric {
                    return Ok(Some(numout));
                }
            }
        }

        let numeric: Hash = NumericKey::from_numeric::<KeyHash>(numeric).into();

        // Not found in UTXOs - verify the num provably doesn't exist.
        // If contains() returns true, the proof is incomplete (has key but missing UTXO).
        if self.0.contains(&numeric)? {
            return Err(SubtreeError::IncompleteProof {
                reason: "numeric key present but UTXO leaf missing".to_string(),
            });
        }

        Ok(None)
    }

    /// Finds a NumOut by its genesis SPK.
    ///
    /// Returns:
    /// - `Ok(Some(numout))` if found
    /// - `Ok(None)` if provably not in tree
    /// - `Err` if proof is malformed or incomplete
    pub fn find_num(&self, genesis_spk: &ScriptBuf) -> Result<Option<NumOut>, SubtreeError> {
        let num_id = NumId::from_spk::<KeyHash>(genesis_spk.clone());

        // Search for UTXO containing this num ID. We iterate rather than doing a direct
        // key lookup to avoid requiring an additional num->outpoint leaf in the proof.
        for (_, value) in self.iter() {
            if let NumsValue::UTXO(numout) = value {
                if numout.num.id == num_id {
                    return Ok(Some(numout));
                }
            }
        }

        // Not found in UTXOs - verify the num ID provably doesn't exist.
        // If contains() returns true, the proof is incomplete (has key but missing UTXO).
        if self.0.contains(&num_id.to_bytes())? {
            return Err(SubtreeError::IncompleteProof {
                reason: "num ID key present but UTXO leaf missing".to_string(),
            });
        }

        Ok(None)
    }

    pub fn find_commitment(
        &self,
        space: &SLabel,
        commitment_root: Hash,
    ) -> Result<Option<Commitment>, SubtreeError> {
        let ck = CommitmentKey::new::<KeyHash>(space, commitment_root);
        let key: Hash = ck.into();

        // We use contains to error if the key doesn't provably exist/or doesn't exist.
        if !self.0.contains(&key)? {
            return Ok(None);
        }
        let (_, data) = self
            .0
            .iter()
            .find(|(k, _)| **k == key)
            .expect("commitment must be found after checking with contains");

        let v: Commitment = borsh::from_slice(data).map_err(|e| SubtreeError::DecodeFailed {
            reason: e.to_string(),
        })?;
        Ok(Some(v))
    }

    /// Whether the subtree provably contains a num ID.
    pub fn contains_num_id(&self, num_id: &NumId) -> Result<bool, SubtreeError> {
        Ok(self.0.contains(&num_id.to_bytes())?)
    }
}

pub struct SpacesIter<'a> {
    inner: SubtreeIter<'a>,
}

pub struct NumsIter<'a> {
    inner: SubtreeIter<'a>,
}

impl Iterator for NumsIter<'_> {
    type Item = (Hash, NumsValue);

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|(k, v)| {
            // Nums proof: Try to decode value as different Nums types

            // Try NumOutpointKey → NumOut
            if let Ok(numout) = borsh::from_slice::<NumOut>(v.as_slice()) {
                return (*k, NumsValue::UTXO(numout));
            }

            // Try CommitmentKey → Commitment
            if let Ok(c) = borsh::from_slice::<Commitment>(v.as_slice()) {
                return (*k, NumsValue::Commitment(c));
            }

            // Try CommitmentTipKey → Hash (root)
            if v.len() == 32 {
                if let Ok(root) = borsh::from_slice::<Hash>(v.as_slice()) {
                    return (*k, NumsValue::CommitmentTip(root));
                }
            }

            (*k, NumsValue::Unknown(v.clone()))
        })
    }
}

impl Iterator for SpacesIter<'_> {
    type Item = (Hash, SpacesValue);

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|(k, v)| {
            // Spaces proof: OutpointKey → SpaceOut, SpaceKey → OutPoint
            if OutpointKey::is_valid(k) {
                let result = borsh::from_slice::<SpaceOut>(v.as_slice())
                    .ok()
                    .map(SpacesValue::UTXO);
                return (*k, result.unwrap_or(SpacesValue::Unknown(v.clone())));
            }
            (*k, SpacesValue::Unknown(v.clone()))
        })
    }
}

// Serde implementations for subtree types (uses SubTreeEncoder for wire format)

impl Serialize for SpacesSubtree {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_subtree(&self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for SpacesSubtree {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(SpacesSubtree(deserialize_subtree(deserializer)?))
    }
}

impl Serialize for NumsSubtree {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_subtree(&self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for NumsSubtree {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(NumsSubtree(deserialize_subtree(deserializer)?))
    }
}

impl Serialize for KeynameSubtree {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize_subtree(&self.0, serializer)
    }
}

impl<'de> Deserialize<'de> for KeynameSubtree {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(KeynameSubtree(deserialize_subtree(deserializer)?))
    }
}

fn serialize_subtree<S: Serializer>(
    subtree: &SubTree<Sha256Hasher>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::Error;
    let buf = subtree
        .to_vec()
        .map_err(|e| S::Error::custom(format!("SubTree encode error: {}", e)))?;

    if serializer.is_human_readable() {
        let encoded = BASE64.encode(&buf);
        serializer.serialize_str(&encoded)
    } else {
        serializer.serialize_bytes(&buf)
    }
}

fn deserialize_subtree<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<SubTree<Sha256Hasher>, D::Error> {
    use serde::de::Error;

    let buf = if deserializer.is_human_readable() {
        let encoded = <String as Deserialize>::deserialize(deserializer)?;
        BASE64
            .decode(&encoded)
            .map_err(|e| D::Error::custom(format!("base64 decode error: {}", e)))?
    } else {
        <Vec<u8> as Deserialize>::deserialize(deserializer)?
    };

    SubTree::from_slice(&buf).map_err(|e| D::Error::custom(format!("SubTreeEncoder error: {}", e)))
}

// Manual Borsh implementations for Certificate and CertificateWitness
// (ScriptBuf doesn't implement Borsh, so we serialize it as bytes)

impl BorshSerialize for Certificate {
    fn serialize<W: Write>(&self, writer: &mut W) -> std::io::Result<()> {
        BorshSerialize::serialize(&self.version, writer)?;
        BorshSerialize::serialize(&self.subject, writer)?;
        BorshSerialize::serialize(&self.witness, writer)
    }
}

impl BorshDeserialize for Certificate {
    fn deserialize_reader<R: Read>(reader: &mut R) -> std::io::Result<Self> {
        let version = u8::deserialize_reader(reader)?;
        let subject = SName::deserialize_reader(reader)?;
        let witness = Witness::deserialize_reader(reader)?;
        Ok(Certificate {
            version,
            subject,
            witness,
        })
    }
}

impl BorshSerialize for Witness {
    fn serialize<W: Write>(&self, writer: &mut W) -> std::io::Result<()> {
        match self {
            Witness::Root { receipt } => {
                BorshSerialize::serialize(&0u8, writer)?;
                BorshSerialize::serialize(receipt, writer)
            }
            Witness::Leaf {
                genesis_spk,
                keynames,
                signature,
            } => {
                BorshSerialize::serialize(&1u8, writer)?;
                BorshSerialize::serialize(&genesis_spk.as_bytes().to_vec(), writer)?;
                BorshSerialize::serialize(keynames, writer)?;
                BorshSerialize::serialize(signature, writer)
            }
        }
    }
}

impl BorshDeserialize for Witness {
    fn deserialize_reader<R: Read>(reader: &mut R) -> std::io::Result<Self> {
        let variant = u8::deserialize_reader(reader)?;
        match variant {
            0 => {
                let receipt = Option::<Receipt>::deserialize_reader(reader)?;
                Ok(Witness::Root { receipt })
            }
            1 => {
                let spk_bytes: Vec<u8> = Vec::deserialize_reader(reader)?;
                let genesis_spk = ScriptBuf::from_bytes(spk_bytes);
                let keynames = KeynameSubtree::deserialize_reader(reader)?;
                let signature = Option::<Signature>::deserialize_reader(reader)?;
                Ok(Witness::Leaf {
                    genesis_spk,
                    keynames,
                    signature,
                })
            }
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid CertificateWitness variant: {}", variant),
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub enum SubtreeError {
    /// Proof is malformed, cannot compute root or verify inclusion
    MalformedProof { reason: String },
    /// Key is not provably included or excluded in the subtree
    KeyNotProvable { key: Hash },
    /// Failed to decode value from subtree
    DecodeFailed { reason: String },
    /// Proof is missing required data
    IncompleteProof { reason: String },
}

impl fmt::Display for SubtreeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedProof { reason } => write!(f, "malformed proof: {}", reason),
            Self::KeyNotProvable { key } => {
                write!(f, "key {} not provable in subtree", hex::encode(key))
            }
            Self::DecodeFailed { reason } => write!(f, "decode failed: {}", reason),
            Self::IncompleteProof { reason } => write!(f, "incomplete proof: {}", reason),
        }
    }
}

impl std::error::Error for SubtreeError {}

impl From<spacedb::Error> for SubtreeError {
    fn from(e: spacedb::Error) -> Self {
        SubtreeError::MalformedProof {
            reason: e.to_string(),
        }
    }
}
