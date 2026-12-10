use crate::cert::{Certificate, KeynameSubtree, NumsSubtree, Signature, SpacesSubtree, Witness};
use crate::{MessageError, Zone};
use borsh::{BorshDeserialize, BorshSerialize};
use risc0_zkvm::Receipt;
use serde::{Deserialize, Serialize};
use sip7::{Record, RecordSet};
use spaces_protocol::bitcoin::{ScriptBuf, secp256k1};
use spaces_protocol::constants::ChainAnchor;
use spaces_protocol::slabel::SLabel;
use spaces_protocol::sname::{NameLike, SName, Subname};
use std::collections::HashMap;
use std::io::{Read, Write};

/// Context for a verification query.
///
/// Contains the keynames to verify and any zones the caller knows about.
/// Zones are used for parent lookups and `is_better_than` comparison.
pub struct QueryContext {
    /// Keynames to verify. Empty = verify all keynames in the message.
    pub requests: Vec<SName>,
    /// Known zones - parents, leaves, any zones the caller has.
    pub zones: Vec<Zone>,
}

impl Default for QueryContext {
    fn default() -> Self {
        Self::new()
    }
}

impl QueryContext {
    /// Create an empty context (verify all, no prior zones).
    pub fn new() -> Self {
        Self {
            requests: vec![],
            zones: vec![],
        }
    }

    /// Create a context from known zones (verify all).
    pub fn from_zones(zones: Vec<Zone>) -> Self {
        Self {
            requests: vec![],
            zones,
        }
    }

    /// Add a keyname to the request list.
    pub fn add_request(&mut self, keyname: SName) {
        if !self.requests.iter().any(|h| h == &keyname) {
            self.requests.push(keyname);
        }
    }

    /// Add a zone to the context. Replaces if keyname already exists.
    pub fn add_zone(&mut self, zone: Zone) {
        if let Some(existing) = self
            .zones
            .iter_mut()
            .find(|z| z.canonical == zone.canonical)
        {
            *existing = zone;
        } else {
            self.zones.push(zone);
        }
    }

    /// Check if a keyname is requested (empty requests = want all).
    pub fn wants(&self, keyname: &SName) -> bool {
        self.requests.is_empty() || self.requests.iter().any(|h| h == keyname)
    }

    /// Get a zone by canonical keyname.
    pub fn get_zone(&self, keyname: &SName) -> Option<&Zone> {
        self.zones.iter().find(|z| &z.canonical == keyname)
    }

    /// Get the parent (root) zone for a space.
    ///
    /// For `alice@bitcoin`, this finds the `@bitcoin` zone.
    pub fn get_parent_zone(&self, space: &SLabel) -> Option<&Zone> {
        self.zones
            .iter()
            .find(|z| z.canonical.is_single_label() && z.canonical.space().as_ref() == Some(space))
    }
}

/// A certificate message for verifying space ownership and keyname bindings.
///
/// Contains a chain anchor, shared on-chain proofs, and per-space data.
/// Multiple spaces can share the same chain proofs for efficient batching.
#[derive(Clone)]
pub struct Message {
    /// Shared on-chain merkle proofs anchored to a specific block.
    pub chain: ChainProof,
    /// Per-space records. Uniqueness enforced during verification.
    pub spaces: Vec<Bundle>,
}

impl Message {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, std::io::Error> {
        borsh::from_slice(bytes)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        borsh::to_vec(self).expect("message serialization should not fail")
    }

    pub fn set_delegate_records(&mut self, canonical: &SName, data: sip7::RecordSet) {
        self.set_records_inner(canonical, data, true)
    }

    pub fn set_records(&mut self, canonical: &SName, data: sip7::RecordSet) {
        self.set_records_inner(canonical, data, false)
    }

    fn set_records_inner(&mut self, canonical: &SName, data: sip7::RecordSet, delegate: bool) {
        let (space, subspace) = match canonical.label_count() {
            1 => (canonical.space().unwrap(), None),
            2 => (
                canonical.space().unwrap(),
                Some(canonical.subspace().unwrap()),
            ),
            _ => return,
        };

        let Some(bundle) = self.spaces.iter_mut().find(|b| b.subject == space) else {
            return;
        };

        match subspace {
            None => match delegate {
                true => bundle.delegate_records = Some(data),
                false => bundle.records = Some(data),
            },
            Some(name) => {
                if let Some(keyname) = bundle
                    .epochs
                    .iter_mut()
                    .flat_map(|e| e.keynames.iter_mut())
                    .find(|h| h.name == name)
                {
                    keyname.records = Some(data);
                }
            }
        }
    }

    pub fn try_from_certificates(
        chain: ChainProof,
        certs: Vec<Certificate>,
    ) -> Result<Self, MessageError> {
        let mut msg = Self {
            chain,
            spaces: vec![],
        };

        let mut bundles: HashMap<SLabel, Bundle> = HashMap::new();
        let mut root_certs = vec![];
        let mut leaf_certs = vec![];

        for cert in certs {
            match cert.subject.label_count() {
                1 => root_certs.push(cert),
                2 => leaf_certs.push(cert),
                _ => continue,
            }
        }
        for root in root_certs {
            let label = root.subject.space().unwrap();
            bundles.insert(
                label.clone(),
                Bundle {
                    subject: label,
                    receipt: match root.witness {
                        Witness::Root { receipt } => receipt,
                        _ => continue,
                    },
                    epochs: vec![],
                    records: None,
                    delegate_records: None,
                },
            );
        }
        for leaf in leaf_certs {
            let root = leaf.subject.space().unwrap();
            let (genesis_spk, keynames, signature) = match leaf.witness {
                Witness::Root { .. } => continue,
                Witness::Leaf {
                    genesis_spk,
                    keynames,
                    signature,
                } => (genesis_spk, keynames, signature),
            };
            let Some(bundle) = bundles.get_mut(&root) else {
                continue;
            };
            let epoch_root = keynames.compute_root().expect("todo bubble error");
            match bundle
                .epochs
                .iter_mut()
                .find(|e| e.tree.compute_root().unwrap() == epoch_root)
            {
                Some(e) => {
                    let subtree = std::mem::replace(&mut e.tree, KeynameSubtree::empty());
                    e.tree = subtree.merge(keynames).expect("todo bubble error");
                    e.keynames.push(Keyname {
                        name: leaf.subject.subspace().unwrap(),
                        genesis_spk,
                        records: None,
                        signature,
                    });
                }
                None => bundle.epochs.push(Epoch {
                    tree: keynames,
                    keynames: vec![Keyname {
                        name: leaf.subject.subspace().unwrap(),
                        genesis_spk,
                        records: None,
                        signature,
                    }],
                }),
            };
        }
        msg.spaces = bundles.into_values().collect();
        Ok(msg)
    }
}

/// On-chain merkle proofs anchored to a specific block.
#[derive(Clone)]
pub struct ChainProof {
    /// The block anchor these proofs are valid for.
    pub anchor: ChainAnchor,
    /// Proof from the spaces tree (space existence, ownership).
    pub spaces: SpacesSubtree,
    /// Proof from the nums tree (nums, delegation, commitments, key rotation).
    pub nums: NumsSubtree,
}

/// Per-space data: ZK receipt, signed records, and keyname epochs.
#[derive(Clone)]
pub struct Bundle {
    /// Space subject (e.g., `@bitcoin`, `#222-2-2`).
    pub subject: SLabel,
    /// ZK receipt for the tip epoch. May be None only for a first commitment
    /// (no prior state to prove a transition from) or when the verifier's
    /// context already holds a zone whose receipt was verified for this or a
    /// newer commitment. On-chain finality does NOT remove the need for it.
    pub receipt: Option<Receipt>,
    /// Owner-signed records (RecordSet with embedded Sig record).
    pub records: Option<sip7::RecordSet>,
    /// Delegate-signed records (RecordSet with embedded Sig record).
    pub delegate_records: Option<sip7::RecordSet>,
    /// Keyname epochs, each corresponding to a committed state root.
    pub epochs: Vec<Epoch>,
}

impl Bundle {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, std::io::Error> {
        borsh::from_slice(bytes)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        borsh::to_vec(self).expect("bundle serialization should not fail")
    }
}

/// Keyname tree snapshot at a specific commitment.
#[derive(Clone)]
pub struct Epoch {
    /// Merkle proof for keynames (inclusion or exclusion).
    pub tree: KeynameSubtree,
    pub keynames: Vec<Keyname>,
}

/// A keyname being proven within an epoch.
#[derive(Clone, Serialize, Deserialize)]
pub struct Keyname {
    /// Subname (e.g., "alice" for "alice@bitcoin").
    pub name: Subname,
    /// Genesis script pubkey.
    pub genesis_spk: ScriptBuf,
    /// Owner-signed records (RecordSet with embedded Sig record).
    pub records: Option<sip7::RecordSet>,
    /// Delegate signature for temporary certificates (None for final).
    pub signature: Option<Signature>,
}

impl Keyname {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, std::io::Error> {
        borsh::from_slice(bytes)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        borsh::to_vec(self).expect("keyname serialization should not fail")
    }
}

/// Verify the Sig record in a RecordSet against a script pubkey.
/// Checks that the canonical name matches and the schnorr signature is valid.
pub fn verify_records(
    records: &sip7::RecordSet,
    script_pubkey: &ScriptBuf,
    expected_canonical: &SName,
) -> Result<(), crate::SignatureError> {
    let signable = records.signable();
    let sig_data = signable
        .sig
        .ok_or(crate::SignatureError::InvalidSignature)?;

    use secp256k1::XOnlyPublicKey;

    if &sig_data.canonical != expected_canonical {
        return Err(crate::SignatureError::SignerMismatch);
    }

    if !script_pubkey.is_p2tr() {
        return Err(crate::SignatureError::InvalidPublicKey);
    }
    let pubkey = XOnlyPublicKey::from_slice(&script_pubkey.as_bytes()[2..])
        .map_err(|_| crate::SignatureError::InvalidPublicKey)?;
    let msg = crate::hash_signable_message(signable.bytes);
    let sig = secp256k1::schnorr::Signature::from_slice(&sig_data.sig)
        .map_err(|_| crate::SignatureError::InvalidSignature)?;
    crate::secp256k1_verify_ctx()
        .verify_schnorr(&sig, &msg, &pubkey)
        .map_err(|_| crate::SignatureError::VerificationFailed)
}

/// An unsigned record set pending signature.
pub struct UnsignedRecordSet {
    /// Original keyname (e.g., `example.alice@bitcoin`).
    pub keyname: SName,
    /// Canonical/flattened name (e.g., `example#800-12-12`).
    pub canonical: SName,
    /// Sig record flags (e.g., `SIG_PRIMARY_ZONE`).
    pub flags: u8,
    /// The unsigned records.
    pub records: RecordSet,
    /// Whether these are delegate records.
    pub delegate: bool,
}

impl UnsignedRecordSet {
    /// The signable bytes — records + Sig header (without sig data).
    pub fn signable_bytes(&self) -> Vec<u8> {
        let mut buf = self.records.signable().bytes.to_vec();
        // Append a Sig record with a dummy 64-byte sig so the compact_size
        // matches what a real signature would produce, then take signable()
        // to strip the sig bytes, leaving only the header.
        let dummy = Record::sig(
            self.canonical.clone(),
            self.keyname.clone(),
            vec![0u8; 64],
            self.flags,
        )
        .pack()
        .expect("valid sig");
        buf.extend(&dummy);
        let full = RecordSet::new(buf);
        full.signable().bytes.to_vec()
    }

    /// The 32-byte signing hash.
    pub fn signing_id(&self) -> [u8; 32] {
        let msg = crate::hash_signable_message(&self.signable_bytes());
        *msg.as_ref()
    }

    /// Pack the Sig record with the given signature. Returns signed RecordSet.
    pub fn pack_sig(&self, signature: Vec<u8>) -> RecordSet {
        let mut buf = self.records.signable().bytes.to_vec();
        let r = Record::sig(
            self.canonical.clone(),
            self.keyname.clone(),
            signature,
            self.flags,
        )
        .pack()
        .expect("valid sig");
        buf.extend(r);
        RecordSet::new(buf)
    }
}

// Borsh implementations
impl BorshSerialize for Message {
    fn serialize<W: Write>(&self, writer: &mut W) -> std::io::Result<()> {
        BorshSerialize::serialize(&self.chain, writer)?;
        BorshSerialize::serialize(&self.spaces, writer)
    }
}

impl BorshDeserialize for Message {
    fn deserialize_reader<R: Read>(reader: &mut R) -> std::io::Result<Self> {
        let chain = ChainProof::deserialize_reader(reader)?;
        let spaces = Vec::<Bundle>::deserialize_reader(reader)?;
        Ok(Message { chain, spaces })
    }
}

impl ChainProof {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, std::io::Error> {
        borsh::from_slice(bytes)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        borsh::to_vec(self).expect("chain proof serialization should not fail")
    }
}

impl BorshSerialize for ChainProof {
    fn serialize<W: Write>(&self, writer: &mut W) -> std::io::Result<()> {
        BorshSerialize::serialize(&self.anchor, writer)?;
        BorshSerialize::serialize(&self.spaces, writer)?;
        BorshSerialize::serialize(&self.nums, writer)
    }
}

impl BorshDeserialize for ChainProof {
    fn deserialize_reader<R: Read>(reader: &mut R) -> std::io::Result<Self> {
        let anchor = ChainAnchor::deserialize_reader(reader)?;
        let spaces = SpacesSubtree::deserialize_reader(reader)?;
        let nums = NumsSubtree::deserialize_reader(reader)?;
        Ok(ChainProof {
            anchor,
            spaces,
            nums,
        })
    }
}

impl BorshSerialize for Bundle {
    fn serialize<W: Write>(&self, writer: &mut W) -> std::io::Result<()> {
        BorshSerialize::serialize(&self.subject, writer)?;
        BorshSerialize::serialize(&self.receipt, writer)?;
        BorshSerialize::serialize(&self.epochs, writer)?;
        let records_bytes: Option<Vec<u8>> = self.records.as_ref().map(|d| d.as_slice().to_vec());
        BorshSerialize::serialize(&records_bytes, writer)?;
        let delegate_bytes: Option<Vec<u8>> = self
            .delegate_records
            .as_ref()
            .map(|d| d.as_slice().to_vec());
        BorshSerialize::serialize(&delegate_bytes, writer)
    }
}

impl BorshDeserialize for Bundle {
    fn deserialize_reader<R: Read>(reader: &mut R) -> std::io::Result<Self> {
        let space = SLabel::deserialize_reader(reader)?;
        let receipt = Option::<Receipt>::deserialize_reader(reader)?;
        let epochs = Vec::<Epoch>::deserialize_reader(reader)?;
        let records_bytes: Option<Vec<u8>> = Option::<Vec<u8>>::deserialize_reader(reader)?;
        let delegate_bytes: Option<Vec<u8>> = Option::<Vec<u8>>::deserialize_reader(reader)?;
        Ok(Bundle {
            subject: space,
            receipt,
            epochs,
            records: records_bytes.map(sip7::RecordSet::new),
            delegate_records: delegate_bytes.map(sip7::RecordSet::new),
        })
    }
}

impl BorshSerialize for Epoch {
    fn serialize<W: Write>(&self, writer: &mut W) -> std::io::Result<()> {
        BorshSerialize::serialize(&self.tree, writer)?;
        BorshSerialize::serialize(&self.keynames, writer)
    }
}

impl BorshDeserialize for Epoch {
    fn deserialize_reader<R: Read>(reader: &mut R) -> std::io::Result<Self> {
        let tree = KeynameSubtree::deserialize_reader(reader)?;
        let keynames = Vec::<Keyname>::deserialize_reader(reader)?;
        Ok(Epoch { tree, keynames })
    }
}

impl BorshSerialize for Keyname {
    fn serialize<W: Write>(&self, writer: &mut W) -> std::io::Result<()> {
        BorshSerialize::serialize(&self.name, writer)?;
        BorshSerialize::serialize(&self.genesis_spk.as_bytes().to_vec(), writer)?;
        let records_bytes: Option<Vec<u8>> = self.records.as_ref().map(|d| d.as_slice().to_vec());
        BorshSerialize::serialize(&records_bytes, writer)?;
        BorshSerialize::serialize(&self.signature, writer)
    }
}

impl BorshDeserialize for Keyname {
    fn deserialize_reader<R: Read>(reader: &mut R) -> std::io::Result<Self> {
        let name = Subname::deserialize_reader(reader)?;
        let spk_bytes: Vec<u8> = Vec::deserialize_reader(reader)?;
        let genesis_spk = ScriptBuf::from_bytes(spk_bytes);
        let records_bytes: Option<Vec<u8>> = Option::<Vec<u8>>::deserialize_reader(reader)?;
        let signature = Option::<Signature>::deserialize_reader(reader)?;
        Ok(Keyname {
            name,
            genesis_spk,
            records: records_bytes.map(sip7::RecordSet::new),
            signature,
        })
    }
}
