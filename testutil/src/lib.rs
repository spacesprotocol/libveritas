//! Test utilities for libveritas.
//!
//! Provides simulated chain state and keyname trees for testing certificate
//! verification without a real blockchain.

pub mod fixture;

use bitcoin::hashes::Hash as BitcoinHash;
use bitcoin::key::Keypair;
use bitcoin::key::rand::Rng;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::secp256k1::rand::{self, SeedableRng};
use bitcoin::{BlockHash, OutPoint, ScriptBuf, Txid};
use borsh::{BorshDeserialize, BorshSerialize};
use libveritas::cert::{
    KeyHash, KeynameOut, KeynameSubtree, NumsSubtree, Signature, SpacesSubtree,
};
use libveritas::msg::{self, ChainProof, Message};
use libveritas::{ProvableOption, SovereigntyState, Veritas, Zone, hash_signable_message};
use risc0_zkvm::{FakeReceipt, InnerReceipt, Receipt, ReceiptClaim};
use spacedb::Sha256Hasher;
use spacedb::subtree::{ProofType, SubTree, ValueOrHash};
use spaces_nums::num_id::NumId;
use spaces_nums::snumeric::SNumeric;
use spaces_nums::{
    CommitmentKey, CommitmentTipKey, DelegatorKey, FullNumOut, Num, NumOut, NumOutpointKey,
    RootAnchor, rolling_hash,
};
use spaces_protocol::constants::ChainAnchor;
use spaces_protocol::hasher::{KeyHasher, OutpointKey, SpaceKey};
use spaces_protocol::slabel::SLabel;
use spaces_protocol::sname::{SName, Subname};
use spaces_protocol::{Covenant, FullSpaceOut, Space, SpaceOut};
use std::collections::HashMap;
use std::str::FromStr;
// ─────────────────────────────────────────────────────────────────────────────
// Helper functions
// ─────────────────────────────────────────────────────────────────────────────

pub fn sname(s: &str) -> SName {
    SName::from_str(s).unwrap()
}

pub fn sign_mesage(signable: &[u8], keypair: &Keypair) -> Signature {
    let msg = hash_signable_message(signable);
    let secp = Secp256k1::new();
    let sig = secp.sign_schnorr_no_aux_rand(&msg, keypair);
    Signature(sig.serialize())
}

pub fn slabel(s: &str) -> SLabel {
    SLabel::from_str(s).unwrap()
}

pub fn label(s: &str) -> Subname {
    Subname::from_str(s).unwrap()
}

pub fn sign_zone(zone: &Zone, keypair: &Keypair) -> Signature {
    sign_mesage(&zone.signing_bytes(), keypair)
}

pub fn gen_p2tr_spk() -> (ScriptBuf, Keypair) {
    use bitcoin::opcodes::all::OP_PUSHNUM_1;
    use bitcoin::script::Builder;

    let mut rng = rng();
    let secp = Secp256k1::new();
    let (secret_key, public_key) = secp.generate_keypair(&mut rng);
    let keypair = Keypair::from_secret_key(&secp, &secret_key);
    let (xonly, _parity) = public_key.x_only_public_key();

    let script = Builder::new()
        .push_opcode(OP_PUSHNUM_1)
        .push_slice(xonly.serialize())
        .into_script();

    (script, keypair)
}

// ─────────────────────────────────────────────────────────────────────────────
// Borsh helper for OutPoint
// ─────────────────────────────────────────────────────────────────────────────

#[derive(BorshSerialize, BorshDeserialize)]
pub struct EncodableOutpoint(
    #[borsh(
        serialize_with = "borsh_utils::serialize_outpoint",
        deserialize_with = "borsh_utils::deserialize_outpoint"
    )]
    pub OutPoint,
);

// ─────────────────────────────────────────────────────────────────────────────
// Test primitives
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Clone)]
pub struct TestSpace {
    pub fso: FullSpaceOut,
    pub keypair: Keypair,
}

#[derive(Clone)]
pub struct TestNum {
    pub fso: FullNumOut,
    pub keypair: Keypair,
}

#[derive(Clone)]
pub struct TestDelegatedSpace {
    pub space: TestSpace,
    pub ptr: TestNum,
}

#[derive(Clone)]
pub struct TestKeyname {
    pub name: Subname,
    pub genesis_spk: ScriptBuf,
    pub keypair: Keypair,
    pub records: Option<sip7::RecordSet>,
}

#[derive(Clone)]
pub struct StagedKeyname {
    pub keyname: TestKeyname,
    pub signature: Signature,
}

#[derive(Clone)]
pub struct TestCommitmentBundle {
    pub root: [u8; 32],
    pub block_height: u32,
    pub keynames: HashMap<Subname, TestKeyname>,
    pub keyname_tree: SubTree<Sha256Hasher>,
    pub receipt: Option<Receipt>,
}

fn rng() -> rand::rngs::StdRng {
    let seed = [0u8; 32];
    rand::rngs::StdRng::from_seed(seed)
}

impl TestSpace {
    pub fn new(name: &str, block_height: u32) -> Self {
        let mut rng = rng();
        let mut txid_bytes = [0u8; 32];
        rng.fill(&mut txid_bytes);

        let txid = Txid::from_slice(&txid_bytes).expect("valid txid");
        let n: u32 = rng.r#gen();
        let (script_pubkey, keypair) = gen_p2tr_spk();

        let fso = FullSpaceOut {
            txid,
            spaceout: SpaceOut {
                n: n as usize,
                space: Some(Space {
                    name: slabel(name),
                    covenant: Covenant::Transfer {
                        expire_height: block_height + spaces_protocol::constants::RENEWAL_INTERVAL,
                        data: None,
                    },
                }),
                value: Default::default(),
                script_pubkey,
            },
        };

        TestSpace { fso, keypair }
    }

    pub fn label(&self) -> SLabel {
        self.fso
            .spaceout
            .space
            .as_ref()
            .expect("valid space")
            .name
            .clone()
    }

    pub fn outpoint_key(&self) -> OutpointKey {
        OutpointKey::from_outpoint::<KeyHash>(self.fso.outpoint())
    }

    pub fn script_pubkey(&self) -> ScriptBuf {
        self.fso.spaceout.script_pubkey.clone()
    }

    pub fn space_key(&self) -> SpaceKey {
        SpaceKey::from(KeyHash::hash(self.label().as_ref()))
    }

    pub fn spaceout_bytes(&self) -> Vec<u8> {
        borsh::to_vec(&self.fso.spaceout).expect("valid")
    }

    pub fn outpoint_bytes(&self) -> Vec<u8> {
        borsh::to_vec(&EncodableOutpoint(self.fso.outpoint())).expect("valid")
    }
}

impl TestNum {
    pub fn new(genesis_spk: ScriptBuf, block_height: u32) -> Self {
        let id = NumId::from_spk::<KeyHash>(genesis_spk);

        let mut rng = rng();
        let mut txid_bytes = [0u8; 32];
        rng.fill(&mut txid_bytes);

        let txid = Txid::from_slice(&txid_bytes).expect("valid txid");
        let n: u32 = rng.r#gen();
        let (script_pubkey, keypair) = gen_p2tr_spk();

        let fso = FullNumOut {
            txid,
            numout: NumOut {
                n: n as usize,
                num: Num {
                    id,
                    name: SNumeric::new(0, 0, 0),
                    data: None,
                    last_update: block_height,
                },
                value: Default::default(),
                script_pubkey,
                spent: false,
            },
        };

        TestNum { fso, keypair }
    }

    pub fn id(&self) -> NumId {
        self.fso.numout.num.id
    }

    pub fn outpoint_key(&self) -> NumOutpointKey {
        NumOutpointKey::from_outpoint::<KeyHash>(self.fso.outpoint())
    }

    pub fn numout_bytes(&self) -> Vec<u8> {
        borsh::to_vec(&self.fso.numout).expect("valid")
    }

    pub fn outpoint_bytes(&self) -> Vec<u8> {
        borsh::to_vec(&EncodableOutpoint(self.fso.outpoint())).expect("valid")
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// TestChain - simulated chain state
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Clone)]
pub struct TestChain {
    pub spaces_tree: SubTree<Sha256Hasher>,
    pub nums_tree: SubTree<Sha256Hasher>,
    pub spaces: HashMap<SLabel, TestSpace>,
    pub nums: HashMap<NumId, TestNum>,
    pub block_height: u32,
}

impl TestChain {
    pub fn new() -> Self {
        Self {
            spaces_tree: SubTree::empty(),
            nums_tree: SubTree::empty(),
            spaces: Default::default(),
            nums: Default::default(),
            block_height: 0,
        }
    }

    pub fn chain_proof(&self, anchor: &ChainAnchor) -> ChainProof {
        ChainProof {
            anchor: *anchor,
            spaces: SpacesSubtree(self.spaces_tree.clone()),
            nums: NumsSubtree(self.nums_tree.clone()),
        }
    }

    pub fn increase_time(&mut self, n: u32) {
        self.block_height += n;
    }

    pub fn add_space(&mut self, name: &str) -> TestSpace {
        let space = TestSpace::new(name, self.block_height);
        assert!(!self.spaces.contains_key(&space.label()));

        self.spaces_tree
            .insert(
                space.outpoint_key().into(),
                ValueOrHash::Value(space.spaceout_bytes()),
            )
            .expect("insert space");
        self.spaces_tree
            .insert(
                space.space_key().into(),
                ValueOrHash::Value(space.outpoint_bytes()),
            )
            .expect("insert outpoint");
        self.spaces.insert(space.label(), space.clone());

        space
    }

    pub fn current_root_anchor(&self) -> RootAnchor {
        let spaces_root = self.spaces_tree.compute_root().expect("spaces root");
        let nums_root = self.nums_tree.compute_root().expect("nums root");

        let block_hash =
            BlockHash::from_byte_array(rolling_hash::<KeyHash>(spaces_root, nums_root));

        RootAnchor {
            spaces_root,
            nums_root: Some(nums_root),
            block: ChainAnchor {
                hash: block_hash,
                height: self.block_height,
            },
        }
    }

    pub fn add_num(&mut self, genesis_spk: ScriptBuf) -> TestNum {
        let num = TestNum::new(genesis_spk, self.block_height);
        assert!(!self.nums.contains_key(&num.id()));

        self.nums_tree
            .insert(
                num.outpoint_key().into(),
                ValueOrHash::Value(num.numout_bytes()),
            )
            .expect("insert ptr");

        self.nums_tree
            .insert(num.id().into(), ValueOrHash::Value(num.outpoint_bytes()))
            .expect("insert outpoint");
        self.nums.insert(num.id(), num.clone());
        num
    }

    pub fn add_space_with_delegation(&mut self, name: &str) -> TestDelegatedSpace {
        let space = self.add_space(name);
        let ptr = self.add_num(space.script_pubkey());

        let delegator_key = DelegatorKey::from_id::<KeyHash>(ptr.id());
        self.nums_tree
            .insert(
                delegator_key.into(),
                ValueOrHash::Value(space.label().as_ref().to_vec()),
            )
            .expect("insert delegator key");

        TestDelegatedSpace { space, ptr }
    }

    pub fn insert_commitment(
        &mut self,
        ds: &TestDelegatedSpace,
        root: [u8; 32],
    ) -> spaces_nums::Commitment {
        let prev_finalized = self.rollback_to_finalized_commitment(&ds.space.label());

        let commitment = match prev_finalized {
            None => spaces_nums::Commitment {
                state_root: root,
                prev_root: None,
                rolling_hash: root,
                block_height: self.block_height,
            },
            Some(prev) => spaces_nums::Commitment {
                state_root: root,
                prev_root: Some(prev.state_root),
                rolling_hash: rolling_hash::<KeyHash>(prev.rolling_hash, root),
                block_height: self.block_height,
            },
        };

        let commitment_key = CommitmentKey::new::<KeyHash>(&ds.space.label(), root);
        let commitment_bytes = borsh::to_vec(&commitment).expect("valid");

        self.nums_tree
            .insert(commitment_key.into(), ValueOrHash::Value(commitment_bytes))
            .expect("insert commitment");
        let registry_key = CommitmentTipKey::from_slabel::<KeyHash>(&ds.space.label());
        self.nums_tree
            .update(
                registry_key.into(),
                ValueOrHash::Value(commitment.state_root.to_vec()),
            )
            .expect("insert registry");

        commitment
    }

    pub fn get_commitment(
        &self,
        space: &SLabel,
        root: Option<[u8; 32]>,
    ) -> Option<spaces_nums::Commitment> {
        let root = match root {
            Some(root) => Some(root),
            None => {
                let registry_key = CommitmentTipKey::from_slabel::<KeyHash>(space);
                let rkh: [u8; 32] = registry_key.into();
                self.nums_tree
                    .iter()
                    .find(|(k, _)| **k == rkh)
                    .map(|(_, v)| {
                        let mut h = [0u8; 32];
                        h.copy_from_slice(v);
                        h
                    })
            }
        }?;

        let commitment_key = CommitmentKey::new::<KeyHash>(space, root);
        let ckh: [u8; 32] = commitment_key.into();
        self.nums_tree
            .iter()
            .find(|(k, _)| **k == ckh)
            .map(|(_, v)| {
                let commitment: spaces_nums::Commitment =
                    borsh::from_slice(v).expect("valid commitment");
                commitment
            })
    }

    pub fn rollback_to_finalized_commitment(
        &mut self,
        space: &SLabel,
    ) -> Option<spaces_nums::Commitment> {
        let commitment = self.get_commitment(space, None)?;
        if commitment.is_finalized(self.block_height) {
            return Some(commitment);
        }

        let registry_key = CommitmentTipKey::from_slabel::<KeyHash>(space);
        let commitment_key = CommitmentKey::new::<KeyHash>(space, commitment.state_root);
        let mut nums_tree = self.nums_tree.clone();
        nums_tree = nums_tree.delete(&registry_key.into()).expect("delete");
        nums_tree = nums_tree.delete(&commitment_key.into()).expect("delete");
        self.nums_tree = nums_tree;

        let prev_root = commitment.prev_root?;
        let finalized = self.get_commitment(space, Some(prev_root))?;

        self.nums_tree
            .update(
                registry_key.into(),
                ValueOrHash::Value(finalized.state_root.to_vec()),
            )
            .expect("update");

        Some(finalized)
    }
}

impl Default for TestChain {
    fn default() -> Self {
        Self::new()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// TestKeynameTree - operator's off-chain keyname tree
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Clone)]
pub struct TestKeynameTree {
    pub space: SLabel,
    pub ds: TestDelegatedSpace,
    pub keyname_tree: SubTree<Sha256Hasher>,
    pub commitments: Vec<TestCommitmentBundle>,
    pub staged: HashMap<Subname, StagedKeyname>,
}

impl TestKeyname {
    pub fn set_records(&mut self, data: sip7::RecordSet, signer: &SName) {
        let unsigned = msg::UnsignedRecordSet {
            keyname: signer.clone(),
            canonical: signer.clone(),
            flags: sip7::SIG_PRIMARY_ZONE,
            records: data,
            delegate: false,
        };
        let sig = sign_mesage(&unsigned.signable_bytes(), &self.keypair);
        self.records = Some(unsigned.pack_sig(sig.0.to_vec()));
    }
}

impl TestKeynameTree {
    pub fn new(ds: &TestDelegatedSpace) -> Self {
        Self {
            space: ds.space.label(),
            ds: ds.clone(),
            keyname_tree: SubTree::empty(),
            commitments: vec![],
            staged: Default::default(),
        }
    }

    pub fn add_keyname(&mut self, name: &str) {
        let label = label(name);
        let label_hash = KeyHash::hash(label.as_slabel().as_ref());
        assert!(
            !self
                .keyname_tree
                .contains(&label_hash)
                .expect("complete tree"),
            "already exists"
        );
        assert!(!self.staged.contains_key(&label), "already staged");

        let (genesis_spk, keypair) = gen_p2tr_spk();
        let keyname = TestKeyname {
            name: label,
            genesis_spk: genesis_spk.clone(),
            keypair,
            records: None,
        };

        let h = sname(&format!("{}{}", name, self.space));
        let num_id = Some(NumId::from_spk::<KeyHash>(genesis_spk.clone()));
        let zone = Zone {
            anchor: 0,
            sovereignty: SovereigntyState::Dependent,
            canonical: h.clone(),
            keyname: h,
            alias: None,
            script_pubkey: genesis_spk,
            fallback_records: sip7::RecordSet::default(),
            records: sip7::RecordSet::default(),
            delegate: ProvableOption::Unknown,
            commitment: ProvableOption::Unknown,
            num_id,
            anchor_hash: [0u8; 32],
        };

        let signature = sign_zone(&zone, &self.ds.ptr.keypair);
        let staged = StagedKeyname { keyname, signature };

        self.staged.insert(staged.keyname.name.clone(), staged);
    }

    pub fn commit(&mut self, chain: &mut TestChain) {
        assert!(!self.staged.is_empty(), "no keynames to commit");

        let initial_root = self.keyname_tree.compute_root().expect("compute root");
        let keynames: HashMap<Subname, TestKeyname> = std::mem::take(&mut self.staged)
            .into_iter()
            .map(|(k, v)| (k, v.keyname))
            .collect();

        for keyname in keynames.values() {
            let keyname_key = KeyHash::hash(keyname.name.as_slabel().as_ref());
            let keyname_out = KeynameOut {
                name: keyname.name.as_slabel().clone(),
                spk: keyname.genesis_spk.clone(),
            };
            self.keyname_tree
                .insert(keyname_key, ValueOrHash::Value(keyname_out.to_vec()))
                .expect("insert keyname");
        }

        let final_root = self.keyname_tree.compute_root().expect("compute root");
        let onchain_commitment = chain.insert_commitment(&self.ds, final_root);

        let receipt = if onchain_commitment.prev_root.is_some() {
            let commitment = libveritas_zk::guest::Commitment {
                policy_step: libveritas::constants::STEP_ID,
                policy_fold: libveritas::constants::FOLD_ID,
                initial_root,
                final_root,
                rolling_hash: onchain_commitment.rolling_hash,
                kind: libveritas_zk::guest::CommitmentKind::Fold,
            };

            let words = risc0_zkvm::serde::to_vec(&commitment).expect("serialize commitment");
            let journal_bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();

            let receipt_claim =
                ReceiptClaim::ok(libveritas::constants::FOLD_ID, journal_bytes.clone());
            Some(Receipt::new(
                InnerReceipt::Fake(FakeReceipt::new(receipt_claim)),
                journal_bytes,
            ))
        } else {
            None
        };

        self.commitments.push(TestCommitmentBundle {
            root: final_root,
            block_height: onchain_commitment.block_height,
            keynames,
            keyname_tree: self.keyname_tree.clone(),
            receipt,
        })
    }

    /// Build a Message with proved (pruned) Merkle proofs.
    pub fn build_message(
        &self,
        chain: &TestChain,
        commitment_idx: usize,
        keyname_names: &[&str],
        anchor: &ChainAnchor,
    ) -> Message {
        let tcb = &self.commitments[commitment_idx];

        let spaces_keys: Vec<[u8; 32]> = vec![
            self.ds.space.outpoint_key().into(),
            self.ds.space.space_key().into(),
        ];

        let mut nums_keys: Vec<[u8; 32]> =
            vec![self.ds.ptr.outpoint_key().into(), self.ds.ptr.id().into()];

        nums_keys.push(CommitmentTipKey::from_slabel::<KeyHash>(&self.space).into());
        nums_keys.push(CommitmentKey::new::<KeyHash>(&self.space, tcb.root).into());

        let mut keyname_keys: Vec<[u8; 32]> = Vec::new();
        let mut keynames: Vec<msg::Keyname> = Vec::new();

        for &name in keyname_names {
            let l = label(name);
            let label_hash = KeyHash::hash(l.as_slabel().as_ref());
            keyname_keys.push(label_hash);

            let keyname = self.commitments[..=commitment_idx]
                .iter()
                .find_map(|c| c.keynames.get(&l))
                .expect("keyname must exist in a previous commitment");

            let keyname_num_id = NumId::from_spk::<KeyHash>(keyname.genesis_spk.clone());
            nums_keys.push(keyname_num_id.into());

            keynames.push(msg::Keyname {
                name: l,
                genesis_spk: keyname.genesis_spk.clone(),
                records: None,
                signature: None,
            });
        }

        let spaces_proof = chain
            .spaces_tree
            .prove(&spaces_keys, ProofType::Standard)
            .expect("prove spaces");
        let nums_proof = chain
            .nums_tree
            .prove(&nums_keys, ProofType::Standard)
            .expect("prove nums");
        let keynames_proof = tcb
            .keyname_tree
            .prove(&keyname_keys, ProofType::Standard)
            .expect("prove keynames");

        Message {
            chain: msg::ChainProof {
                anchor: *anchor,
                spaces: SpacesSubtree(spaces_proof),
                nums: NumsSubtree(nums_proof),
            },
            spaces: vec![msg::Bundle {
                subject: self.space.clone(),
                receipt: tcb.receipt.clone(),
                epochs: vec![msg::Epoch {
                    tree: KeynameSubtree(keynames_proof),
                    keynames,
                }],
                records: None,
                delegate_records: None,
            }],
        }
    }

    /// Build a temporary certificate message for a staged keyname.
    pub fn build_temporary_message(
        &self,
        chain: &TestChain,
        commitment_idx: usize,
        keyname_name: &str,
        anchor: &ChainAnchor,
    ) -> Message {
        let tcb = &self.commitments[commitment_idx];
        let staged = self
            .staged
            .get(&label(keyname_name))
            .expect("keyname must be staged");

        let spaces_keys: Vec<[u8; 32]> = vec![
            self.ds.space.outpoint_key().into(),
            self.ds.space.space_key().into(),
        ];

        let mut nums_keys: Vec<[u8; 32]> =
            vec![self.ds.ptr.outpoint_key().into(), self.ds.ptr.id().into()];
        nums_keys.push(CommitmentTipKey::from_slabel::<KeyHash>(&self.space).into());
        nums_keys.push(CommitmentKey::new::<KeyHash>(&self.space, tcb.root).into());

        let keyname_num_id = NumId::from_spk::<KeyHash>(staged.keyname.genesis_spk.clone());
        nums_keys.push(keyname_num_id.into());

        let keyname_key = KeyHash::hash(staged.keyname.name.as_slabel().as_ref());
        let keyname_keys: Vec<[u8; 32]> = vec![keyname_key];

        let spaces_proof = chain
            .spaces_tree
            .prove(&spaces_keys, ProofType::Standard)
            .expect("prove spaces");
        let nums_proof = chain
            .nums_tree
            .prove(&nums_keys, ProofType::Standard)
            .expect("prove nums");
        let keynames_proof = tcb
            .keyname_tree
            .prove(&keyname_keys, ProofType::Standard)
            .expect("prove keynames exclusion");

        Message {
            chain: msg::ChainProof {
                anchor: *anchor,
                spaces: SpacesSubtree(spaces_proof),
                nums: NumsSubtree(nums_proof),
            },
            spaces: vec![msg::Bundle {
                subject: self.space.clone(),
                receipt: tcb.receipt.clone(),
                epochs: vec![msg::Epoch {
                    tree: KeynameSubtree(keynames_proof),
                    keynames: vec![msg::Keyname {
                        name: staged.keyname.name.clone(),
                        genesis_spk: staged.keyname.genesis_spk.clone(),
                        records: None,
                        signature: Some(staged.signature),
                    }],
                }],
                records: None,
                delegate_records: None,
            }],
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Veritas builder helper
// ─────────────────────────────────────────────────────────────────────────────

pub fn veritas_from_anchors(anchors: Vec<RootAnchor>) -> Veritas {
    Veritas::new().with_anchors(anchors).expect("valid anchors")
}
