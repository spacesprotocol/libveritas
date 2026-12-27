// Method IDs and ELFs for ZK receipt verification.
//
// These are generated from reproducible (docker) builds of the guest programs.
//
// To update after changing guest programs, run:
//   ./update-elfs.sh

#[rustfmt::skip]
pub const FOLD_ID: [u32; 8] = [3794185824, 3640466247, 1382683045, 1774047035, 1646254471, 2573294330, 2982924995, 1662879171];
#[rustfmt::skip]
pub const STEP_ID: [u32; 8] = [3521374157, 4260229209, 735286139, 3884135679, 3557281542, 2707095990, 4176875966, 1271657210];

#[cfg(feature = "elf")]
pub const FOLD_ELF: &[u8] = include_bytes!("../elfs/fold.bin");
#[cfg(feature = "elf")]
pub const STEP_ELF: &[u8] = include_bytes!("../elfs/step.bin");

#[cfg(all(test, feature = "elf"))]
mod tests {
    use super::*;

    // The baked ELFs must hash to the image IDs receipts are verified against.
    #[test]
    fn image_ids_match_elfs() {
        let id = |elf| risc0_zkvm::compute_image_id(elf).unwrap();
        assert_eq!(id(FOLD_ELF), FOLD_ID.into());
        assert_eq!(id(STEP_ELF), STEP_ID.into());
    }
}
