//! The header has room for roots it does not compute yet, and the
//! transaction wire has a number for access lists (ADR-155 §4 and §6: C12,
//! B5, B6, B17).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use custom_l1_node::core::block::{
    Block, BlockHeader, EXTENSION_ROOT_RANGE, HEADER_LEN, VERSION_OFFSET,
};
use custom_l1_node::core::transaction::Transaction;
use custom_l1_node::crypto::pow::target_from_leading_zero_bits;

fn header() -> BlockHeader {
    BlockHeader {
        version: 0,
        prev_hash: [1; 32],
        state_root: [2; 32],
        timestamp: 1_790_000_001,
        nonce: 7,
        difficulty_target: target_from_leading_zero_bits(0),
        tx_root: [3; 32],
    }
}

/// Where the reserved extension root sits: after the version byte, so no
/// earlier field moved.
const EXTENSION: std::ops::Range<usize> = 145..177;

#[test]
fn a_header_reserves_an_extension_root_inside_the_bytes_its_id_covers() {
    let bytes = header().serialize();
    assert_eq!(
        bytes.len(),
        177,
        "145 bytes of fields and a 32-byte extension root"
    );
    assert_eq!(HEADER_LEN, 177);
    assert!(
        bytes
            .get(EXTENSION)
            .is_some_and(|root| root.iter().all(|b| *b == 0)),
        "zero until activated"
    );
    // Three BLAKE3 blocks, as before: the GPU kernels' block count is unchanged.
    assert!(bytes.len() <= 3 * 64);
    assert_eq!(BlockHeader::from_bytes(&bytes).unwrap(), header());
}

#[test]
fn a_header_naming_an_extension_root_before_its_activation_is_refused() {
    let mut bytes = header().serialize().to_vec();
    bytes.resize(177, 0);
    assert!(
        BlockHeader::from_bytes(&bytes).is_ok(),
        "a zero root is the only valid one"
    );
    bytes[160] = 1;
    assert!(BlockHeader::from_bytes(&bytes).is_err());
}

#[test]
fn the_access_list_wire_version_is_reserved_and_refused_by_name() {
    let mut frame = Transaction::new(vec![], vec![], 0).to_bytes();
    frame[0] = 14;
    let refused = Transaction::from_bytes(&frame).unwrap_err().to_string();
    assert!(refused.contains("access-list"), "{refused}");
}

/// Wire 15 is held for the two-part annex frame (`spec/11-registry.md` R5,
/// hook X20). Refused by name, like 14, so the error says the number is taken
/// rather than unknown, and no later frame can claim it by accident.
#[test]
fn the_annex_wire_version_is_reserved_and_refused_by_name() {
    use custom_l1_node::core::transaction::{WIRE_VERSION_ACCESS_LIST, WIRE_VERSION_ANNEX};
    assert_eq!(WIRE_VERSION_ANNEX, 15);
    assert_ne!(WIRE_VERSION_ANNEX, WIRE_VERSION_ACCESS_LIST);
    let mut frame = Transaction::new(vec![], vec![], 0).to_bytes();
    frame[0] = WIRE_VERSION_ANNEX;
    let refused = Transaction::from_bytes(&frame).unwrap_err().to_string();
    assert!(refused.contains("annex"), "{refused}");
    assert!(refused.contains("wire version 15"), "{refused}");
    // The bare version byte is refused at the byte itself, before any body.
    let bare = Transaction::from_bytes(&[WIRE_VERSION_ANNEX])
        .unwrap_err()
        .to_string();
    assert!(bare.contains("annex"), "{bare}");
}

/// The import paths (gossip, sync, BFT catch-up, the block store) decode
/// through `Block::from_bytes`, not `BlockHeader::from_bytes`. A non-zero root
/// must be refused there too, or a block id hashing a zero-filled
/// re-serialization would name two wire encodings.
#[test]
fn a_block_whose_header_names_an_extension_root_is_refused() {
    let mut bytes = Block::new(header(), vec![]).to_bytes();
    assert!(Block::from_bytes(&bytes).is_ok(), "a zero root decodes");
    for at in [EXTENSION_ROOT_RANGE.start, EXTENSION_ROOT_RANGE.end - 1] {
        let mut wrong = bytes.clone();
        wrong[at] = 0x01;
        let refused = Block::from_bytes(&wrong).unwrap_err().to_string();
        assert!(refused.contains("extension root"), "byte {at}: {refused}");
    }
    bytes[EXTENSION.start] = 0xff;
    assert!(Block::from_bytes(&bytes).is_err());
}

/// The layout (CON-10) says how to read every byte after the version, so it
/// is judged before the extension root: an old build meeting a later layout
/// reports the layout, not a root it cannot interpret.
#[test]
fn a_header_wrong_in_its_layout_and_its_root_reports_the_layout() {
    let mut bytes = header().serialize();
    bytes[VERSION_OFFSET] = 0x01;
    bytes[EXTENSION_ROOT_RANGE.start] = 0x01;
    let refused = BlockHeader::from_bytes(&bytes).unwrap_err().to_string();
    assert!(refused.contains("unsupported header version"), "{refused}");
    let mut block = Block::new(header(), vec![]).to_bytes();
    block[VERSION_OFFSET] = 0x01;
    block[EXTENSION_ROOT_RANGE.start] = 0x01;
    let refused = Block::from_bytes(&block).unwrap_err().to_string();
    assert!(refused.contains("unsupported header version"), "{refused}");
}
