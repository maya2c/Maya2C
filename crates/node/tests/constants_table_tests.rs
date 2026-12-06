//! The constants table (`spec/constants.toml`) equals what the node compiles
//! (spec/12 RID-2, hooks X7 and X12, ADR-174).
//!
//! The rules digest a checkpoint names is computed from the published spec
//! and that table, never from a binary, so two honest builds on two hosts
//! sign the same bytes. That only names the rules a node *runs* if the table
//! holds the values the node *compiles*. This test is the binding: every row
//! must equal the compiled constant it names, in type and value, and every
//! constant listed here must have a row. A consensus constant changed in the
//! code without the table (or the reverse) fails here, and the failure
//! prints the rows to paste.
//!
//! A new consensus constant is added in both places: a row in the table and
//! a line in `compiled()` below.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Table {
    format: u32,
    constant: Vec<Row>,
}

#[derive(Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    path: String,
    #[serde(rename = "type")]
    ty: String,
    value: String,
}

/// `(path, type, value)` as the compiler sees them.
type Compiled = (String, String, String);

/// The table's type names, from the type itself rather than from
/// `std::any::type_name`, whose output std does not promise. A constant of
/// any other type does not compile here, which is the right failure: the
/// table holds unsigned integers only (spec/12 RID-2).
trait TableType {
    const NAME: &'static str;
}

macro_rules! table_types {
    ($($t:ty),*) => { $(impl TableType for $t { const NAME: &'static str = stringify!($t); })* };
}
table_types!(u8, u16, u32, u64, usize, u128);

fn type_of<T: TableType>(_: &T) -> &'static str {
    T::NAME
}

macro_rules! compiled {
    ($($c:path),* $(,)?) => {
        vec![$({
            let value = $c;
            (
                stringify!($c).replace(' ', ""),
                type_of(&value).to_string(),
                value.to_string(),
            )
        }),*]
    };
}

fn compiled() -> Vec<Compiled> {
    compiled![
        custom_l1_node::consensus::bft::attest::ATTEST_FRAME,
        custom_l1_node::consensus::bft::store::MAX_BATCH_BYTES,
        custom_l1_node::consensus::bft::store::MAX_BATCH_ITEMS,
        custom_l1_node::consensus::bft::store::MAX_COMMITTEE,
        custom_l1_node::consensus::bft::wire::CERT_VERSION,
        custom_l1_node::consensus::bft::wire::HEADER_VERSION,
        custom_l1_node::consensus::bft::wire::SIGNED_HEADER_FIXED_BYTES,
        custom_l1_node::consensus::bft::wire::WIRE_BROADCAST,
        custom_l1_node::consensus::bft::wire::WIRE_VERSION,
        custom_l1_node::consensus::chain::MEDIAN_TIME_SPAN,
        custom_l1_node::consensus::difficulty::EXPECTED_TIMESPAN,
        custom_l1_node::consensus::difficulty::MAX_ADJUSTMENT_FACTOR,
        custom_l1_node::consensus::difficulty::RETARGET_INTERVAL,
        custom_l1_node::consensus::difficulty::TARGET_BLOCK_TIME,
        custom_l1_node::core::block::HEADER_LEN,
        custom_l1_node::core::block::HEADER_VERSION,
        custom_l1_node::core::block::VERSION_OFFSET,
        custom_l1_node::core::codec::AMOUNT_BYTES,
        custom_l1_node::core::codec::MAX_COLLECTION_LEN,
        custom_l1_node::core::codec::MAX_RECORD_BYTES,
        custom_l1_node::core::council_payload::MAX_APPROVALS,
        custom_l1_node::core::dex_payload::MAX_ROUTE_LEGS,
        custom_l1_node::core::dex_payload::ROUTE_LEG_SIZE,
        custom_l1_node::core::governance_payload::CHANGE_SIZE,
        custom_l1_node::core::governance_payload::MAX_CHANGES,
        custom_l1_node::core::governance_payload::MAX_SUNSETS,
        custom_l1_node::core::identity_payload::HYBRID_PUBLIC_KEY_LEN,
        custom_l1_node::core::identity_payload::MAX_ENDPOINTS,
        custom_l1_node::core::identity_payload::MAX_ENDPOINT_CHARS,
        custom_l1_node::core::identity_payload::MAX_ENDPOINT_TYPE_CHARS,
        custom_l1_node::core::identity_payload::MAX_SCHEMA_CHARS,
        custom_l1_node::core::identity_payload::ROOT_LEN,
        custom_l1_node::core::multisig_tx::WIRE_VERSION_MULTISIG,
        custom_l1_node::core::oracle_payload::MAX_OBSERVATIONS,
        custom_l1_node::core::oracle_payload::OBSERVATION_SIZE,
        custom_l1_node::core::payload::CLOSURE_SIZE,
        custom_l1_node::core::payload::MAX_BATCH_CLOSURES,
        custom_l1_node::core::payload::MAX_CALL_INPUT,
        custom_l1_node::core::payload::MAX_CONTRACT_CODE,
        custom_l1_node::core::rwa_payload::DIGEST_LEN,
        custom_l1_node::core::rwa_payload::MAX_LABEL_CHARS,
        custom_l1_node::core::rwa_payload::MAX_REFERENCE_CHARS,
        custom_l1_node::core::rwa_payload::MAX_TRUSTED_ISSUERS,
        custom_l1_node::core::rwa_payload::RWA_STRICT_ISSUERS_ACTIVATION_HEIGHT,
        custom_l1_node::core::sealed_payload::MAX_SEALED_CIPHERTEXT,
        custom_l1_node::core::sealed_payload::MIN_SEALED_CIPHERTEXT,
        custom_l1_node::core::sealed_payload::SHARE_SIZE,
        custom_l1_node::core::staking_payload::EVIDENCE_KIND_EQUIVOCATION,
        custom_l1_node::core::staking_payload::EVIDENCE_KIND_INVALID_TRANSITION,
        custom_l1_node::core::staking_payload::EVIDENCE_KIND_SINGLE_VOICE,
        custom_l1_node::core::suite_tx::WIRE_VERSION_SUITE,
        custom_l1_node::core::transaction::MAX_TX_BYTES,
        custom_l1_node::core::vault_payload::MAX_GUARDIANS,
        custom_l1_node::core::vault_payload::RECONFIGURE_ID,
        custom_l1_node::crypto::argon_blake::ARGON_LANES,
        custom_l1_node::crypto::argon_blake::ARGON_MEMORY_KIB,
        custom_l1_node::crypto::argon_blake::ARGON_TIME_COST,
        custom_l1_node::crypto::argon_blake::HASH_LEN,
        custom_l1_node::crypto::dag::ACCESSES,
        custom_l1_node::crypto::dag::CACHE_BYTES,
        custom_l1_node::crypto::dag::CACHE_ROUNDS,
        custom_l1_node::crypto::dag::DAG_ACTIVATION_HEIGHT,
        custom_l1_node::crypto::dag::DATASET_BYTES,
        custom_l1_node::crypto::dag::DATASET_PARENTS,
        custom_l1_node::crypto::dag::EPOCH_LENGTH,
        custom_l1_node::crypto::dag::FNV_PRIME,
        custom_l1_node::crypto::dag::ITEM_BYTES,
        custom_l1_node::crypto::dag::MIX_BYTES,
        custom_l1_node::crypto::dag::MIX_WORDS,
        custom_l1_node::crypto::hybrid::HYBRID_PUBLIC_KEY_LEN,
        custom_l1_node::crypto::hybrid::HYBRID_SECRET_KEY_LEN,
        custom_l1_node::crypto::hybrid::HYBRID_SIGNATURE_LENGTH,
        custom_l1_node::crypto::hybrid::SLH_DSA_PUBLIC_KEY_LEN,
        custom_l1_node::crypto::hybrid::SLH_DSA_SECRET_KEY_LEN,
        custom_l1_node::crypto::hybrid::SLH_DSA_SIGNATURE_LENGTH,
        custom_l1_node::crypto::keys::ADDRESS_LEN,
        custom_l1_node::crypto::keys::PUBLIC_KEY_LEN,
        custom_l1_node::crypto::keys::SECRET_KEY_LEN,
        custom_l1_node::crypto::keys::SIGNATURE_LENGTH,
        custom_l1_node::crypto::lattice::MAX_DRAWS_PER_COEFFICIENT,
        custom_l1_node::crypto::suites::MIN_GOVERNED_DEFAULT_FAMILIES,
        custom_l1_node::crypto::validator_keys::PUBLIC_KEY_LEN,
        custom_l1_node::crypto::validator_keys::SECRET_KEY_LEN,
        custom_l1_node::crypto::validator_keys::SIGNATURE_LENGTH,
        custom_l1_node::genesis::BPS_DENOMINATOR,
        custom_l1_node::genesis::MAX_TREASURY_SHARE_BPS,
        custom_l1_node::genesis::MIN_ANCHOR_TIMEOUT_MS,
        custom_l1_node::governance::record::LOCK_RECORD_LEN,
        custom_l1_node::governance::record::PENDING_PARAMETER_LEN,
        custom_l1_node::governance::record::TOTALS_LEN,
        custom_l1_node::governance::work::WORK_HALF_LIFE_BLOCKS,
        custom_l1_node::governance::work::WORK_RECORD_LEN,
        custom_l1_node::state::account::ACCOUNT_LEN,
        custom_l1_node::state::account::AUTH_KIND_KEY,
        custom_l1_node::state::asset::ASSET_RECORD_LEN,
        custom_l1_node::state::asset::BALANCE_LEN,
        custom_l1_node::state::asset::SYMBOL_LEN,
        custom_l1_node::state::channel::CHANNEL_RECORD_LEN,
        custom_l1_node::state::context::DVP_ACTIVATION_HEIGHT,
        custom_l1_node::state::context::HASH_LOCK_ACTIVATION_HEIGHT,
        custom_l1_node::state::context::HTLC_L_ACTIVATION_HEIGHT,
        custom_l1_node::state::context::IOT_ACTIVATION_HEIGHT,
        custom_l1_node::state::context::SHIELDED_ACTIVATION_HEIGHT,
        custom_l1_node::state::context::SHIELDED_NEVER,
        custom_l1_node::state::context::STATELESS_ACTIVATION_HEIGHT,
        custom_l1_node::state::context::SUITE_ENVELOPE_ACTIVATION_HEIGHT,
        custom_l1_node::state::context::THREAT_INTEL_ACTIVATION_HEIGHT,
        custom_l1_node::state::context::WORK_CLAIM_ACTIVATION_HEIGHT,
        custom_l1_node::state::context::ZKML_ACTIVATION_HEIGHT,
        custom_l1_node::state::dex::ORDER_RECORD_LEN,
        custom_l1_node::state::dex::POOL_RECORD_LEN,
        custom_l1_node::state::dex_exec::DEFAULT_PROTOCOL_FEE_BPS,
        custom_l1_node::state::dex_exec::MAX_FILLS_PER_BLOCK,
        custom_l1_node::state::dex_exec::MAX_ORDERS_PER_BOOK,
        custom_l1_node::state::governance_exec::MAX_GOVERNANCE_TX_PER_BLOCK,
        custom_l1_node::state::invariant_guard::limits::BPS_DENOMINATOR,
        custom_l1_node::state::invariant_guard::limits::BREAKER_BLOCKS,
        custom_l1_node::state::invariant_guard::limits::POOL_VALUE_TOLERANCE_BPS,
        custom_l1_node::state::invariant_guard::limits::SHIELDED_DRAIN_BPS,
        custom_l1_node::state::invariant_guard::limits::SHIELDED_DRAIN_FLOOR,
        custom_l1_node::state::merkle::HASH_LEN,
        custom_l1_node::state::mining::BPS,
        custom_l1_node::state::mining::MAX_RETARGET_FACTOR,
        custom_l1_node::state::oracle_exec::MAX_FEED_SUBMISSIONS_PER_BLOCK,
        custom_l1_node::state::rwa_exec::MAX_DISTRIBUTION_PAGES,
        custom_l1_node::state::shielded::MAX_SHIELDED_PER_BLOCK,
        custom_l1_node::state::vault::MAX_DELAY_BLOCKS,
        custom_l1_node::state::vault::MAX_OPEN_REQUESTS,
        custom_l1_node::state::vm_exec::BUILDER_GAS_CAPS,
        custom_l1_node::state::vm_exec::BUILDER_GAS_SLACK,
        custom_l1_node::state::vm_exec::SEALED_GAS_PARTS,
        custom_l1_node::upgrade::SUPPORTED_PROTOCOL_VERSION,
        maya_amount::BYTES,
        maya_amount::COIN_DECIMALS,
        maya_amount::LIMBS,
        maya_amount::ONE_COIN,
        maya_dex::batch::MAX_BATCH_INTENTS,
        maya_dex::book::SORT_KEY_LEN,
        maya_dex::fees::DEFAULT_LP_FEE_BPS,
        maya_dex::fees::FEE_DENOMINATOR,
        maya_dex::fees::MAX_TOTAL_FEE_BPS,
        maya_dex::matching::DEFAULT_MAX_FILLS,
        maya_fee_market::limits::BPS,
        maya_fee_market::limits::MAX_BLOCK_BYTES,
        maya_fee_market::limits::MAX_CHANGE_DENOMINATOR,
        maya_fee_market::limits::MAX_TARGET_BLOCK_BYTES,
        maya_fee_market::limits::MAX_TREASURY_BPS,
        maya_fee_market::limits::MIN_CHANGE_DENOMINATOR,
        maya_fee_market::limits::MIN_TARGET_BLOCK_BYTES,
        maya_governance::limits::BPS_DENOMINATOR,
        maya_governance::limits::EXECUTION_GRACE_BLOCKS,
        maya_governance::limits::MAX_SCHEDULE_HORIZON_BLOCKS,
        maya_governance::limits::MAX_TIMELOCK_BLOCKS,
        maya_governance::limits::MAX_VOTING_BLOCKS,
        maya_governance::limits::MIN_APPROVAL_BPS,
        maya_governance::limits::MIN_QUORUM_BPS,
        maya_governance::limits::MIN_QUORUM_COINS,
        maya_governance::limits::MIN_TIMELOCK_BLOCKS,
        maya_governance::limits::MIN_UPGRADE_LEAD_BLOCKS,
        maya_governance::limits::MIN_VOTING_BLOCKS,
        maya_governance::params::MAX_CHANGES_PER_PROPOSAL,
        maya_governance::params::VALIDITY_RULE_LEAD_BLOCKS,
        maya_staking::MIN_COMMITTEE,
        maya_vm::config::MAX_MEMORY_PAGES,
        maya_vm::config::MAX_MODULE_BYTES,
        maya_vm::config::MAX_STACK_BYTES,
        maya_vm::config::PAGE_SIZE,
        maya_vm::depth::BOOKKEEPING_FUEL,
        maya_vm::depth::DEPTH_LIMIT_SLOTS,
        maya_vm::depth::FLOAT_VALUES,
        maya_vm::depth::FRAME_SLOTS,
        maya_vm::depth::INTERNAL_VALUES,
        maya_vm::depth::REWRITE_VALUES,
        maya_vm::gas::ARITY_FUEL,
        maya_vm::gas::CALL_BASE_FUEL,
        maya_vm::gas::CALL_OP_FUEL,
        maya_vm::gas::CODE_BYTE_FUEL,
        maya_vm::gas::CONTROL_FUEL,
        maya_vm::gas::EVENT_BYTE_FUEL,
        maya_vm::gas::FUNCTION_FUEL,
        maya_vm::gas::HOST_CALL_FUEL,
        maya_vm::gas::LOCAL_FUEL,
        maya_vm::gas::LOOP_ARITY_FUEL,
        maya_vm::gas::MEMORY_PAGE_FUEL,
        maya_vm::gas::STORAGE_COLD_READ_FUEL,
        maya_vm::gas::STORAGE_READ_BASE_FUEL,
        maya_vm::gas::STORAGE_READ_BYTE_FUEL,
        maya_vm::gas::STORAGE_WRITE_BASE_FUEL,
        maya_vm::gas::STORAGE_WRITE_BYTE_FUEL,
        maya_vm::gas::WARM_CODE_BYTE_FUEL,
        maya_vm::host::MAX_EVENTS,
        maya_vm::host::MAX_EVENT_BYTES,
        maya_vm::host::MAX_EVENT_TOPIC_BYTES,
        maya_vm::host::MAX_KEY_BYTES,
        maya_vm::host::MAX_VALUE_BYTES,
        maya_vm::host::RANDOMNESS_LEN,
        maya_vm::private::MAX_PRIVATE_PROOF_BYTES,
        maya_vm::private::PRIVATE_VERIFY_BASE_FUEL,
        maya_vm::private::PRIVATE_VERIFY_FUEL_PER_KIB,
        maya_vm::resources::RESOURCE_OP_FUEL,
        maya_vm::shape::MAX_CALLS_PER_FUNCTION,
        maya_vm::shape::MAX_CONTROL_PER_FUNCTION,
        maya_vm::shape::MAX_FUNCTIONS,
        maya_vm::shape::MAX_LOCALS_PER_FUNCTION,
        maya_vm::shape::MAX_TYPE_ARITY,
        maya_vm::zkml::MAX_ZKML_PROOF_BYTES,
        maya_vm::zkml::MAX_ZKML_PUBLIC_INPUTS,
        maya_vm::zkml::MAX_ZKML_VK_BYTES,
        maya_vm::zkml::ZKML_MODEL_ID_LEN,
        maya_vm::zkml::ZKML_PUBLIC_INPUT_BYTES,
        maya_vm::zkml::ZKML_VERIFY_BASE_FUEL,
        maya_vm::zkml::ZKML_VERIFY_FUEL_PER_BYTE,
        maya_vm::zkml::ZKML_VERIFY_FUEL_PER_PUBLIC_INPUT,
    ]
}

fn table() -> Vec<Row> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/constants.toml");
    let text = std::fs::read_to_string(path).expect("spec/constants.toml");
    let table: Table = toml::from_str(&text).expect("spec/constants.toml parses");
    assert_eq!(table.format, 1, "spec/constants.toml format");
    table.constant
}

/// Every disagreement between the table and the compiled values.
fn mismatches(rows: &[Row], compiled: &[Compiled]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut by_path: BTreeMap<&str, &Row> = BTreeMap::new();
    for row in rows {
        if by_path.insert(&row.path, row).is_some() {
            problems.push(format!("{} has two rows", row.path));
        }
    }
    // A path listed twice in compiled() would collapse in the map below and
    // hide a copy-paste slip; it is a problem of its own.
    let mut listed: BTreeMap<&str, &Compiled> = BTreeMap::new();
    for c in compiled {
        if listed.insert(c.0.as_str(), c).is_some() {
            problems.push(format!("{} is listed twice in compiled()", c.0));
        }
    }
    for (path, (_, ty, value)) in &listed {
        match by_path.get(path) {
            None => problems.push(format!(
                "{path} is compiled but has no row in spec/constants.toml"
            )),
            Some(row) if row.ty != *ty => {
                problems.push(format!("{path}: table type {}, compiled {ty}", row.ty))
            }
            Some(row) if row.value != *value => {
                problems.push(format!(
                    "{path}: table value {}, compiled {value}",
                    row.value
                ));
            }
            Some(_) => {}
        }
    }
    for path in by_path.keys() {
        if !listed.contains_key(path) {
            problems.push(format!(
                "{path} has a row but is not listed in this test's compiled()"
            ));
        }
    }
    problems
}

#[test]
fn every_row_equals_the_constant_the_node_compiles() {
    let compiled = compiled();
    let problems = mismatches(&table(), &compiled);
    if !problems.is_empty() {
        let mut rows = String::new();
        for (path, ty, value) in &compiled {
            rows.push_str(&format!(
                "
[[constant]]
path = \"{path}\"
type = \"{ty}\"
value = \"{value}\"
"
            ));
        }
        panic!(
            "spec/constants.toml disagrees with the compiled constants:
  {}

The compiled rows, to paste after review:
{rows}",
            problems.join(
                "
  "
            )
        );
    }
}

/// The check itself, attacked: a drifted value, a dropped row, an extra row,
/// a changed type and a duplicate are each caught, and nothing else is.
#[test]
fn drift_in_either_direction_is_caught() {
    let compiled = compiled();
    let honest: Vec<Row> = compiled
        .iter()
        .map(|(path, ty, value)| Row {
            path: path.clone(),
            ty: ty.clone(),
            value: value.clone(),
        })
        .collect();
    assert!(mismatches(&honest, &compiled).is_empty());

    let mut drifted = honest.clone();
    drifted[0].value.push('0');
    assert_eq!(mismatches(&drifted, &compiled).len(), 1, "value");

    let mut retyped = honest.clone();
    retyped[0].ty = "u128".into();
    assert_eq!(mismatches(&retyped, &compiled).len(), 1, "type");

    assert_eq!(mismatches(&honest[1..], &compiled).len(), 1, "dropped row");

    let mut extra = honest.clone();
    extra.push(Row {
        path: "maya_x::NOT_COMPILED".into(),
        ty: "u64".into(),
        value: "1".into(),
    });
    assert_eq!(mismatches(&extra, &compiled).len(), 1, "extra row");

    let mut twice = honest.clone();
    twice.push(honest[0].clone());
    assert_eq!(mismatches(&twice, &compiled).len(), 1, "duplicate row");

    let mut listed_twice = compiled.clone();
    listed_twice.push(compiled[0].clone());
    assert_eq!(
        mismatches(&honest, &listed_twice).len(),
        1,
        "duplicate compiled() entry"
    );
}
