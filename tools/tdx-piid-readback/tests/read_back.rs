//! Regression tests for the genuine Intel TDX PIID read-back example.
//! The only genuine evidence used here is dcap-qvl's public historical fixture.
//! Registries and registry signing keys are synthetic and marked as such.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "fixtures and explicit negative assertions intentionally fail hard in tests"
)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use dcap_qvl::QuoteCollateralV3;
use ed25519_dalek::{Signer as _, SigningKey};
use gm_miner_attestd::tee_evidence;
use kubetee_attestation_verifier as kv;
use serde_json::{json, Value};

#[path = "../src/main.rs"]
mod read_back;

const DCAP_NOW: u64 = 1_751_000_000;

fn dcap_fixture() -> (Vec<u8>, QuoteCollateralV3) {
    let quote = include_bytes!("../../../attestd/tests/fixtures/dcap/tdx_quote").to_vec();
    let collateral = serde_json::from_slice(include_bytes!(
        "../../../attestd/tests/fixtures/dcap/tdx_quote_collateral.json"
    ))
    .unwrap();
    (quote, collateral)
}

fn synthetic_signer() -> SigningKey {
    SigningKey::from_bytes(&[0x24; 32])
}

fn synthetic_public_key() -> String {
    URL_SAFE_NO_PAD.encode(synthetic_signer().verifying_key().to_bytes())
}

fn expectations<'a>(
    model: Option<&'a str>,
    record: Option<&'a str>,
) -> read_back::Expectations<'a> {
    expectations_with_floor(model, record, 1)
}

fn expectations_with_floor<'a>(
    model: Option<&'a str>,
    record: Option<&'a str>,
    min_revision: u64,
) -> read_back::Expectations<'a> {
    read_back::Expectations {
        model,
        record,
        min_revision,
    }
}

/// Re-sign `next` as revision `version` chained from `previous`.
fn chained_after(previous: &Value, mut next: Value, version: u64) -> Value {
    next["version"] = json!(version);
    next["chain"] = json!({
        "previous_transition_hash": previous["chain"]["transition_hash"].clone(),
    });
    sign_synthetic_revision(next)
}

/// A pre-cut-over revision: the same measurements, still ACTIVE, no identity.
/// This is the shape of the real archived history, valid only as history.
fn legacy_revision(identity_bearing: &Value) -> Value {
    let mut legacy = identity_bearing.clone();
    let record = legacy["records"][0].as_object_mut().unwrap();
    record.remove("machine_identity");
    record.remove("machine_custody");
    legacy
}

fn sign_synthetic_revision(mut document: Value) -> Value {
    document.as_object_mut().unwrap().remove("signature");
    let content = kv::content_hash(&document);
    let previous = document["chain"]["previous_transition_hash"]
        .as_str()
        .unwrap_or(kv::GENESIS_PREVIOUS)
        .to_string();
    let transition = kv::transition_hash(&content, &previous);
    document["chain"] = json!({
        "content_hash": content,
        "previous_transition_hash": previous,
        "transition_hash": transition,
    });
    let signature = synthetic_signer().sign(kv::envelope::jcs(&document).as_bytes());
    document["signature"] = json!({
        "alg": "ed25519",
        "key_id": "synthetic-read-back-test-key",
        "canonicalization": "RFC8785-without-signature-member",
        "sig": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
    });
    document
}

fn synthetic_signed_registry(
    metadata: &read_back::VerifiedMetadata,
    claims: &dcap_qvl::policy::QuoteClaims,
) -> Value {
    let piid = hex::encode(metadata.platform_instance_id().unwrap());
    let record = json!({
        "id": "synthetic-luxembourg-model-record",
        "model": "synthetic/model-only-for-read-back-test",
        "tee": "tdx",
        "status": "active",
        "measurements": read_back::observed_registers(claims).unwrap(),
        "machine_identity": {
            "schema": kv::TDX_MACHINE_IDENTITY_SCHEMA,
            "policy": "required",
            "active": [{
                "type": kv::TDX_PLATFORM_INSTANCE_ID_TYPE,
                "platform_instance_id": piid,
            }],
            "revoked": [],
            "capture": {
                "captured_at": "2025-01-01T00:00:00Z",
                "source": kv::TDX_IDENTITY_CAPTURE_SOURCE,
                "pck_ca": "platform-ca",
                "quote_sha256": metadata.quote_sha256(),
                "verifier": "intel-dcap",
            },
        },
        "machine_custody": {
            "custodian": "synthetic-read-back-inventory",
            "inventory_ref": "https://inventory.invalid/synthetic/read-back",
        },
    });
    sign_synthetic_revision(json!({
        "schema": kv::registry::REGISTRY_SCHEMA,
        "version": 1,
        "records": [record],
    }))
}

#[test]
fn genuine_quote_pins_piid_in_an_authenticated_matching_synthetic_registry() {
    let (quote, collateral) = dcap_fixture();
    let metadata =
        read_back::verify_current_metadata(&quote, collateral.clone(), DCAP_NOW).unwrap();
    let registry = synthetic_signed_registry(&metadata, metadata.claims());

    let verdict = read_back::read_back_for_test(
        &quote,
        collateral,
        &registry,
        &[],
        expectations(
            Some("synthetic/model-only-for-read-back-test"),
            Some("synthetic-luxembourg-model-record"),
        ),
        DCAP_NOW,
        &synthetic_public_key(),
    )
    .unwrap();

    assert_eq!(verdict.record_id, "synthetic-luxembourg-model-record");
    assert_eq!(
        verdict.model.as_deref(),
        Some("synthetic/model-only-for-read-back-test")
    );
    assert_eq!(verdict.registry_version, 1);
    assert_eq!(
        verdict.platform_instance_id,
        hex::encode(metadata.platform_instance_id().unwrap())
    );
    assert_eq!(verdict.quote_sha256, metadata.quote_sha256());
}

#[test]
fn fresh_quote_accepts_a_historical_capture_digest_when_piid_is_stable() {
    let (quote, collateral) = dcap_fixture();
    let metadata =
        read_back::verify_current_metadata(&quote, collateral.clone(), DCAP_NOW).unwrap();
    let mut registry = synthetic_signed_registry(&metadata, metadata.claims());
    let historical_digest = format!("sha256:{}", "00".repeat(32));
    assert_ne!(historical_digest, metadata.quote_sha256());
    registry["records"][0]["machine_identity"]["capture"]["quote_sha256"] =
        json!(historical_digest);
    let registry = sign_synthetic_revision(registry);

    read_back::read_back_for_test(
        &quote,
        collateral,
        &registry,
        &[],
        expectations(
            Some("synthetic/model-only-for-read-back-test"),
            Some("synthetic-luxembourg-model-record"),
        ),
        DCAP_NOW,
        &synthetic_public_key(),
    )
    .expect("fresh quote hashes change per request without changing the physical PIID");
}

#[test]
fn only_pinned_is_an_acceptable_identity_verdict() {
    for outcome in [
        kv::TdxIdentityMatch::Unpinned,
        kv::TdxIdentityMatch::Unavailable,
    ] {
        assert!(read_back::require_pinned(outcome).is_err());
    }
    assert_eq!(
        read_back::require_pinned(kv::TdxIdentityMatch::Pinned {
            platform_instance_id: "00112233445566778899aabbccddeeff".to_string(),
        })
        .unwrap(),
        "00112233445566778899aabbccddeeff"
    );
}

#[test]
fn missing_active_identity_is_rejected_even_when_a_revoked_legacy_record_names_the_piid() {
    let (quote, collateral) = dcap_fixture();
    let metadata =
        read_back::verify_current_metadata(&quote, collateral.clone(), DCAP_NOW).unwrap();
    let mut registry = synthetic_signed_registry(&metadata, metadata.claims());
    let mut revoked_legacy = registry["records"][0].clone();
    revoked_legacy["id"] = json!("revoked-legacy-like-piid-record");
    revoked_legacy["status"] = json!("revoked");
    let mut active_legacy = revoked_legacy.clone();
    active_legacy["id"] = json!("active-legacy-without-identity");
    active_legacy["status"] = json!("active");
    active_legacy
        .as_object_mut()
        .unwrap()
        .remove("machine_identity");
    active_legacy
        .as_object_mut()
        .unwrap()
        .remove("machine_custody");
    registry["records"] = json!([active_legacy, revoked_legacy]);
    let registry = sign_synthetic_revision(registry);

    let error = read_back::read_back_for_test(
        &quote,
        collateral,
        &registry,
        &[],
        expectations(None, Some("active-legacy-without-identity")),
        DCAP_NOW,
        &synthetic_public_key(),
    )
    .expect_err("legacy identity absence must never be accepted during mandatory-v2 cut-over");
    let message = format!("{error:#}");
    assert!(
        message.contains("machine_identity and machine_custody are required"),
        "{message}"
    );
}

#[test]
fn a_wrong_signed_active_identity_is_rejected() {
    let (quote, collateral) = dcap_fixture();
    let metadata =
        read_back::verify_current_metadata(&quote, collateral.clone(), DCAP_NOW).unwrap();
    let mut registry = synthetic_signed_registry(&metadata, metadata.claims());
    registry["records"][0]["machine_identity"]["active"][0]["platform_instance_id"] =
        json!("ffeeddccbbaa99887766554433221100");
    let registry = sign_synthetic_revision(registry);

    let error = read_back::read_back_for_test(
        &quote,
        collateral,
        &registry,
        &[],
        expectations(None, None),
        DCAP_NOW,
        &synthetic_public_key(),
    )
    .expect_err("a different active PIID must not authenticate this machine");
    assert!(format!("{error:#}").contains("no match"), "{error:#}");
}

#[test]
fn production_entry_point_uses_the_pinned_registry_key() {
    let (quote, collateral) = dcap_fixture();
    let metadata =
        read_back::verify_current_metadata(&quote, collateral.clone(), DCAP_NOW).unwrap();
    let registry = synthetic_signed_registry(&metadata, metadata.claims());

    let error = read_back::read_back(
        &quote,
        collateral,
        &registry,
        &[],
        expectations(None, None),
        DCAP_NOW,
    )
    .expect_err("a synthetic test key must not replace DEFAULT_SIGNING_KEY_B64URL");
    assert!(format!("{error:#}").contains("signature"), "{error:#}");
}

#[test]
fn expected_model_and_record_are_exact_guards() {
    let (quote, collateral) = dcap_fixture();
    let metadata =
        read_back::verify_current_metadata(&quote, collateral.clone(), DCAP_NOW).unwrap();
    let registry = synthetic_signed_registry(&metadata, metadata.claims());

    for (model, record) in [
        (
            Some("synthetic/other-model"),
            Some("synthetic-luxembourg-model-record"),
        ),
        (
            Some("synthetic/model-only-for-read-back-test"),
            Some("other-record"),
        ),
        (None, None),
    ] {
        let result = read_back::read_back_for_test(
            &quote,
            collateral.clone(),
            &registry,
            &[],
            expectations(model, record),
            DCAP_NOW,
            &synthetic_public_key(),
        );
        if model.is_none() {
            assert!(result.is_ok());
        } else {
            assert!(result.is_err(), "model={model:?}, record={record:?}");
        }
    }
}

#[test]
fn cli_requires_inputs_and_preserves_repeated_history_and_expectations() {
    use clap::Parser as _;

    assert!(read_back::Cli::try_parse_from(["read_back_tdx_piid"]).is_err());
    let cli = read_back::Cli::try_parse_from([
        "read_back_tdx_piid",
        "--quote-b64",
        "quote.b64",
        "--collateral",
        "collateral.json",
        "--registry",
        "current.json",
        "--registry-history",
        "previous.json",
        "--registry-history",
        "first.json",
        "--min-revision",
        "4",
        "--expect-model",
        "synthetic/model",
        "--expect-record",
        "record-id",
    ])
    .unwrap();
    assert_eq!(cli.quote_b64, PathBuf::from("quote.b64"));
    assert_eq!(cli.collateral, PathBuf::from("collateral.json"));
    assert_eq!(cli.registry, PathBuf::from("current.json"));
    assert_eq!(
        cli.registry_history,
        [PathBuf::from("previous.json"), PathBuf::from("first.json")]
    );
    assert_eq!(cli.min_revision, 4);
    assert_eq!(cli.expect_model.as_deref(), Some("synthetic/model"));
    assert_eq!(cli.expect_record.as_deref(), Some("record-id"));

    // The anti-rollback floor is mandatory: there is no implicit "any revision".
    assert!(read_back::Cli::try_parse_from([
        "read_back_tdx_piid",
        "--quote-b64",
        "quote.b64",
        "--collateral",
        "collateral.json",
        "--registry",
        "current.json",
    ])
    .is_err());
}

#[test]
fn stale_current_registry_cannot_replace_the_newer_verified_history_tip() {
    let (quote, collateral) = dcap_fixture();
    let metadata =
        read_back::verify_current_metadata(&quote, collateral.clone(), DCAP_NOW).unwrap();
    let current = synthetic_signed_registry(&metadata, metadata.claims());
    let mut latest = current.clone();
    latest["version"] = json!(2);
    latest["chain"]["previous_transition_hash"] = current["chain"]["transition_hash"].clone();
    let latest = sign_synthetic_revision(latest);

    let error = read_back::read_back_for_test(
        &quote,
        collateral,
        &current,
        &[&latest],
        expectations(None, None),
        DCAP_NOW,
        &synthetic_public_key(),
    )
    .expect_err("the selected current registry must equal the exact latest history member");
    assert!(
        format!("{error:#}").contains("exact latest verified history member"),
        "{error:#}"
    );
}

#[test]
fn older_signed_history_chains_to_the_current_registry_without_being_selectable() {
    let (quote, collateral) = dcap_fixture();
    let metadata =
        read_back::verify_current_metadata(&quote, collateral.clone(), DCAP_NOW).unwrap();
    let identity_bearing = synthetic_signed_registry(&metadata, metadata.claims());
    let legacy = legacy_revision(&identity_bearing);
    let first = sign_synthetic_revision(legacy.clone());
    let second = chained_after(&first, legacy, 2);
    let current = chained_after(&second, identity_bearing, 3);

    let verdict = read_back::read_back_for_test(
        &quote,
        collateral,
        &current,
        &[&second, &first],
        expectations_with_floor(None, Some("synthetic-luxembourg-model-record"), 3),
        DCAP_NOW,
        &synthetic_public_key(),
    )
    .expect("older revisions are history for the chain, never a selection source");

    assert_eq!(verdict.registry_version, 3);
    assert_eq!(
        verdict.transition_hash,
        current["chain"]["transition_hash"].as_str().unwrap()
    );
}

#[test]
fn the_operator_minimum_revision_rejects_an_otherwise_valid_older_registry() {
    let (quote, collateral) = dcap_fixture();
    let metadata =
        read_back::verify_current_metadata(&quote, collateral.clone(), DCAP_NOW).unwrap();
    let registry = synthetic_signed_registry(&metadata, metadata.claims());

    let error = read_back::read_back_for_test(
        &quote,
        collateral,
        &registry,
        &[],
        expectations_with_floor(None, None, 2),
        DCAP_NOW,
        &synthetic_public_key(),
    )
    .expect_err("a correctly signed revision below the required floor is a rollback");
    assert!(
        format!("{error:#}").contains("below the required minimum revision 2"),
        "{error:#}"
    );
}

#[test]
fn history_that_does_not_chain_into_the_current_registry_is_rejected() {
    let (quote, collateral) = dcap_fixture();
    let metadata =
        read_back::verify_current_metadata(&quote, collateral.clone(), DCAP_NOW).unwrap();
    let identity_bearing = synthetic_signed_registry(&metadata, metadata.claims());
    let legacy = legacy_revision(&identity_bearing);
    let served_first = sign_synthetic_revision(legacy.clone());
    let mut other = legacy;
    other["records"][0]["id"] = json!("a-different-first-revision");
    let other_first = sign_synthetic_revision(other);
    let current = chained_after(&other_first, identity_bearing, 2);

    let error = read_back::read_back_for_test(
        &quote,
        collateral,
        &current,
        &[&served_first],
        expectations_with_floor(None, None, 2),
        DCAP_NOW,
        &synthetic_public_key(),
    )
    .expect_err("a current registry must chain from the served previous revision");
    assert!(
        format!("{error:#}").contains("history spliced"),
        "{error:#}"
    );
}

#[test]
fn editing_signed_identity_metadata_without_resigning_is_rejected() {
    let (quote, collateral) = dcap_fixture();
    let metadata =
        read_back::verify_current_metadata(&quote, collateral.clone(), DCAP_NOW).unwrap();
    let mut registry = synthetic_signed_registry(&metadata, metadata.claims());
    registry["records"][0]["machine_identity"]["active"][0]["platform_instance_id"] =
        json!("ffeeddccbbaa99887766554433221100");

    let error = read_back::read_back_for_test(
        &quote,
        collateral,
        &registry,
        &[],
        expectations(None, None),
        DCAP_NOW,
        &synthetic_public_key(),
    )
    .expect_err("an unsigned identity edit must never reach PIID matching");
    assert!(format!("{error:#}").contains("signature 0"), "{error:#}");
}

#[test]
fn observed_registers_come_from_verified_tdx_claims() {
    let (quote, collateral) = dcap_fixture();
    let claims = tee_evidence::verify_signature_chain(&quote, collateral, DCAP_NOW).unwrap();
    tee_evidence::appraise(&claims, DCAP_NOW).unwrap();
    let report = tee_evidence::td_report(&claims.report).unwrap();

    let observed = read_back::observed_registers(&claims).unwrap();
    let expected: BTreeMap<String, String> = [
        ("mrtd", report.mr_td),
        ("rtmr0", report.rt_mr0),
        ("rtmr1", report.rt_mr1),
        ("rtmr2", report.rt_mr2),
        ("rtmr3", report.rt_mr3),
        ("mrconfigid", report.mr_config_id),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_string(), hex::encode(value)))
    .collect();

    assert_eq!(observed, expected);
    assert!(observed.values().all(|value| {
        value.len() == 96
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }));
}
