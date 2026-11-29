#![expect(
    clippy::unwrap_used,
    reason = "test fixtures intentionally fail hard on malformed local values"
)]

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use dcap_qvl::QuoteCollateralV3;
use gm_miner_attestd::tdx_pck_metadata::{verify_tdx_pck_metadata, VerifiedPckCa};
use gm_miner_attestd::tee_evidence;
use sha2::{Digest as _, Sha256};

const DCAP_NOW: u64 = 1_751_000_000;
const KUBETEE_NOW: u64 = 1_793_789_636;

fn dcap_fixture() -> (Vec<u8>, QuoteCollateralV3) {
    let quote = include_bytes!("fixtures/dcap/tdx_quote").to_vec();
    let collateral =
        serde_json::from_slice(include_bytes!("fixtures/dcap/tdx_quote_collateral.json")).unwrap();
    (quote, collateral)
}

fn kubetee_fixture() -> (Vec<u8>, QuoteCollateralV3) {
    let attestation: serde_json::Value =
        serde_json::from_slice(include_bytes!("fixtures/kubetee/attestation.json")).unwrap();
    let quote = STANDARD
        .decode(attestation["quote"].as_str().unwrap())
        .unwrap();
    let collateral =
        serde_json::from_slice(include_bytes!("fixtures/kubetee/collateral.json")).unwrap();
    (quote, collateral)
}

fn assert_verified_platform_metadata(
    quote: &[u8],
    collateral: QuoteCollateralV3,
    now: u64,
) -> gm_miner_attestd::tdx_pck_metadata::VerifiedTdxPckMetadata {
    // Independently authenticate and appraise the fixture. In particular, the
    // expected PIID comes from dcap-qvl's verified claims, never a literal in
    // this test or an unverified certificate parser.
    let claims = tee_evidence::verify_signature_chain(quote, collateral.clone(), now).unwrap();
    tee_evidence::appraise(&claims, now).unwrap();
    let expected_piid = claims.platform.pck.platform_instance_id;
    assert!(expected_piid.is_some(), "fixture must be Platform CA");

    let metadata = verify_tdx_pck_metadata(quote, collateral, now).unwrap();
    assert_eq!(metadata.pck_ca(), VerifiedPckCa::PlatformCa);
    assert!(matches!(metadata.platform_instance_id(), actual if actual == expected_piid.as_ref()));
    assert_eq!(metadata.verifier(), "intel-dcap");

    let expected_digest = format!("sha256:{}", hex::encode(Sha256::digest(quote)));
    assert_eq!(metadata.quote_sha256(), expected_digest);
    let descriptor = serde_json::to_value(&metadata).unwrap();
    assert_eq!(descriptor["pck_ca"], "platform-ca");
    assert_eq!(descriptor["quote_sha256"], expected_digest);
    assert_eq!(descriptor["verifier"], "intel-dcap");
    assert!(descriptor.get("verified").is_none());
    let exported_piid = descriptor["platform_instance_id"].as_str().unwrap();
    assert_eq!(exported_piid.len(), 32);
    assert!(exported_piid
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()));
    // Compare without printing the production-derived PIID on failure.
    assert!(matches!(exported_piid, actual if actual == hex::encode(expected_piid.unwrap())));
    metadata
}

#[test]
fn unmodified_public_dcap_fixture_exports_only_verified_metadata() {
    let (quote, collateral) = dcap_fixture();
    assert_verified_platform_metadata(&quote, collateral, DCAP_NOW);
}

#[test]
fn historical_kubetee_quote_and_collateral_export_verified_metadata() {
    let (quote, collateral) = kubetee_fixture();
    assert_verified_platform_metadata(&quote, collateral, KUBETEE_NOW);
}

#[test]
fn absent_collateral_chain_uses_the_quote_embedded_selection() {
    let (quote, mut collateral) = dcap_fixture();
    collateral.pck_certificate_chain = None;
    let metadata = verify_tdx_pck_metadata(&quote, collateral, DCAP_NOW).unwrap();
    assert_eq!(metadata.pck_ca(), VerifiedPckCa::PlatformCa);
}

#[test]
fn an_empty_supplied_chain_does_not_fall_back_to_the_quote() {
    let (quote, mut collateral) = dcap_fixture();
    collateral.pck_certificate_chain = Some(String::new());
    assert!(verify_tdx_pck_metadata(&quote, collateral, DCAP_NOW).is_err());
}

#[test]
fn tampering_with_historical_collateral_exports_no_metadata() {
    let (quote, mut collateral) = kubetee_fixture();
    collateral.tcb_info = collateral.tcb_info.replacen("\"TDX\"", "\"SGX\"", 1);
    assert!(verify_tdx_pck_metadata(&quote, collateral, KUBETEE_NOW).is_err());
}

#[test]
fn tampering_with_the_historical_raw_quote_exports_no_metadata() {
    let (mut quote, collateral) = kubetee_fixture();
    // A TDINFO byte inside the signed report, not framing that could merely
    // make the input undecodable: the quote signature itself must stop export.
    quote[100] ^= 1;
    assert!(verify_tdx_pck_metadata(&quote, collateral, KUBETEE_NOW).is_err());
}
