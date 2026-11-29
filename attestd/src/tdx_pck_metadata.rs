//! Export Intel PCK metadata only after the same quote verification and
//! appraisal used by the existing attestation paths. No certificate bytes or
//! caller-constructed claims can create the exported type directly.

use anyhow::{ensure, Context, Result};
use dcap_qvl::collateral::CollateralClient;
use dcap_qvl::config::{Config, ParsedCert as _, PckCa, X509Codec as _};
use dcap_qvl::configs::DefaultConfig;
use dcap_qvl::policy::QuoteClaims;
use dcap_qvl::quote::Quote;
use dcap_qvl::{intel, QuoteCollateralV3};
use serde::Serialize;
use sha2::{Digest as _, Sha256};

use crate::tee_evidence;

const PCK_CERT_CHAIN: u16 = 5;
const INTEL_DCAP: &str = "intel-dcap";

/// The exact Intel PCK CA class authenticated during quote verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum VerifiedPckCa {
    PlatformCa,
    ProcessorCa,
}

/// Authenticated PCK metadata in the registry capture's descriptor shape.
///
/// Fields and construction are private on purpose: only
/// [`verify_tdx_pck_metadata`] or [`fetch_and_verify_tdx_pck_metadata`] can
/// produce this value, after chain/signature verification and appraisal. It is
/// serializable for a later capture integration, deliberately not deserializable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifiedTdxPckMetadata {
    pck_ca: VerifiedPckCa,
    #[serde(skip_serializing_if = "Option::is_none")]
    platform_instance_id: Option<VerifiedPiid>,
    quote_sha256: String,
    verifier: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VerifiedPiid([u8; 16]);

impl Serialize for VerifiedPiid {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&hex::encode(self.0))
    }
}

impl VerifiedTdxPckMetadata {
    #[must_use]
    pub const fn pck_ca(&self) -> VerifiedPckCa {
        self.pck_ca
    }

    /// The verified raw 16-byte PIID. Hex encoding occurs only when serialized.
    #[must_use]
    pub fn platform_instance_id(&self) -> Option<&[u8; 16]> {
        self.platform_instance_id.as_ref().map(|piid| &piid.0)
    }

    #[must_use]
    pub fn quote_sha256(&self) -> &str {
        &self.quote_sha256
    }

    #[must_use]
    pub const fn verifier(&self) -> &'static str {
        self.verifier
    }
}

/// Fetch collateral and export metadata using the same path and caller clock as
/// [`tee_evidence::verify_quote`].
///
/// # Errors
/// Returns an error if fetching, quote verification, appraisal, exact Intel CA
/// classification, or PIID/CA consistency validation fails.
pub async fn fetch_and_verify_tdx_pck_metadata(
    collateral: &CollateralClient,
    quote: &[u8],
) -> Result<VerifiedTdxPckMetadata> {
    let bundle = tee_evidence::fetch_collateral(collateral, quote).await?;
    let now = tee_evidence::unix_now()?;
    verify_tdx_pck_metadata(quote, bundle, now)
}

/// Verify and appraise a quote with supplied collateral at caller-selected
/// `now`, then export its authenticated PCK metadata.
///
/// # Errors
/// Returns no metadata when any verification, appraisal, retained-chain parsing,
/// issuer classification, or CA/PIID consistency check fails.
pub fn verify_tdx_pck_metadata(
    quote: &[u8],
    collateral: QuoteCollateralV3,
    now: u64,
) -> Result<VerifiedTdxPckMetadata> {
    // Mirror dcap-qvl 0.6.3 verify.rs:777-787 before moving the bundle into
    // verification. `Some`, including an empty string, is authoritative; only
    // `None` selects the quote's own certification data.
    let selected_chain = retain_selected_pck_chain(quote, &collateral)?;
    let claims = tee_evidence::verify_signature_chain(quote, collateral, now)?;
    tee_evidence::appraise(&claims, now)?;
    metadata_from_verified(quote, &claims, &selected_chain)
}

fn retain_selected_pck_chain(
    raw_quote: &[u8],
    collateral: &QuoteCollateralV3,
) -> Result<Vec<Vec<u8>>> {
    if let Some(pem_chain) = &collateral.pck_certificate_chain {
        return decode_pem_chain(pem_chain.as_bytes());
    }
    let quote = Quote::parse(raw_quote).context("parse quote to retain embedded PCK chain")?;
    ensure!(
        quote.inner_cert_type() == PCK_CERT_CHAIN,
        "quote does not embed a PCK certificate chain"
    );
    decode_pem_chain(quote.inner_cert_data())
}

fn decode_pem_chain(input: &[u8]) -> Result<Vec<Vec<u8>>> {
    x509_parser::pem::Pem::iter_from_buffer(input)
        .map(|entry| {
            entry
                .map(|pem| pem.contents)
                .context("parse retained PCK certificate chain")
        })
        .collect()
}

fn metadata_from_verified(
    quote: &[u8],
    claims: &QuoteClaims,
    chain: &[Vec<u8>],
) -> Result<VerifiedTdxPckMetadata> {
    let leaf = chain
        .first()
        .context("verified PCK selection contains no leaf")?;
    let ca = exact_pck_ca(leaf)?;
    let raw_piid = intel::parse_pck_extension(leaf)
        .context("parse verified PCK extension")?
        .platform_instance_id;
    let platform_instance_id = classify_verified_piid(
        ca,
        raw_piid.as_deref(),
        claims.platform.pck.platform_instance_id,
    )?;
    let pck_ca = match ca {
        PckCa::Platform => VerifiedPckCa::PlatformCa,
        PckCa::Processor => VerifiedPckCa::ProcessorCa,
    };
    Ok(VerifiedTdxPckMetadata {
        pck_ca,
        platform_instance_id: platform_instance_id.map(VerifiedPiid),
        quote_sha256: format!("sha256:{}", hex::encode(Sha256::digest(quote))),
        verifier: INTEL_DCAP,
    })
}

fn exact_pck_ca(leaf_der: &[u8]) -> Result<PckCa> {
    <DefaultConfig as Config>::X509::from_der(leaf_der)
        .context("parse verified PCK leaf")?
        .pck_ca()
        .context("verified PCK leaf has an unknown Intel PCK CA issuer")
}

fn classify_verified_piid(
    ca: PckCa,
    raw_piid: Option<&[u8]>,
    verified_piid: Option<[u8; 16]>,
) -> Result<Option<[u8; 16]>> {
    match ca {
        PckCa::Platform => {
            let raw = raw_piid.context("Platform CA PCK has no platform instance ID")?;
            ensure!(raw.len() == 16, "Platform CA PIID is not 16 bytes");
            let verified =
                verified_piid.context("dcap-qvl did not authenticate the Platform CA PIID")?;
            ensure!(
                raw == verified.as_slice(),
                "verified and retained Platform CA PIIDs disagree"
            );
            Ok(Some(verified))
        }
        PckCa::Processor => {
            ensure!(raw_piid.is_none(), "Processor CA PCK contains a PIID");
            ensure!(
                verified_piid.is_none(),
                "dcap-qvl reports a PIID for Processor CA"
            );
            Ok(None)
        }
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "synthetic classifier tests fail hard")]
mod tests {
    use dcap_qvl::config::PckCa;

    #[test]
    fn synthetic_ca_piid_matrix_fails_closed_without_quote_verification() {
        let piid = [0x5a_u8; 16];
        assert_eq!(
            super::classify_verified_piid(PckCa::Platform, Some(&piid), Some(piid)).unwrap(),
            Some(piid)
        );
        assert!(super::classify_verified_piid(PckCa::Processor, None, None)
            .unwrap()
            .is_none());

        // There is no genuine signed Processor CA quote/collateral vector. Only
        // these synthetic classifier cases exercise Processor CA absence; they
        // are not end-to-end quote verification tests.
        for result in [
            super::classify_verified_piid(PckCa::Platform, None, None),
            super::classify_verified_piid(PckCa::Platform, Some(&piid[..15]), None),
            super::classify_verified_piid(PckCa::Platform, Some(&piid), None),
            super::classify_verified_piid(PckCa::Processor, Some(&[]), None),
            super::classify_verified_piid(PckCa::Processor, None, Some(piid)),
        ] {
            assert!(result.is_err());
        }
    }

    #[test]
    fn issuer_classifier_rejects_unknown_and_malformed_certificates_parser_only() {
        // Parser-only classification tests, deliberately not quote verification.
        let non_intel = include_bytes!("../tests/fixtures/kubetee/test_ca.der");
        assert!(super::exact_pck_ca(non_intel).is_err());
        assert!(super::exact_pck_ca(b"not DER").is_err());
    }
}
