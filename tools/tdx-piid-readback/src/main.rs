use std::collections::BTreeMap;
#[cfg(not(test))]
use std::io::Write as _;
#[cfg(not(test))]
use std::path::Path;
use std::path::PathBuf;

use anyhow::{bail, ensure, Context as _, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, SecondsFormat};
#[cfg(not(test))]
use clap::Parser as _;
use dcap_qvl::policy::QuoteClaims;
use dcap_qvl::QuoteCollateralV3;
use gm_miner_attestd::tdx_pck_metadata::{
    verify_tdx_pck_metadata, VerifiedPckCa, VerifiedTdxPckMetadata,
};
use gm_miner_attestd::tee_evidence;
use kubetee_attestation_verifier as kv;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};

/// Copy the six registry selection registers out of verified TDX claims.
///
/// # Errors
/// Returns an error if the verified claims contain an SGX rather than TDX report.
pub fn observed_registers(claims: &QuoteClaims) -> Result<BTreeMap<String, String>> {
    let report = tee_evidence::td_report(&claims.report)?;
    Ok([
        ("mrtd", report.mr_td),
        ("rtmr0", report.rt_mr0),
        ("rtmr1", report.rt_mr1),
        ("rtmr2", report.rt_mr2),
        ("rtmr3", report.rt_mr3),
        ("mrconfigid", report.mr_config_id),
    ]
    .into_iter()
    .map(|(name, register)| (name.to_string(), hex::encode(register)))
    .collect())
}

/// Mandatory-v2 local read-back arguments. There is deliberately no signing
/// key override, network endpoint, environment-file, or output-writing flag.
#[derive(Debug, clap::Parser)]
#[command(
    name = "read_back_tdx_piid",
    about = "Verify a fresh TDX quote and require a signed active PIID pin"
)]
pub struct Cli {
    /// File containing base64 for the exact current raw TDX quote.
    #[arg(long)]
    pub quote_b64: PathBuf,
    /// File containing untrusted DCAP `QuoteCollateralV3` JSON for that quote.
    #[arg(long)]
    pub collateral: PathBuf,
    /// Exact latest signed measurements registry to select records from.
    #[arg(long)]
    pub registry: PathBuf,
    /// Other signed registry revisions (older ones) supplied so the transition
    /// chain is verified from them up to `--registry`. Never a selection source.
    #[arg(long)]
    pub registry_history: Vec<PathBuf>,
    /// Lowest acceptable registry revision (anti-rollback floor). Required: a
    /// correctly signed but older revision is a rollback, never a fallback.
    #[arg(long)]
    pub min_revision: u64,
    /// Require the selected signed record's exact model string.
    #[arg(long)]
    pub expect_model: Option<String>,
    /// Require the selected signed record's exact id.
    #[arg(long)]
    pub expect_record: Option<String>,
}

/// Verified Intel PCK metadata plus the claims authenticated for the same raw
/// quote, collateral and clock.
pub struct VerifiedMetadata {
    descriptor: VerifiedTdxPckMetadata,
    claims: QuoteClaims,
}

impl VerifiedMetadata {
    #[must_use]
    pub fn claims(&self) -> &QuoteClaims {
        &self.claims
    }

    #[must_use]
    pub const fn pck_ca(&self) -> VerifiedPckCa {
        self.descriptor.pck_ca()
    }

    #[must_use]
    pub fn platform_instance_id(&self) -> Option<&[u8; 16]> {
        self.descriptor.platform_instance_id()
    }

    #[must_use]
    pub fn quote_sha256(&self) -> &str {
        self.descriptor.quote_sha256()
    }
}

/// Run the attestd Intel PCK verifier, then retain the claims authenticated for
/// the same raw quote, collateral and clock. The pinned metadata type
/// deliberately has no claims field, so the registers are taken from a second
/// full signature-chain verification and appraisal of the same bytes, never
/// from an untrusted certificate, relay JSON or registry document.
///
/// # Errors
/// Returns an error if quote/PCK verification or appraisal fails at `now`.
pub fn verify_current_metadata(
    quote: &[u8],
    collateral: QuoteCollateralV3,
    now: u64,
) -> Result<VerifiedMetadata> {
    let descriptor = verify_tdx_pck_metadata(quote, collateral.clone(), now)?;
    let claims = tee_evidence::verify_signature_chain(quote, collateral, now)?;
    tee_evidence::appraise(&claims, now)?;
    Ok(VerifiedMetadata { descriptor, claims })
}

#[derive(Clone, Copy, Debug)]
pub struct Expectations<'a> {
    pub model: Option<&'a str>,
    pub record: Option<&'a str>,
    /// Lowest acceptable revision of the selected registry. Deliberately has
    /// no default: every caller states the floor it requires.
    pub min_revision: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ReadBack {
    pub registry_version: u64,
    pub content_hash: String,
    pub transition_hash: String,
    pub record_id: String,
    pub model: Option<String>,
    pub platform_instance_id: String,
    pub quote_sha256: String,
}

fn utc_iso(now: u64) -> Result<String> {
    let seconds = i64::try_from(now).context("verification clock exceeds RFC3339 range")?;
    DateTime::from_timestamp(seconds, 0)
        .map(|time| time.to_rfc3339_opts(SecondsFormat::Secs, true))
        .context("verification clock is outside the RFC3339 range")
}

fn authenticate_latest_registry(
    registry: &Value,
    history: &[&Value],
    min_revision: u64,
    signing_key_b64url: &str,
) -> Result<(u64, String, String)> {
    let current_version = registry
        .get("version")
        .and_then(Value::as_u64)
        .context("current registry version is absent or not an integer")?;
    let documents: Vec<&Value> = std::iter::once(registry)
        .chain(history.iter().copied())
        .collect();
    for (index, document) in documents.iter().enumerate() {
        kv::verify_registry_signature(document, signing_key_b64url)
            .with_context(|| format!("registry signature {index} is invalid"))?;
    }
    // Older revisions are legitimate chain history, so the library floor is
    // NOT applied to the served set: it rejects every served revision below
    // it, which would refuse the very history being verified. The operator
    // floor is enforced below on the single revision records are taken from.
    let (latest_version, latest_content, latest_transition) =
        kv::verify_history(&documents, None).context("registry history rejected")?;
    let (current_content, current_transition, _) =
        kv::verify_chain_links(registry).context("current registry chain rejected")?;
    ensure!(
        latest_version == current_version
            && latest_content == current_content
            && latest_transition == current_transition,
        "current registry is not the exact latest verified history member"
    );
    ensure!(
        latest_version >= min_revision,
        "registry revision {latest_version} is below the required minimum revision {min_revision}"
    );
    Ok((latest_version, latest_content, latest_transition))
}

fn typed_collateral(metadata: &VerifiedMetadata) -> Result<kv::VerifiedTdxCollateral> {
    let pck_ca = match metadata.pck_ca() {
        VerifiedPckCa::PlatformCa => kv::TdxPckCa::PlatformCa,
        VerifiedPckCa::ProcessorCa => kv::TdxPckCa::ProcessorCa,
    };
    let piid = metadata.platform_instance_id().map(hex::encode);
    ensure!(
        metadata.descriptor.verifier() == "intel-dcap",
        "unexpected verified Intel collateral source"
    );
    kv::VerifiedTdxCollateral::from_verified_intel_pck(
        pck_ca,
        piid.as_deref(),
        metadata.quote_sha256(),
        kv::TdxCollateralVerifier::IntelDcap,
    )
    .context("verified Intel PCK metadata is inconsistent")
}

/// Return the authenticated PIID only for an explicit identity pin.
///
/// # Errors
/// Rejects both legacy `Unpinned` and Processor-CA `Unavailable` outcomes.
pub fn require_pinned(matched: kv::TdxIdentityMatch) -> Result<String> {
    match matched {
        kv::TdxIdentityMatch::Pinned {
            platform_instance_id,
        } => Ok(platform_instance_id),
        kv::TdxIdentityMatch::Unpinned => {
            bail!("registry record is UNPINNED; mandatory TDX identity is absent")
        }
        kv::TdxIdentityMatch::Unavailable => {
            bail!("TDX identity is UNAVAILABLE; only Pinned is accepted")
        }
    }
}

fn read_back_with_key(
    quote: &[u8],
    collateral: QuoteCollateralV3,
    registry: &Value,
    history: &[&Value],
    expectations: Expectations<'_>,
    now: u64,
    signing_key_b64url: &str,
) -> Result<ReadBack> {
    let metadata = verify_current_metadata(quote, collateral, now)?;
    let current_digest = format!("sha256:{}", hex::encode(Sha256::digest(quote)));
    ensure!(
        metadata.quote_sha256() == current_digest,
        "verified metadata does not bind the current raw quote"
    );
    let collateral = typed_collateral(&metadata)?;
    let (registry_version, content_hash, transition_hash) = authenticate_latest_registry(
        registry,
        history,
        expectations.min_revision,
        signing_key_b64url,
    )?;

    let observed = observed_registers(metadata.claims())?;
    let records = kv::registry_records(registry).context("registry records rejected")?;
    let now_iso = utc_iso(now)?;
    let selected = kv::match_any_active_record_with_identity(&observed, &records, &now_iso)
        .context("no active measurement-matching registry record")?;
    let evidence = json!({"quote": STANDARD.encode(quote)});
    let matched = kv::match_tdx_machine_identity(selected, &evidence, Some(&collateral))
        .context("TDX machine identity rejected")?;
    let platform_instance_id = require_pinned(matched)?;

    if let Some(expected) = expectations.record {
        ensure!(
            !expected.is_empty() && selected.id == expected,
            "selected record id does not match --expect-record"
        );
    }
    let selected_index = records
        .iter()
        .position(|candidate| std::ptr::eq(candidate, selected))
        .context("selected registry record has no source index")?;
    let raw_record = registry["records"]
        .get(selected_index)
        .context("selected registry record has no signed JSON source")?;
    let model = match raw_record.get("model") {
        None => None,
        Some(Value::String(model)) => Some(model.clone()),
        Some(_) => bail!("selected registry record model is not a string"),
    };
    if let Some(expected) = expectations.model {
        ensure!(
            !expected.is_empty() && model.as_deref() == Some(expected),
            "selected record model does not match --expect-model"
        );
    }
    Ok(ReadBack {
        registry_version,
        content_hash,
        transition_hash,
        record_id: selected.id.clone(),
        model,
        platform_instance_id,
        quote_sha256: metadata.quote_sha256().to_string(),
    })
}

/// Verify fresh Intel evidence, authenticate the exact latest registry, and
/// require its selected measurement record to pin the stable physical PIID.
///
/// # Errors
/// Returns an error for invalid inputs, verification failure, registry/history
/// authentication failure, no match, guard mismatch, or any non-`Pinned` result.
pub fn read_back(
    quote: &[u8],
    collateral: QuoteCollateralV3,
    registry: &Value,
    history: &[&Value],
    expectations: Expectations<'_>,
    now: u64,
) -> Result<ReadBack> {
    read_back_with_key(
        quote,
        collateral,
        registry,
        history,
        expectations,
        now,
        kv::registry::DEFAULT_SIGNING_KEY_B64URL,
    )
}

/// Test-only entry point: identical to [`read_back`] except the registry
/// signing key is the caller's synthetic one, never the pinned production key.
///
/// # Errors
/// Returns the same errors as [`read_back`].
#[cfg(test)]
pub fn read_back_for_test(
    quote: &[u8],
    collateral: QuoteCollateralV3,
    registry: &Value,
    history: &[&Value],
    expectations: Expectations<'_>,
    now: u64,
    synthetic_signing_key_b64url: &str,
) -> Result<ReadBack> {
    read_back_with_key(
        quote,
        collateral,
        registry,
        history,
        expectations,
        now,
        synthetic_signing_key_b64url,
    )
}

#[cfg(not(test))]
fn read_json(path: &Path) -> Result<Value> {
    let bytes = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("invalid JSON in {}", path.display()))
}

#[cfg(not(test))]
fn read_back_paths(cli: &Cli, now: u64) -> Result<ReadBack> {
    let quote_text = std::fs::read_to_string(&cli.quote_b64)
        .with_context(|| format!("cannot read {}", cli.quote_b64.display()))?;
    let quote = STANDARD
        .decode(quote_text.trim())
        .with_context(|| format!("invalid raw quote base64 in {}", cli.quote_b64.display()))?;
    let collateral_bytes = std::fs::read(&cli.collateral)
        .with_context(|| format!("cannot read {}", cli.collateral.display()))?;
    // This is only untrusted serialized input. No identity is taken until the
    // actual Intel quote/PCK verification and appraisal above succeeds.
    let collateral: QuoteCollateralV3 = serde_json::from_slice(&collateral_bytes)
        .with_context(|| format!("invalid QuoteCollateralV3 in {}", cli.collateral.display()))?;
    let registry = read_json(&cli.registry)?;
    let history: Vec<Value> = cli
        .registry_history
        .iter()
        .map(|path| read_json(path))
        .collect::<Result<_>>()?;
    let history_refs: Vec<&Value> = history.iter().collect();
    read_back(
        &quote,
        collateral,
        &registry,
        &history_refs,
        Expectations {
            model: cli.expect_model.as_deref(),
            record: cli.expect_record.as_deref(),
            min_revision: cli.min_revision,
        },
        now,
    )
}

#[cfg(not(test))]
fn main() -> Result<()> {
    let cli = Cli::parse();
    let now = tee_evidence::unix_now()?;
    let verdict = read_back_paths(&cli, now)?;
    let mut output = std::io::stdout().lock();
    writeln!(output, "VERDICT PINNED")?;
    writeln!(output, "registry_version={}", verdict.registry_version)?;
    writeln!(output, "content_hash={}", verdict.content_hash)?;
    writeln!(output, "transition_hash={}", verdict.transition_hash)?;
    writeln!(output, "record={}", verdict.record_id)?;
    if let Some(model) = verdict.model {
        writeln!(output, "model={model}")?;
    }
    writeln!(
        output,
        "platform_instance_id={}",
        verdict.platform_instance_id
    )?;
    writeln!(output, "current_quote_sha256={}", verdict.quote_sha256)?;
    Ok(())
}
