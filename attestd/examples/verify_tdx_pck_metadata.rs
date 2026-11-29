//! Capture tool: fetch current Intel collateral for one raw TDX quote, verify
//! the quote against it, and write the verified PCK metadata next to the exact
//! collateral used.
//!
//! The collateral source (`PCCS_URL`, a caching service) is untrusted transport:
//! every document it returns is authenticated against Intel's pinned root by
//! `verify_tdx_pck_metadata`, which is the only thing that produces the
//! platform-instance identity. Nothing is written unless that succeeds.
//!
//! Usage: `verify_tdx_pck_metadata QUOTE_B64 OUTPUT_PREFIX`
//! writes `OUTPUT_PREFIX.collateral.json` and `OUTPUT_PREFIX.piid.json` (0600,
//! never overwriting an existing file).

use std::collections::BTreeMap;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use dcap_qvl::collateral::{CollateralClient, PHALA_PCCS_URL};
use dcap_qvl::http::{HttpClient, HttpResponse};
use gm_miner_attestd::tdx_pck_metadata::verify_tdx_pck_metadata;

/// Collateral transport that refuses anything below TLS 1.3.
#[derive(Clone)]
struct Tls13Http(reqwest::Client);

impl HttpClient for Tls13Http {
    async fn get(&self, url: &str) -> Result<HttpResponse> {
        let response = self.0.get(url).send().await?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .map(|(name, value)| {
                let value = value
                    .to_str()
                    .with_context(|| format!("invalid {name} header"))?;
                Ok::<_, anyhow::Error>((name.as_str().to_owned(), value.to_owned()))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        Ok(HttpResponse {
            status,
            headers,
            body: response.bytes().await?.to_vec(),
        })
    }
}

/// Append `suffix` to the whole prefix. `Path::with_extension` would instead
/// replace everything after the last dot of a dotted prefix.
fn with_suffix(prefix: &Path, suffix: &str) -> PathBuf {
    let mut name = prefix.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut arguments = std::env::args_os().skip(1);
    let quote_path = PathBuf::from(
        arguments
            .next()
            .context("usage: verify_tdx_pck_metadata QUOTE_B64 OUTPUT_PREFIX")?,
    );
    let output_prefix = PathBuf::from(arguments.next().context("output prefix is required")?);
    anyhow::ensure!(arguments.next().is_none(), "unexpected extra argument");
    let quote = STANDARD.decode(std::fs::read_to_string(quote_path)?.trim())?;
    let pccs_url = std::env::var("PCCS_URL").unwrap_or_else(|_| PHALA_PCCS_URL.to_owned());
    let client = reqwest::Client::builder()
        .min_tls_version(reqwest::tls::Version::TLS_1_3)
        .build()?;
    let collateral_client: CollateralClient<dcap_qvl::configs::DefaultConfig, Tls13Http> =
        CollateralClient::new(Tls13Http(client), pccs_url);
    let collateral = collateral_client.fetch(&quote).await?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    // The same in-memory collateral is verified and then written, so the file
    // on disk is exactly what authenticated this quote.
    let metadata = verify_tdx_pck_metadata(&quote, collateral.clone(), now)?;
    let collateral_path = with_suffix(&output_prefix, ".collateral.json");
    let metadata_path = with_suffix(&output_prefix, ".piid.json");
    for (path, contents) in [
        (&collateral_path, serde_json::to_vec_pretty(&collateral)?),
        (&metadata_path, serde_json::to_vec_pretty(&metadata)?),
    ] {
        let mut output = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("cannot create {}", path.display()))?;
        output.write_all(&contents)?;
    }
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "verified_at_unix: {now}")?;
    writeln!(stdout, "metadata: {}", metadata_path.display())?;
    writeln!(stdout, "collateral: {}", collateral_path.display())?;
    Ok(())
}
