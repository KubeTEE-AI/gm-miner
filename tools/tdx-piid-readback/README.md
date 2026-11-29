# tdx-piid-readback

Read-back check for a published Intel TDX machine-identity pin.

Given one raw TDX quote, the Intel collateral for it and the signed KubeTEE
measurements registry, `read_back_tdx_piid` prints `VERDICT PINNED` only when
all of the following hold. Anything else is a non-zero exit with the reason.

1. The quote verifies against the collateral up to Intel's pinned root and
   passes appraisal at the current time (`gm-miner-attestd`, the same path the
   miner uses).
2. The registry and every `--registry-history` document carry a valid Ed25519
   signature under the built-in KubeTEE registry key. There is no key override.
3. The documents form one transition chain and `--registry` is its latest
   member, at or above `--min-revision`.
4. The six launch registers **taken from the verified quote** (`MRTD`,
   `RTMR0-3`, `MRCONFIGID`) match exactly one active record of `--registry`.
5. That record pins the platform-instance ID (PIID) of the verified Intel
   Platform CA PCK certificate: `policy: required`, the PIID in `active`, not
   in `revoked`.

`--expect-model` and `--expect-record` additionally require the selected
record's exact `model` and `id`.

## What it does not show

- **Freshness.** The tool does not check the quote's `report_data`. Bind the
  quote to your own nonce when you capture it.
- **The container image, launch arguments or model weights.** They are not
  part of the TDX launch registers of these guests.
- **Exclusive custody of the machine.** A PIID names an Intel platform
  instance; who can reach that machine is outside the quote.
- **Trust in the collateral source.** Collateral is untrusted input here and
  is authenticated by step 1, wherever it was fetched from.

## Usage

```bash
# 1. Fetch current collateral for a captured quote and verify it (TLS 1.3 only).
#    Run from the gm-miner workspace root. Writes <prefix>.collateral.json and
#    <prefix>.piid.json, mode 0600, never overwriting an existing file.
cargo run -p gm-miner-attestd --example verify_tdx_pck_metadata -- \
  quote.b64 /path/to/out-prefix

# 2. Read the pin back against the signed registry.
cd tools/tdx-piid-readback
cargo run -- \
  --quote-b64 quote.b64 \
  --collateral /path/to/out-prefix.collateral.json \
  --registry tee-measurements-registry.json \
  --registry-history tee-measurements-registry-v3.json \
  --min-revision 4 \
  --expect-model moonshotai/kimi-k3.1-pro
```

`--registry-history` may be repeated. History documents only extend the
verified chain; records are never selected from them.

## Layout

This crate is its own Cargo workspace with its own lockfile, so the miner
workspace manifest, `Cargo.lock` and `cargo deny` source policy are unaffected
and nothing here ships in the miner image.

It links the KubeTEE verifier policy crate by path and therefore builds only
inside the KubeTEE monorepo, where `kubetee-attestation-verifier` is checked out
next to `gm-miner`:

```text
kubetee/
├── gm-miner/tools/tdx-piid-readback/   # this crate
└── kubetee-attestation-verifier/       # path dependency
```

## Tests

```bash
cargo test            # 14 tests
cargo clippy --all-targets -- -D warnings
```

The tests use the public `dcap-qvl` sample quote and collateral under
`attestd/tests/fixtures/dcap/` and a synthetic registry signed with a throwaway
key. No production quote, identity or key is in this repository.
