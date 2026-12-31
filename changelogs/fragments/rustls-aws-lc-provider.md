# TLS crypto provider migrated from ring to aws-lc-rs (PQ-capable); local aws-lc-sys override

## Provider migration (ring → aws-lc-rs)

- `rustls` and `tokio-rustls` features switched from `ring` to
  `aws_lc_rs`. The three call sites that used the deprecated
  `rustls::crypto::ring::default_provider()` — the process-wide default
  installed by `utils::network::ensure_crypto_provider` (reqwest runs
  `rustls-no-provider`, so the app installs the provider) and the
  `supported_verify_schemes()` lists in the SSL and Cobalt Strike beacon
  scanners — now use `rustls::crypto::aws_lc_rs::default_provider()`.
- `ring`'s provider has no post-quantum key-exchange groups (hence the
  upstream deprecation); aws-lc-rs provides hybrid ML-KEM groups, so the
  framework's TLS transports (reqwest HTTP clients, raw rustls scanners,
  tokio-rustls) are now PQ-capable by default where the peer negotiates it.
- `cargo check` is warning-clean (the three
  "`ring::default_provider`: no support for post-quantum algorithms"
  warnings are gone); `cargo test --bin rustsploit` passes (711 tests).
- Build note: the first build now compiles the vendored AWS-LC C sources
  via `aws-lc-sys` (cmake/cc required — already in the documented build
  deps); measured ~11 minutes cold on this host, incremental after.

## Local aws-lc-sys override (development, reverted before v0.8.5)

- During development `Cargo.toml` briefly carried a `[patch.crates-io]`
  entry pinning `aws-lc-sys` to a pristine crates.io 0.48.0 tree extracted
  at `../aws-lc-sys-0.48.0` (sibling of this repo). The patch section was
  removed again before v0.8.5: `Cargo.lock` resolves `aws-lc-sys` 0.48.0
  from the crates.io registry like every other dependency, and no sibling
  directory is required to build.
- The offline lockfile re-resolution that accompanied the override had
  downgraded two wasm-only transitive deps (`wasip2`, `wit-bindgen`);
  they do not participate in the linux build, and
  `cargo update -p wasip2 -p wit-bindgen` with network access restores
  them if wasm targets are ever needed.
