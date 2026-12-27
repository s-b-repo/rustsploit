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

## Local aws-lc-sys override (development)

- `Cargo.toml` carries a `[patch.crates-io]` entry pinning `aws-lc-sys`
  to the pristine crates.io 0.48.0 release extracted at
  `../aws-lc-sys-0.48.0` (sibling of this repo; archive sha256 was
  verified against the previous lockfile checksum). `Cargo.lock`
  resolves `aws-lc-sys` from that path, and builds compile it from there
  — edit that tree to iterate on aws-lc-sys changes.
- Revert: remove the `[patch.crates-io]` section and run
  `cargo update -p aws-lc-sys` to return to the registry release.
- Caveats: builds now require the sibling directory to exist at that
  relative path. The offline lockfile re-resolution also downgraded two
  wasm-only transitive deps (`wasip2`, `wit-bindgen`) whose newer
  metadata was not in the local index cache; they do not participate in
  the linux build, and `cargo update -p wasip2 -p wit-bindgen` with
  network access restores them if wasm targets are needed.
