# Rustsploit — Comprehensive Feature & Improvement TODO

**Updated: 2026-12-22** — Re-verified against current `src/` and `.github/workflows/`. Stale entries (already fixed items, CI/CD, checkpoint tenant scoping, uncapped HTTP body reads, `ws.rs` frame limits, `async_tls.rs` timeout, `bruteforce.rs`/`subdomain_scanner.rs` spawn gating) have been updated to match the code.

---

## 🔴 CRITICAL FIXES (Remaining)

### 1. HTTP Body Read without Cap — Systemic (S1)
**Status:** ✅ Fixed — 0 raw `.text().await` / `.bytes().await` calls remain under `src/modules/`.
The last 5 uncapped sites (`cobaltstrike_beacon_scanner.rs`, `api_schema_extractor.rs`, `reverse_proxy_mapper.rs`, `tech_stack_fingerprint.rs`, and `couchdb_bruteforce.rs`) now read through `read_http_body_capped` / `read_http_body_text_capped`.

### 2. Spawn Storm — Systemic (S2, S3)
- `bruteforce.rs` (`run_bruteforce_with_abort`) — ✅ Fixed (permit acquired before `spawn_scoped`)
- `creds/utils.rs` (`run_mass_scan`) — ✅ Closed (file deleted in v0.5.1; scheduler owns fan-out)
- `subdomain_scanner.rs` — ✅ Fixed (permit acquired before `tokio::spawn`)
- `ipmi_enum_exploit.rs:289,317-324` — ❌ Unfixed (`FuturesUnordered` acquires permit inside spawn)

### 3. TLS Verify Bypass by Default — Systemic (S4)
**Status:** Centralized but still default-off. Zero hardcoded `.danger_accept_invalid_certs(true)` remain in `src/modules/`; call sites honor `!get_global_strict_tls()`, but `GLOBAL_STRICT_TLS` in `src/utils/network.rs:892` still defaults to `false`.

### 4. DNS Rebinding Window — Systemic (S5)
**Status:** ❌ Unfixed — `zte_zxv10_h201l_rce_authenticationbypass.rs:160` and 16 other sites in `src/modules/` still resolve via `to_socket_addrs()` rather than pinning resolved `SocketAddr`s; `src/ws.rs` also notes modules opening their own sockets re-resolve.

### 5. Mutex Poison Silent Recovery — Systemic (S7)
**Status:** ❌ Unfixed — 102 `.into_inner()` recoveries remain across `src/` (including `src/output.rs`, `src/context.rs`, `src/rate_limit.rs`, `src/ws.rs`, `src/scheduler.rs`, `src/utils/network.rs`, `src/utils/wordlist.rs`). `src/cred_store.rs` and `src/loot.rs` have already migrated to `tokio::sync::RwLock`.

---

## 🔴 SPECIFIC HIGH/MEDIUM AUDIT ITEMS (Verified 2026-12-22)

| ID | Module | Issue | Status | Notes |
|----|--------|-------|--------|-------|
| H1 | `cert_transparency.rs:26,81` | Unbounded body from crt.sh | ✅ Fixed | `MAX_CRTSH_BODY = 64 MiB` via `read_http_body_capped` |
| H2 | `mysql_sqli.rs:52,79-82` | `Vec` allocation from untrusted u24 | ✅ Fixed | Clamped at `MAX_MYSQL_PKT = 1 MiB` (minor: allocates eagerly before read) |
| H3 | `bruteforce.rs:1025,1058` | Per-combo `tokio::spawn` storm | ✅ Fixed | Permit acquired before `spawn_scoped` |
| H4 | `creds/utils.rs` | Mass-scan unbounded spawn | ✅ Closed | File deleted in v0.5.1; scheduler owns fan-out |
| H5 | `ws.rs:24-27,285-286` | WS frame buffered before size check | ✅ Fixed | `max_frame_size` (1 MiB) and `max_message_size` (4 MiB) configured |
| M1 | `cred_store.rs` | Plaintext credentials on disk | 🟡 Partial | Optional Argon2id + ChaCha20-Poly1305 via `RUSTSPLOIT_CRED_PASSPHRASE`; still plaintext when unset |
| M2 | `loot.rs` | Parent symlink TOCTOU on `loot_dir` | 🟡 Hardened | Canonicalizes `loot_dir` on init and re-verifies canonical path on write + `O_NOFOLLOW` + `create_new(true)`; full dir-fd/`openat` still open |
| M3 | `output.rs:73,83,96,109,335` | Mutex-poison silent recovery | ❌ Unfixed | Needs repo-wide poison policy decision |
| M4 | `target.rs` `resolve_domain_all` | DNS resolution unbounded `Vec` | ✅ Fixed | Bounded at `MAX_RESOLVED_IPS = 16` with `tracing::warn!` |
| M5 | `async_tls.rs:21,136-154` | TLS handshake without timeout | ✅ Fixed | `DEFAULT_TLS_HANDSHAKE_TIMEOUT = 15s` (all 7 external callers also timed) |
| M6 | `port_scanner.rs` `get_ports` | Eager 65K-element Vec | ✅ Fixed | `PortRange::ports()` streams lazily |
| M7 | `mongobleed.rs:316-382` | 50K loop no rate limit/cap | 🟡 Partial | `MAX_TOTAL_LEAKED = 100 MiB`, `MAX_MONGO_RESPONSE = 16 MiB`, `MAX_DECOMPRESS = 64 MiB` fixed; pacing via `ctx.rate_limit` still open |
| M8 | `http_flood.rs:217-264`, `native/network.rs:378` | Concurrency clamp / `JoinSet` | ❌ Unfixed | `ensure_dos_capacity` returns unclamped workers on error and permits >4096 when `RLIMIT_NOFILE` is high |

---

## ✅ ALREADY FIXED (Verified in Current Codebase)

### Silent Finding Loss — FIXED
| Module | Fix Applied |
|--------|-------------|
| `api_attack_suite.rs` | Lines 472-489: pushes all `report.findings` → `outcome.findings` |
| `redis_bruteforce.rs` | Lines 252-266, 337-342, 482-494: pushes findings in subnet/single mode |
| `avtech/cve_2024_7029...rs` | Lines 269-274: pushes Finding; guards shell with `is_batch_mode()` |
| `nginx_pwner.rs` | Pushed findings via `outcome.findings.push()` |
| `camxploit/exploit.rs` | Pushes `FindingKind::Note` for brand/streams |
| `tomcat/cve_2025_24813_tomcat_put_rce.rs` | Pushes `FindingKind::Vulnerable` |
| `apache_modssl_bypass...rs` | Pushes `FindingKind::Vulnerable` |
| `arista_ngfw_disclose.rs` | Matches body read, `continue` on error |
| `vmware/vcenter_backup_rce.rs` | Pushes Finding on successful attack |
| `vmware/vcenter_file_read.rs` | Pushes `FindingKind::Vulnerable` with file list |
| `tplink/tplink_wdr740n_path_traversal.rs` | Mutable outcome, pushes Finding |
| `drupal11_pathdisclose...rs` | Pushes Finding in `if leak` branch |
| `sap_netweaver_rce...rs` | Tracks `rce_confirmed` flag across phases |
| `zimbra_sqli_auth_bypass...rs` | Pushes Finding on genuine extraction |
| `api_endpoint_scanner/*.rs` | Threads `Arc<Mutex<Vec<Finding>>>` through pipeline |
| `wp_user_enum.rs` | oEmbed disclosure pushes Finding + adds to `users` |
| `bruteforce.rs::run_subnet_bruteforce` | Returns hits for callers to push |
| `sharepoint_doc_harvest.rs` | Registration name fixed to bare leaf |

### False Positives — FIXED
| Module | Fix Applied |
|--------|-------------|
| `acti_camera_default.rs` | Lines 230-267: `match` on send/body read; requires positive success signal |
| `ruijie_reyee_ssrf...rs` | Uses OAST callback / unique marker |
| `ruijie_rsr_router_ci...rs` | Only `uid=`/`gid=`/`root=` markers |
| `tenda_cp3_rce...rs` | Requires validated response |
| `magnusbilling_ssrf...rs` | Lines 64-65: requires `root:` + `:/bin/` + `:/root:` |
| `libvnc_websocket_overflow.rs` | Resolves host before guard |
| `tightvnc_decompression_bomb.rs` | Resolves host before guard |
| `acti_camera_default.rs` | HTTP errors `continue` instead of aborting |
| `h3c_oem_kvm_bruteforce.rs` | Returns tri-state: Success/AuthFailed/Error(retryable) |
| `null_syn_exhaustion.rs` | Returns Err if no source IP |
| `vcenter_backup_rce.rs` | Propagates error or returns `Ok(false)` |
| `snare/cookie_dos.rs` | Distinguishes cap error from connection close |
| `sharepoint_doc_harvest.rs` | Matches write Result |
| `ssh_bruteforce.rs` | Maps auth rejection → `AuthFailed` |
| `zte_zxv10...rs` | `.write().create().truncate()` + temp file |
| `pluck_upload.rs` | Removes `!cookie_str.is_empty()` |
| `http_basic_bruteforce.rs` | Probes unauth first; 2xx-after-401 = success |
| `reolink_rce...rs` | Embeds canary, verifies output |
| `xiongmai_xm530.rs` | Validates protocol response header |
| `cowrie/llm_prompt_injection.rs` | Returns verdict; pushes Finding only on leak |
| `cowrie/ssrf_ipv6.rs` | Returns verdict from live mode |
| `geth_dos...rs` | Parses version, compares against patched |
| `dionaea/mysql_sqli.rs` | Compares injected vs baseline |
| `catkiller...rs` | Requires observed crash |
| `jenkins_2_441_lfi.rs` | Requires "No such agent" signature |
| `php/cve_2025_51373...rs` | Embeds canary, verifies |
| `wsus/cve_2025_59287...rs` | Requires "BinaryFormatter"/"SerializationException" |
| `apache_modssl_bypass...rs` | Verifies bypass actually works |

### Panic/OOM — FIXED
| Module | Fix Applied |
|--------|-------------|
| `clipbucket_rce...rs` | Line 120: `marker[marker.len().saturating_sub(8)..]` |
| `fortinet_bruteforce.rs` | Line 113: `txt.chars().take(80).collect::<String>()` |
| `citrix/citrixbleed2.rs` | Clamps to char boundary |
| `erlang_otp_ssh_rce...rs` | `if packet_length < 1 { bail!() }` |
| `libssh_auth_bypass...rs` | Same fix |
| `freepbx_cmdi.rs` | `body.chars().take(500).collect()` |
| `bruteforce.rs` streaming | Uses `read_http_body_capped` now |
| HTTP client | `read_http_body_capped()` standard helper |

### Error Swallowing / Logic — FIXED
| Module | Fix Applied |
|--------|-------------|
| `module.rs build_run_context` | Line: `rc.module_path = self.module_path.clone()` |
| `pq_channel.rs` | Line 691-696: Compares request ek vs authorized ek (constant-time) |
| `pq_channel.rs` | Lines 718-735: Implements mutual ML-KEM auth (server decapsulates) |
| `shell.rs` | Passes `Some(ModuleConfig::default())` for `run -j` |
| `ws.rs` SSRF filter | Re-runs checks inline (partial fix) |
| `checkpoint.rs` | ✅ Fixed — tenant-scoped under `checkpoints/tenants/<sha256-prefix>/` |
| `port_scanner.rs` findings lock | Poisoned `Mutex` was silently dropped via `if let Ok(mut guard)` (findings vanished from the summary); now surfaced |
| `port_scanner.rs` `scan_tcp` | `take_error()` returning `Err` was read as "no socket error" — a failed probe counted as an open port. Timeout/read/write failures are now logged instead of skipped, and `if let Ok(..)` chains replaced with `match` |
| `utils/target.rs` `normalize_target` | A non-URL target was silently dropped by `if let Ok(url)`; now falls through to the IP/CIDR branches with a `tracing::debug!` record |

---

## 🏗 ARCHITECTURAL WORK (In Progress)

### Native Module Migration: COMPLETE
**Status:** all 504 registered modules are native — `run(&ModuleCtx) -> Result<ModuleOutcome>`.
The 2-arg legacy macro arm survives only as an unused shim (see `docs/Module-Development.md` § Legacy Shape).

### Planned Features (from docs/Roadmap.md)
| Feature | Status |
|---------|--------|
| Instant config profiles (`--config`, `set config`, `run --config`) | ✅ Done (`src/cli.rs`, `src/profiles.rs`, `src/main.rs`, `src/shell.rs`, `src/commands/mod.rs`, `src/scheduler.rs`) |
| HTML and SARIF v2.1.0 export | ✅ Done (`src/export.rs`, `src/shell.rs`, `src/ws.rs`, `src/mcp/tools.rs` — secrets redacted) |
| Session/Handler (`multi/handler`) | Foundations done (`src/sessions.rs`, `sessions` command) — interaction/listeners remain |
| Post-exploitation category | ✅ Done (`post/linux_sudo_enum`, `post/windows_pe_enum`) |
| Network pivoting | Foundations done (`src/socks.rs`) — routing through sessions remains |
| Nmap import (`db_import`) | ✅ Done (`src/nmap_import.rs`) |

### Arcticalopex REST API Wiring (P0-1) — ✅ DONE (v0.5.1)
`src/api.rs` ships the full `/api/*` REST surface behind the PQ middleware:
modules/runs, target, options, creds (+search/import/clear), hosts/notes,
services, workspace(s), loot, jobs, spool, results, export. See
`docs/API-Server.md`.

---

## 🔬 BUG-BOUNTY DRIVEN MODULE GAPS

Source: engagement gap analyses under `reports/` (the former `_analysis/` corpus).

| Pattern | Module Needed | Priority | Status |
|---------|---------------|----------|--------|
| M365 GetCredentialType user enum | `scanners/m365_userenum` (generalize) | High | ✅ Shipped (`m365_userenum_scanner`) |
| JWT alg-confusion (RS256→HS256) | `exploits/webapps/jwt_alg_confusion.rs` | High | Partial — `jwt_analyzer` ships; alg-confusion attack open |
| Apple Sign-In aud confusion | `exploits/webapps/apple_id_aud_confusion.rs` | Medium | Open |
| PostMessage wildcard interception | `exploits/webapps/postmessage_intercept.rs` | Medium | Open |
| Source map disclosure | Extend `scanners/sourcemap_scanner` | Medium | ✅ Shipped (`source_map_scanner`) |
| Dangling CNAME / SDT | `scanners/subdomain_takeover_scanner` (mass-scan) | High | ✅ Shipped |
| AEM / Helix probes | `scanners/aem_scanner`, `scanners/helix_scanner` | Medium | Open |
| Mobile/APK static analysis | `scanners/apk_static_analysis` wrapper | Medium | Open |
| WebView → Native bridge | `exploits/mobile/webview_bridge.rs` | Low | Open |

---

## 📋 ADDITIONAL GAPS FOUND DURING CODE REVIEW

### 1. Testing Infrastructure Gaps
- **CI/CD pipeline** — ✅ Shipped (`.github/workflows/`: `ci.yml`, `security.yml`, `bug-hunt.yml`, `code-quality.yml`, `release.yml`, `release-notes.yml`, `nightly.yml`)
- **Integration tests** — `tests/` smoke/execution/registry/wire/shell/target suites exist; no Docker Compose target lab yet
- **No property-based testing** — No proptest for parser modules
- **No fuzzing** — No cargo-fuzz / libFuzzer for protocol parsers

### 2. Documentation Gaps
- **No architecture decision records (ADRs)** — No `docs/adr/` directory
- **No module authoring video/tutorial** — Only written docs
- **No API client SDKs** — No Python/Go/TypeScript clients for PQ REST/WS
- ~~**API-Server.md** doesn't document all endpoints~~ — **Fixed** (full route tables incl. `/api/run`; `src/api.rs` remains the source of truth)

### 3. Configuration Gaps
- **Instant config profiles** — ✅ Shipped (`--config <file.toml>`, `set config <file>`, `run --config <file>`)
- **Prescan tools** — masscan/zmap support but no auto-install helpers
- **No full config schema validation on startup** — `options.rs` validates individual framework keys; no global JSON schema file check

### 4. Security Hardening Gaps
- **Credential store plaintext** — 🟡 Optional encryption via `RUSTSPLOIT_CRED_PASSPHRASE`; plaintext default remains (M1)
- ~~**WS frame size check after buffering**~~ — ✅ Fixed (`max_frame_size`/`max_message_size` in `src/ws.rs`) (H5)
- ~~**DNS resolution unbounded**~~ — ✅ Fixed (`MAX_RESOLVED_IPS = 16` in `src/utils/target.rs`) (M4)
- ~~**TLS handshake no timeout**~~ — ✅ Fixed (`DEFAULT_TLS_HANDSHAKE_TIMEOUT = 15s` in `src/native/async_tls.rs`) (M5)
- ~~**Checkpoints not tenant-scoped**~~ — ✅ Fixed (`checkpoints/tenants/<sha256-prefix>/` in `src/checkpoint.rs`)
- **PQ middleware IP-map cap** — ✅ Fixed (`MAX_TRACKED_IPS = 10_000` in `src/pq_middleware.rs`)
- **Picker ANSI sanitization & `EINTR` handling** — ✅ Fixed (`src/utils/picker.rs`, `src/native/termios.rs`)

### 5. Module Coverage Gaps (from Module-Catalog.md)
| Category | Missing |
|----------|---------|
| ~~**Post-Exploitation**~~ | ✅ `post/` category exists (`linux_sudo_enum`, `windows_pe_enum`) — expand |
| **Container/K8s** | K8s API, Containerd, CRI-O, Kubelet |
| **Cloud** | AWS IAM, GCP IAM, Azure AD, CloudFormation |
| **AI/ML** | ✅ Ollama (`ollama_scan`, `ollama_unauth_api`), vLLM (`vllm_scan`, `vllm_unauth_api`), MLflow (`mlflow_scan`), Ray (`ray_dashboard_scan`, `ray_unauth_rce`) shipped; remaining: Kubeflow, Triton |
| **Supply Chain** | SBOM, Signing, Provenance, CI/CD (GitHub Actions, GitLab) |
| **IoT/OT** | PLC, HMI, SCADA, Modbus, BACnet, OPC-UA, DLMS/COSEM |

### 6. Performance/Observability Gaps
- **No metrics/telemetry** — No Prometheus metrics, no OpenTelemetry
- **No structured logging** — Only `tracing` with basic env filter
- **No health check endpoints** — API has `/health` but no detailed readiness/liveness
- **No distributed tracing** — No Jaeger/Zipkin integration

### 7. CLI/UX Gaps
- **No command aliases** — `use` → `u`, `setg` → `sg`, `background` → `bg`
- **No syntax highlighting** — Module output not colored/structured
- **No session recording/playback** — No mkcast/asciicast integration
- **No config profiles** — Can't save/load `setg` profiles

### 8. MCP/API Gaps
- **No OpenAPI/Swagger spec** — REST API not self-documenting
- ~~**MCP resource templates**~~ — ✅ Done (`rustsploit:///module/{path}`, `rustsploit:///modules/{category}`, `rustsploit:///host/{ip}`)
- ~~**No MCP structured outputs / prompts / remote transport**~~ — ✅ Done (`structuredContent` + output schemas + tool annotations, 4 built-in prompts, Streamable HTTP `--mcp-http`, generated per-module options table for `module_info`)
- **WebSocket event filtering** — Can't subscribe to specific event types
- **No API rate limit dashboard** — No per-tenant usage visualization

### 9. Export/Reporting Gaps
- ~~**No HTML report template**~~ — ✅ Done (`export html <file>`, self-contained XSS-escaped report with secrets redacted)
- ~~**No SARIF export**~~ — ✅ Done (`export sarif <file>`, SARIF v2.1.0 with secrets redacted)
- **No ATT&CK mapping** — Findings not tagged with technique IDs
- **No compliance reports** — No PCI-DSS/NIST/ISO 27001 control mapping

### 10. Native Module/Code Gaps
- ~~**`tommy.rs`**~~ — ✅ Documented (interactive walkthrough guide for `tommy` shell command)
- ~~**`async_tls.rs` TLS handshake timeout**~~ — ✅ Fixed (15s timeout) (M5)
- **`rate_limit.rs`** — No per-IP handshake rate limit for non-API mode
- **`prescan.rs`** — No auto-install for masscan/zmap
- ~~**`context.rs` `cache_insert`**~~ — ✅ Takes `&mut HashMap` (caller holds lock); `batch_cache()` race fixed
- **`rdp.rs` `parse_x224_cc`** — ✅ Restored `data.len() < 11` guard
- **`native/io.rs`** — Now centralizes `#[cfg(unix)]` `O_NOFOLLOW` / `ELOOP` constants so safe modules do not reference `libc::` directly

---

## 📋 FIX PRIORITY MATRIX (Current)

| Phase | Task | Impact | Effort | Status |
|-------|------|--------|--------|--------|
| 1 | Specific audit findings (H1–H5, M4–M6) | Critical | High | ✅ Fixed (M1/M2/M7 partial; M3/M8 open) |
| 2 | Systemic S1 (uncapped HTTP reads) | Critical | High | ✅ Fixed (0 remaining in `src/modules/`) |
| 3 | Native module migration | Critical | High | ✅ Complete |
| 4 | REST API wiring | High | Medium | ✅ Complete |
| 5 | Instant config profiles (`--config`) | Medium | Low | ✅ Complete |
| 6 | HTML & SARIF v2.1.0 export | Medium | Medium | ✅ Complete |
| 7 | CI/CD pipeline | High | Medium | ✅ Complete |
| 8 | Remaining systemic S2/S4/S5/S7 | High | High | Open |
| 9 | Session/handler & pivoting | High | High | Foundations only |
| 10 | Module coverage gaps | Medium | High | Ongoing |

---

## 📊 VERIFICATION SUMMARY

| Category | Status |
|----------|--------|
| Specific Audit Findings (H1–H5, M1–M8) | **8 fixed**, **3 partial** (M1, M2, M7), **2 open** (M3, M8) |
| Systemic Patterns (S1–S7) | **S1 fixed**, **S2/S3 mostly fixed** (`ipmi_enum_exploit.rs` open), **S4/S5/S7 open** |
| Native Module Migration | **Complete** (all registered modules native) |
| CI/CD Pipeline | **Shipped** (`.github/workflows/`) |
| Instant Config Profiles | **Shipped** (`--config`, `set config`, `run --config`) |
| HTML & SARIF v2.1.0 Export | **Shipped** (secrets redacted; shell, WS/API, MCP) |
| Untracked WIP Audit Note (2026-12-22) | Remaining logic notes documented during audit in `ollama_scan.rs`, `mlflow_scan.rs`, `ollama_unauth_api.rs`, `ray_dashboard_scan.rs`, `vllm_scan.rs`, `ray_unauth_rce.rs`, `bluetooth/attack_all.rs`, `bluetooth/fastpair_attack.rs` (missing `normalize_target`/`prompt_only`/strict response validation) — not modified in this pass |

---

*Last verified: 2026-12-22.*