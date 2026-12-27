# Bad-Pattern Catalogue

> **`scripts/audit-bad-patterns.sh` is the executable form of this catalogue** —
> 190 regex checks applied across `src/`. It prints per-pattern hit counts and
> offending lines; `--strict` exits non-zero on any hit in the strict sections.
>
> ```sh
> scripts/audit-bad-patterns.sh                                  # whole tree, report only
> scripts/audit-bad-patterns.sh --strict                         # gate: exit 1 on any strict hit
> scripts/audit-bad-patterns.sh --strict --files <changed.rs …>  # gate a change / PR
> scripts/audit-bad-patterns.sh --section H                      # run a single section
> ```
>
> Dated whole-tree snapshots live in `reports/audit-report.md`.

A complete checklist of patterns that must not appear in module code. Every
entry has:

- **Pattern (regex)** — what the audit script (and `grep -E`) finds
- **Why it's bad** — what concretely goes wrong if it slips in
- **Fix** — the explicit alternative

CI / pre-merge review treats any non-zero strict count as a hard failure.

> **Exemptions.** The only sanctioned exemption marker is an inline
> `// audit-allow: <reason>` comment on the offending line — visible,
> reviewable, and grep-able. `#[allow(...)]` attributes remain banned (C1):
> they suppress the compiler, not just the audit.

> **Scope.** Module code under `src/modules/exploits/`, `src/modules/scanners/`,
> `src/modules/creds/`, `src/modules/osint/`, `src/modules/post/`,
> `src/modules/plugins/`. The
> framework's own DoS / payload-generation crates have legitimate `unsafe`
> blocks and raw socket calls that this catalogue does not constrain.

---

## A. Panicking error handling — banned outright

| # | Pattern (regex) | Why bad | Fix |
|---|---|---|---|
| A1 | `\.unwrap\(\)` | Panics on `Err`/`None`, takes the whole shell down. | Match explicitly or use `?` with `anyhow::Context`. |
| A2 | `\.expect\(` | Same as `.unwrap()` plus a static message. | `with_context(\|\| format!("...{}...", info))`. |
| A3 | `\.unwrap_or_default\(\)` | Silently turns `Err` into `T::default()` — body becomes `""`, status becomes `0`. Lies about what happened on the wire. | Match arms returning `Err(anyhow!(...))` or propagate via `?` with `Context`. |
| A4 | `\.unwrap_or\(` (**tracked by review, not regex-gated**) | Regex cannot distinguish `Option::unwrap_or` (a legitimate documented default — 866 legacy sites, mostly port/display fallbacks) from `Result::unwrap_or` (silent error-swallowing). Gating it blind would flood the matrix and train people to ignore it. | On `Result`: propagate with `?` (A3 already bans `.unwrap_or_default()`). On `Option`: the fallback must be self-documenting (`unwrap_or(443)`, `unwrap_or("-")`), never a bare `""`/`"?"` hiding a missing value. |
| A5 | `\.unwrap_or_else\(` (**tracked by review, not regex-gated**) | Same as A4 (238 legacy sites). | Match arms with explicit None handling when the fallback computes or hides a failure. |
| A6 | `\.parse\(\)\.unwrap`, `\.parse::<[^>]+>\(\)\.unwrap` | Parse failures panic. | `parse().with_context(\|\| format!("parse {} as {}", input, "u16"))?`. |
| A7 | `\.try_into\(\)\.unwrap` | TryFrom failures panic. | `try_into().with_context(\|\| ...)?`. |
| A8 | `\.first\(\)\.unwrap`, `\.last\(\)\.unwrap`, `\.next\(\)\.unwrap`, `\.iter\(\)…\.unwrap` | Iterator end-of-stream panics. | `match it.next() { Some(x) => x, None => return Err(anyhow!("...")) }`. |
| A9 | `\.chars\(\)\.next\(\)\.unwrap`, `\.split\([^)]*\)\.next\(\)\.unwrap` | Empty-string panics. | Same as A8. |
| A10 | `\.position\(.*\)\.unwrap`, `\.iter\(\)\.find\(.*\)\.unwrap` | Search-miss panics. | Match on `Option`. |
| A11 | `\.read_to_string\(.*\)\.unwrap` | I/O failure panics. | `with_context(\|\| format!("read {}", path))?`. |
| A12 | `\.lock\(\)\.unwrap` | Poison panics. | Use `tokio::sync::Mutex` (no poison) or match on the `PoisonError` and either reset or surface. |
| A13 | `\.expect_err`, `\.unwrap_err` | Same panic shape, on the Err side. | Match the `Result` directly. |
| A14 | `panic!\(`, `unreachable!\(`, `todo!\(`, `unimplemented!\(` | Unconditional crash. | Return `Result::Err` with a descriptive message. |
| A15 | `\bassert!\(`, `\bassert_eq!\(`, `\bassert_ne!\(` | Production panic on bad input. | Validate at the boundary and return `Err`. Reserve assertions for tests under `#[cfg(test)]`. |
| A16 | `\bdebug_assert!\(`, `\bdebug_assert_eq!\(`, `\bdebug_assert_ne!\(` | Same panic shape as A15 with the added trap that the check vanishes in release builds — an invariant that only holds in debug is not an invariant. | Validate at the boundary and return `Err`. Debug assertions belong in tests only. |
| A17 | `\bprocess::(abort\|exit)\(`, `#\[should_panic` | `process::exit` bypasses destructors and the framework's output spool (the shell never learns the module died); `#[should_panic]` on production code turns "always panics" into a passing contract. | Return `Err` / `ExitCode` from the entry point. `#[should_panic]` is test-only. (Baselined exception: the CLI entry in `src/main.rs`.) |
| A18 | `\.join\([^)]*\)\.unwrap\(\)`, `\.pop\(\)\.unwrap\(\)`, `\.to_str\(\)\.unwrap\(\)`, `from_utf8\([^)]*\)\.unwrap\(\)`, `\.remove\([^)]*\)\.unwrap\(\)` | Named sub-patterns of A1 for the chained calls whose failure is easiest to miss in review (thread joins, UTF-8 conversions, map removals). | `?` with `Context`, or match the `Option`/`Result` explicitly. |

## B. Silent error swallowing — banned outright

| # | Pattern | Why bad | Fix |
|---|---|---|---|
| B1 | `Err\(_\)` (anonymous) | Drops the error value. Even on `tokio::time::error::Elapsed`, the `Display` impl ("deadline has elapsed") tells the operator *why* the call failed. | `Err(e) => mprintln!("{} timed out: {}", "[-]".red(), e)`. |
| B2 | `Err\(_[a-zA-Z]\w*\)` (underscore-prefixed binding) | Same as B1 — the leading `_` is a "compiler shut up about unused" hack. | Bind without the underscore and `format!` it. |
| B3 | `if let Err\(_` | Same as B1. | Capture the error. |
| B4 | `if let Ok\(` (no `else`) | Drops `Err` silently — the module reports success even though the host was unreachable. | `match …` with explicit `Err(e) => return Err(anyhow!("{:#}", e))`. |
| B5 | `let\s+_\s*=` | Discards a `Result`. The function "succeeded" because nothing checked. | `if let Err(e) = … { mprintln!(…) }` or `?`. |
| B6 | `let\s+_[a-zA-Z]\w*\s*=.*\.await` | The `_<name>` prefix suppresses unused warnings on a side-effect call. The result is propagated via `?`, so the binding adds nothing. | Bare `func(...).await?;` (no `let`). |
| B7 | `\.map_err\(\|_\|`, `\.or_else\(\|_\|` | Throws away the original error type. | Capture the error and wrap it: `.map_err(\|e\| anyhow!("...: {}", e))`. |
| B8 | `\.to_str\(\)\.ok\(\)` | Header-value utf8 failure becomes `None` and then `""` via `.unwrap_or("")` — the swallow is invisible. | `crate::utils::header_string(headers, "name")` (returns `"<non-utf8>"` sentinel for non-utf8 — the swallow shows up). |
| B9 | `\.json\([^)]*\)\.await\.ok\(\)`, `\.send\(\)\.await\.ok\(\)`, `\.text\(\)\.await\.ok\(\)` | Discards transport / decode errors. | `match …await { Ok(v) => …, Err(e) => mprintln!(…); return Ok(()); }` |
| B10 | Underscore-prefixed function parameter (`fn foo(_x: \&T)`) | Suppresses "unused parameter" warning instead of using it. Remove the parameter from the signature, or actually reference it in the body. | If the parameter is genuinely needed by the trait/API contract, use it in a `tracing::trace!` or assert. Otherwise remove it. |

## C. Compiler-warning-suppression — banned outright

| # | Pattern | Why bad | Fix |
|---|---|---|---|
| C1 | `#\[allow\(` | Hides real lints (`dead_code`, `unused_imports`, `clippy::*`). If the code is dead, delete it; if a warning is wrong, fix the *cause*. | Remove the attribute and address the underlying warning. |
| C2 | `#\[deny\(` | Project-wide lint-policy belongs in `Cargo.toml` / `[lints]`, not per-module. | Move to crate root. |
| C3 | `#\[ignore\b` | Skipped tests rot. | Delete the test or fix it. |
| C4 | `#\!\[allow\(`, `#\!\[deny\(` | Crate-level forms evade the item-level C1/C2 patterns (`#![…]` puts `!` between `#` and `[`). A crate-wide allow hides whole classes of warnings in one line. | Remove the attribute; lint policy belongs in `Cargo.toml` `[lints]`. |
| C5 | `#\!?\[(cfg_attr)\([^)]*allow\(`, `allow\(clippy::` | The `cfg_attr(..., allow(...))` evasion re-enables exactly what C1 bans, conditionally so it is easy to miss in review. | Remove the conditional allow and fix the underlying lint; `// audit-allow: <reason>` is the only exemption. |

## D. Panic vectors — banned in modules

| # | Pattern | Why bad | Fix |
|---|---|---|---|
| D1 | Direct array index `\b[a-zA-Z_]\w*\[[0-9]+\]` and `\b[a-zA-Z_]\w*\[[a-zA-Z_]\w*\]` | OOB panic. Even when the index "can't" be wrong, a future refactor can break the invariant. | `arr.get(i)` and match. For first byte: `slice.first()`. |
| D2 | Direct slice range `\&[a-zA-Z_]\w*\[\.\.\w+\]` / `\&[a-zA-Z_]\w*\[\w+\.\.\]` / `\&[a-zA-Z_]\w*\[\w+\.\.\w+\]`, plus the same three without the leading `&` (`\b[a-zA-Z_]\w*\[\.\.\w+\]` etc.) | OOB panic. `tokio::AsyncRead::read` contractually returns `n <= buf.len()`, but the panic is still in your binary. | `buf.get(..n).context(…)?`. |
| D3 | `\.split_at\(` | Panics if index > `len`. | `split_at_checked` (Rust 1.80+) or guard manually. |
| D4 | `\.chars\(\)\.nth\(` | Off-by-one panics. | Use the `Option` it returns. |
| D5 | `vec!\[…\]\[0\]` | Indexing a literal vec (rare, and almost always wrong). | Pattern-match. |
| D6 | `\]\[[a-zA-Z_]\w*\]`, `\)\[[a-zA-Z_]\w*\]` | Chained indexing into a computed value (`as_bytes()[i]`, `collect()[i]`) — the D1 variable-index shape where the container is a call result, so the length guard is even easier to lose. | Bind the container, then `.get(i)` and match. |
| D7 | `\bwhile\s+true\b` | Unbounded spin loop with no exit condition in the header; under mass-scan fan-out one such loop pins a worker forever. (`loop {}` is not gated — REPL/server loops are legitimate and bounded by their break conditions, which regex cannot see.) | `loop` with an explicit break/cancel check (`ctx.cancelled()`), or a bounded `for`/`while let`. |

## E. Numeric conversions — explicit only

| # | Pattern | Why bad | Fix |
|---|---|---|---|
| E1 | `\bas\s+(u\|i)(8\|16\|32\|64)\b`, `\bas\s+(u\|i)size\b`, `\bas\s+(u\|i)128\b` | Truncates silently. `as u16` of an `i64=70000` becomes `4464`. | `u16::try_from(x).with_context(\|\| ...)?`. For widening (`u16 -> i64`) use `i64::from(x)` — conversion is explicit and infallible. |
| E2 | `\bas\s+(f32\|f64)\b` | Float conversion can round. | `f64::from(x)` for widenings; explicit rounding routine for narrowings. |
| E3 | `\bas\s+\*const\b`, `\bas\s+\*mut\b` | Pointer cast — UB if mis-typed. | Banned. Use `&` / `&mut` references or `Box::into_raw` paths inside `unsafe` only. |
| E4 | `\btransmute\(`, `\bextern\s+"C"`, `\bunsafe\s*\{`, `\bunsafe\s+fn\b`, `\bunsafe\s+impl\b`, `\bunsafe\s+extern\b` | Unsafe ops in modules are a layering violation; the framework concentrates `unsafe` in `src/native/`. | Refactor; if you really need it, put it under `src/native/` with the existing safety contract. |
| E5 | `libc::`, `#\[repr\(C\)\]`, `#\[link`, `\bc_void\b`, `\bCString\b`, `\bCStr\b` | The FFI surface in module code: raw syscalls and C types bypass the framework's socket/source-port/raw-packet wrappers and are the usual entry point to UB in this codebase. Baslined where the framework itself needs them (`src/native/`, `src/bluetooth/`, DoS modules). | Route through `crate::native::*` / `crate::utils::network` wrappers; if a protocol genuinely forces direct FFI, contain it in `src/native/` or mark `// audit-allow: <reason>`. |

## F. Async / blocking pitfalls — banned in modules

| # | Pattern | Why bad | Fix |
|---|---|---|---|
| F1 | `std::thread::sleep`, `thread::sleep\(` | Blocks the executor thread. The bare form catches `use std::thread; thread::sleep(…)` imports the path-qualified form misses. | `tokio::time::sleep`. |
| F2 | `std::process::Command` | Synchronous fork+exec. | `tokio::process::Command`. |
| F3 | `std::fs::File`, `std::fs::read`, `std::fs::write` | Blocks the executor. | `tokio::fs::*`. |
| F4 | `std::net::TcpStream`, `std::net::UdpSocket` | Blocking sockets. | `tokio::net::*`. |
| F5 | `std::io::stdin\(\)` | Blocks. Modules also shouldn't read stdin directly — use `cfg_prompt_*`. | `cfg_prompt_*` from `crate::utils`. |
| F6 | `\.lock\(\)` on `std::sync::Mutex` followed by `\.await` later in the scope | Deadlock risk; the lock is held across the await point. | `tokio::sync::Mutex` (lock guard releases at drop and the runtime can suspend safely). |
| F7 | `tokio::spawn\(` without holding the `JoinHandle` | Fire-and-forget leak; errors and panics are swallowed. | Hold the handle and `.await` it, or `.abort_handle()` when intentional. |
| F8 | `\.blocking_lock\(` | `tokio::sync::Mutex::blocking_lock` panics when called from an async context — one refactor away from a runtime panic. Baslined at the Bluetooth channel call sites that run from sync contexts. | `.lock().await` in async code; reserve `blocking_lock` for `spawn_blocking` closures. |

## G. Logging & output — modules use the framework macros

| # | Pattern | Why bad | Fix |
|---|---|---|---|
| G1 | `\beprintln!\(` (where the source is not `mprintln`/`meprintln`) | Bypasses the framework's spool (`docs/Interactive-Shell.md`). | `crate::meprintln!(...)` for stderr, `crate::mprintln!(...)` for stdout. |
| G2 | `\bdbg!\(` | Debugging macro left in. | Delete. |
| G3 | `format!\(.*"\{:\?\}".*\b[eE]rr\b` | Debug-format on errors loses the `Display` impl that gives a clean human message. | `format!("...: {}", err)` or `format!("...: {:#}", err)` for full chain. |
| G4 | `\.context\("")\|\.context\("\?"\)` | Empty / unhelpful context — adds nothing to the error chain. | `with_context(\|\| format!("…{}…", info))`. |

## G2. Network layer — go through the framework wrappers

| # | Pattern | Why bad | Fix |
|---|---|---|---|
| G2.1 | `TcpStream::connect\(`, `tokio::net::TcpStream::connect\(` | Bypasses source port binding (`setg source_port`). | `crate::utils::network::tcp_connect_str` or `tcp_connect_addr`. |
| G2.2 | `UdpSocket::bind\("0.0.0.0:0"\)`, `tokio::net::UdpSocket::bind\("0.0.0.0:0"\)` | Same — bypasses source port binding. | `crate::utils::udp_bind(Some(ip))`. |
| G2.3 | `AsyncFtpStream::connect\(` (without `connect_with_stream`) | suppaftp creates its own TCP connection, bypassing source port. | `tcp_connect_str` → `AsyncFtpStream::connect_with_stream(tcp)`. |
| G2.4 | `Telnet::connect\(` (without `from_stream`) | telnet crate creates its own TCP connection. | `blocking_tcp_connect` → `Telnet::from_stream(Box::new(tcp), buf)`. |
| G2.5 | `FtpStream::connect\(` (without `connect_with_stream`) | Blocking suppaftp bypasses source port. | `blocking_tcp_connect` → `FtpStream::connect_with_stream(tcp)`. |

## H. HTTP layer — go through the framework client

| # | Pattern | Why bad | Fix |
|---|---|---|---|
| H1 | `reqwest::Client::new\(\)`, `reqwest::Client::builder\(\)` | Bypasses `crate::utils::build_http_client`, which sets timeout, TLS policy, redirect rules, source-port awareness, and the global cookie-store decision. | `crate::utils::build_http_client(Duration::from_secs(N))`. |
| H2 | `\.send\(\)\.await\?` (no `Context`) | The error has no path / module attribution; debugging mass scans is hopeless. | `.send().await.with_context(\|\| format!("GET {} failed", url))?`. |
| H3 | `\.text\(\)\.await\?` (no `Context`) | Same. | `.text().await.context("read body")?` or use `crate::utils::http_get_status_body`. |
| H4 | `format!("{:?}", v).contains("HTTP/2")` (debug-string-compare on `reqwest::Version`) | Fragile, no compile-time check. | `v == reqwest::Version::HTTP_2`. |

## I. Iterator collect / Result glitches

| # | Pattern | Why bad | Fix |
|---|---|---|---|
| I1 | `\.collect::<Result<Vec<_>,\s*_>>\(\)\.unwrap` | Aggregated `Result` panics on first error. | `let xs = …collect::<Result<Vec<_>, _>>()?;`. |
| I2 | `\.zip\([^)]*\)\.unwrap` | Zip mismatch panic. | Length-check first. |

## J. Style / safety

| # | Pattern | Why bad | Fix |
|---|---|---|---|
| J1 | `s == ""`, `s\.len\(\) == 0`, `s\.len\(\) > 0` | Should use `is_empty()`. | `s.is_empty()` / `!s.is_empty()`. |
| J2 | `String::from\(format!` | Pointless wrapping. | `format!(...)` already returns `String`. |
| J3 | `\.clone\(\)\s*\.clone`, `\.to_string\(\)\s*\.to_string`, `\.to_owned\(\)\s*\.to_owned` | Double allocation. | Single call. |
| J4 | `XXXXXX`, `TODO`, `FIXME`, `HACK\b`, `\bXXX\b` | Placeholder URLs / unfinished work. | Replace with real value or remove. |
| J5 | `Bearer\s+[A-Za-z0-9_.-]{40,}`, `sk-[A-Za-z0-9]{20,}`, `AKIA[A-Z0-9]{16}`, hardcoded `"admin"\s*,\s*"admin"` and friends | Embedded secrets in source / placeholder pairs that look like secrets to scanners. | Prompt for values via `cfg_prompt_required` / read from env. |
| J7 | `use crate_name as _;` | Underscore import to bypass `unused_crate_dependencies` lint — hides the fact that a crate listed in Cargo.toml is never referenced by any source file. | Remove the crate from Cargo.toml if unused, or add an `extern crate` declaration if it is a transitive dependency required at link time. |
| J8 | `let _variable = expr;` where expr is NOT a `Result` | Discards a non-Result value to suppress "unused variable" warning. | Actually use the variable in the code, or remove the `let` binding entirely. |
| J9 | `extern crate X;` in edition 2024 code without `use X;` | Old-style import used to bypass `unused_crate_dependencies` warnings instead of properly wiring the dependency. | Ensure the crate is actually used by at least one module, or remove it from Cargo.toml. |
| J6 | `Box<dyn` in module returns | Module trait-objects are unnecessary in this codebase; `anyhow::Error` is the framework's error type. | `anyhow::Result<T>` / `anyhow::Error`. |

## K0. Mass-scan compatibility

| # | Pattern | Why bad | Fix |
|---|---|---|---|
| K0.1 | Hardcoded output filenames like `"results.txt"`, `"config.bin"` without target in name | Concurrent fan-out tasks clobber each other's files. | `format!("results_{}.txt", safe_target)` where `safe_target = target.replace(['/', ':', '.', '[', ']'], "_")`. |
| K0.2 | Interactive REPL loops without `is_batch_mode()` guard | REPL spins forever on cached prompts under mass scan, or N concurrent REPLs flood the terminal. | `if crate::utils::is_batch_mode() { anyhow::bail!("REPL not supported in mass-scan mode."); }` |
| K0.3 | `stdin().read_line()` or blocking stdin reads in module code | Blocks under mass scan; N concurrent tasks all wait on one stdin. | `cfg_prompt_*` from `crate::utils` (returns cached values in batch mode). |
| K0.4 | `let _ = timeout;` or `_timeout` to suppress unused timeout parameter | Probe ignores user-configured timeout — hardcoded duration used instead. | Use the timeout parameter: wrap operations with `tokio::time::timeout(timeout, ...)` or pass it to connect functions. |

## K. Resource handling

| # | Pattern | Why bad | Fix |
|---|---|---|---|
| K1 | `tokio::spawn(...)` not awaited / not held | Background task panic / error is invisible. | Hold the `JoinHandle` and `.await` it. |
| K2 | `Mutex::new`, `RwLock::new` (`std::sync::*`) inside async modules | Blocking primitives + `.await` = potential deadlock. | `tokio::sync::Mutex`, `tokio::sync::RwLock`. |

## L. Crypto antipatterns — modules

These flag *uses* of broken or risky primitives. Many appear legitimately
in the codebase as **protocol-required** auth flows (Postgres MD5 auth,
MySQL SHA1 challenge, VNC/RDP single-DES password handling) — those are
in the framework's `creds/` and `native/rdp.rs` and stay as-is. Module
authors should **not** add new uses of any of these unless the target
protocol forces it.

| # | Pattern | Why bad | Fix |
|---|---|---|---|
| L1 | `\bmd5::compute\b\|\bmd5::Md5\b` | MD5 is collision-broken. Acceptable only for protocol auth (Postgres, RDP NTLMv1). | SHA-256+ for new code. |
| L2 | `\bsha1::Sha1\b\|use sha1::` | SHA-1 broken. Acceptable only for MySQL native challenge. | SHA-256+. |
| L3 | `\bdes::Des\b`, `\b3des\b`, `TripleDES` | DES weak (56-bit). Acceptable only for VNC RFB / Cisco type-7 / TightVNC password handling. | AES-256-GCM for new code. |
| L4 | `rand::thread_rng\(\)` and `rand::random\(\)` for security-relevant randomness | Not guaranteed to be a CSPRNG. | `rand::rngs::OsRng` (or `getrandom::getrandom`). For non-security RNG (transaction IDs, jitter) `thread_rng()` is fine. |
| L5 | `\bRC4\b\|rc4::` | RC4 broken. Acceptable only as scanner *targets* (e.g. `ssl_scanner` enumerating weak ciphers) and inside `crate::native::obfuscator_engine` (intentional shellcode-obfuscation method). | None for new code. |
| L6 | ECB mode (`Ecb`, `aes-128-ecb`) | Pattern-leakage. | CTR / GCM. |

## M. SQL & command injection

| # | Pattern | Why bad | Fix |
|---|---|---|---|
| M1 | `format!\("SELECT[^"]*\{\|format!\("INSERT[^"]*\{\|format!\("UPDATE[^"]*\{\|format!\("DELETE[^"]*\{` | Format-string SQL = injection. | Bind parameters via the database driver. For probes, hardcode the test payload as a constant string. |
| M2 | `std::process::Command::new\("/bin/sh"\)`, `std::process::Command::new\("sh"\)`, `\.arg\("-c"\).*format!` | Shell-out with formatted user input = command injection. | Use `Command::new(prog).args([...])` with each argument as a separate `arg()` — no shell. |

## N. Concurrency / UB

| # | Pattern | Why bad | Fix |
|---|---|---|---|
| N1 | `\bstatic\s+mut\b` | Mutable global = data race UB. | `Mutex<T>` / `RwLock<T>` / `Atomic*` / `OnceCell<T>` / `Lazy<T>`. |
| N2 | `std::mem::transmute`, `std::mem::forget`, `std::mem::uninitialized`, `std::mem::zeroed` (outside `crate::native/*`) | UB-prone. | Stay inside `crate::native/*` for FFI. Module code never needs these. |
| N3 | `std::ptr::read`, `std::ptr::write` | Raw pointer reads/writes outside `unsafe` ⇒ UB. | Use references; if FFI, contain in `crate::native/*`. |
| N4 | `Result<[^,]*,\s*String>` | Stringly-typed errors lose type information; tuple returns (`Result<(u16, String)>`, anyhow tuples) are not Stringly-typed errors. | `anyhow::Result<T>`. |
| N5 | `\bManuallyDrop\b`, `\bMaybeUninit\b`, `\bzeroed\(\)`, `\bptr::` | `ManuallyDrop`/`MaybeUninit` defer invariants the type system would otherwise enforce; bare `zeroed()` and any `ptr::` use are raw-pointer entry points (validity now rests on the programmer, not the checker). | Safe initialisation (`Default`, `mem::take`); keep unavoidable FFI in `src/native/` (E5). Safe lookalikes deliberately **not** matched: `mem::size_of`, `io::Error::from_raw_os_error`. |
| N6 | `\*\s*(mut\|const)\s`, `from_raw_parts`, `\bNonNull\b`, `\.as_ptr\(\)`, `\.as_mut_ptr\(\)`, `\.as_raw_fd\(\)`, `Box::from_raw`, `into_raw\(` | Raw-pointer types and the calls that manufacture or leak them. Each one moves a value across the safe/unsafe boundary where a later slice length, lifetime, or double-free assumption can become UB (the classic failure is handing out `&mut` derived from `as_ptr() as *mut _` into shared storage). `as_raw_fd` is the safe member of the family — tracked so new module code routes it through the native layer. | References and slices; `NonNull` only inside the audited FFI in `src/native/`, with the safety contract written next to the block. |
| N7 | `copy_nonoverlapping`, `from_utf8_unchecked`, `\bunchecked_` | Unchecked operations: no overlap/length proof, no UTF-8 validation, no bounds proof. `unchecked_` also covers unchecked deserialisation roots (`archived_root`-style APIs) fed by untrusted bytes. | `copy_from_slice` on slices, `from_utf8(…)?`, checked conversions (`checked_add`, `get(..n)`). |
| N8 | `Mmap(Mut)?::map`, `munmap\|mprotect\|msync\|madvise`, `\.offset\(`, `\.mode\(0o777\)` | Memory-mapped files change length under you (external truncation turns reads into SIGBUS and TOCTOU length checks into lies); `ptr::offset` arithmetic walks off allocations easily; world-writable file modes leak captured credentials to every local user. | Regular `tokio::fs` I/O with length validation; `wrapping_offset`-free span math on slices; explicit `0o600`/`0o640` modes on credential stores. |

## O. Performance / idiom hygiene

| # | Pattern | Why bad | Fix |
|---|---|---|---|
| O1 | `\.iter\(\)\.count\(\)` | Walks whole iterator. | `.len()` if available. |
| O2 | `\.collect::<\(\)>\(\)` | Collects into nothing. | `.for_each(...)` or just `for ... in`. |
| O3 | `\.iter\(\)\.map\(\|x\|\s*x\.clone\(\)\)\s*\.collect` | `cloned().collect()` is shorter. | `.cloned().collect()`. |
| O4 | `\.to_string\(\)\.as_str\(\)` | Round-trip allocation. | Drop the `.to_string()`. |
| O5 | `Vec::with_capacity\(0\)`, `String::with_capacity\(0\)` | Pointless. | `Vec::new()` / `String::new()`. |
| O6 | `Regex::new\(.*\)\.unwrap` in a hot path | Re-compiles on every call. | `once_cell::sync::Lazy<Regex>` at module scope. |
| O7 | `Box::new\(.*Box::new` | Double allocation. | One `Box`. |

## P. Type / API hygiene

| # | Pattern | Why bad | Fix |
|---|---|---|---|
| P1 | `pub static\s+\w+\s*:` (mutable) | Mutable global API surface. | Confine to `Lazy<RwLock<T>>` patterns; expose accessor functions, not the static. |
| P2 | `#\[derive\(Debug\)\]` on a struct with a `password` / `secret` / `token` field | The `Debug` impl prints the secret; `format!("{:?}", obj)` leaks it to logs. | Custom `Debug` impl that redacts, or use `secrecy::Secret<T>`. |
| P3 | `\bpub\s+const\s+\w+\s*:\s*&str\s*=\s*"http` | Hardcoded production URLs in pub constants are hard to override. | Constructor / config. |
| P4 | TLS verification disabled in scanner clients (`accept_invalid_certs(true)`) | Acceptable for *security scanners* (target may be self-signed); banned in *clients* that talk to trusted services like the framework's own API. | The framework provides `HttpClientOpts::permissive` (scanner default) and `HttpClientOpts::strict` (when needed). Use the right one. |

## Q. Cargo.toml hygiene

| # | Pattern | Why bad | Fix |
|---|---|---|---|
| Q1 | `^\s*[a-z_-]+ = "\*"` | Wildcard version: build can break on a transitive update. | Pin a major: `"1"` or `"1.2"`. |
| Q2 | `^\s*[a-z_-]+\s*=\s*\{\s*git\s*=\s*"[^"]+"\s*\}` (no `rev`/`tag`/`branch`) | Git dep without rev = non-reproducible. | Add `rev = "..."`. |
| Q3 | `path\s*=\s*` deps in a publish-target crate | Can't publish. | Replace with versioned dep before release. |

---

## External probes evaluated and intentionally not gated

Wave 5 arrived with a one-shot "mega-regex" from another codebase (mmap-backed
state stores, rkyv serialisation). Every probe in it was measured against this
tree before adoption. The ones below were **rejected with evidence** — gating
them would either flag the framework's canonical idioms or drown real findings
in noise. The script's per-pattern matrix already computes the union of the
mega-regex (A + B + C + E + N), so no separate one-liner is maintained.

| Probe | Hits here | Why not gated |
|---|---|---|
| `\.ok\(\)` (general) | 254 | `try_with(…).ok()` is the sanctioned task-local access idiom (`src/context.rs`), and `parse(…).ok()` inside `and_then` chains deliberately converts to `Option`. The statement-level forms that actually swallow errors are already B8/B9; a blanket pattern cannot tell them apart. |
| `\.unwrap_or\(` / `\.unwrap_or_else\(` | 866 / 238 | See A4/A5 — overwhelmingly `Option` defaults (ports, display fallbacks). |
| `_ => {}` | 59 | Sampled hits are explicit, often commented fall-through arms (`// fall through to interactive`). Match completeness, not swallowing. |
| `_ => Err(` | 8 | Sampled hits construct typed, contextual errors (`DecodeError::InvalidByte(b)`) — the opposite of masking. |
| `\bloop\s*\{` | 140 | REPL, server, and channel loops are bounded by break/cancel conditions regex cannot see. `while true` (D7, 0 hits) is gated instead. |
| `use …::*;` wildcard imports | 547 | Codebase idiom (utils/prelude re-exports), not the 8-site smell it is elsewhere. |
| `"/tmp/`, `symlink`, `OpenOptions` | 9 / 42 / 73 | In an offensive framework these are usually *target-side* paths and loot handling, not local temp-file hygiene. The gated subset is world-writable modes (N8). |
| `\.copy_from_slice\(`, `\.wrapping_add\(`, `OnceLock\|LazyLock`, `HashMap\|HashSet`, `\.clone\(\)` / `\.into\(\)` (general) | 153 / 45 / 40 / — / 2251 / 675 | Safe, idiomatic primitives. Gating them would bury the real findings; the dangerous variants (`copy_nonoverlapping`, unchecked casts) are gated under N7/E1. |
| `archived_root::<`, `check_archived_root::<` (rkyv) | 0 | No rkyv dependency in this tree; the generic `unchecked_` probe (N7) covers the spirit if it ever appears. |
| `Mmap` generally, whole-file `mmap` | 0 | No mmap use today; `Mmap(Mut)?::map` + the mmap syscalls are gated (N8) so it stays that way. |
| `#\[cfg_attr\(` (general), `#\[forbid\(`, `#\[warn\(`, `#\[deprecated` | 6 / 0 / 0 / 0 | `cfg_attr` is legitimate for docsrs-style cfgs (only the `allow(…)` form, C5, is an evasion); `forbid`/`warn` strengthen linting rather than suppress it; `deprecated` is honest API signalling. |
| `std::sync::Mutex` / `RwLock` (general) | 33 / 6 | Sanctioned in statics (`src/output.rs` spool, scheduler caches) where a tokio mutex cannot be const-constructed. K2 remains review guidance for async module code. |
| `mem::size_of`, `from_raw_os_error`, `Instant::add` | 12 / — / — | Safe lookalikes; the N6 patterns are spelled to avoid them. |
| Default corpus = `benches/` / `examples/` / `tests/` | — | No `benches/` or `examples/` exist in this repo. Integration tests under `tests/` are auditable via `--files` / `--changed-from` but are not in the default `src/` corpus — folding them in would re-seed every baseline with test-harness idioms (`assert!`, `.unwrap()`) and destroy comparability. |

---

## The audit script is the source of truth

The tables above are the human-readable rationale for each section. The
executable matrix lives in `scripts/audit-bad-patterns.sh` (15 sections, A–P,
190 patterns) and is the authority for what CI enforces — when a rule changes,
change the script first, then this document.

**Script contract:**

- Walks `src/**/*.rs` by default; `--files <list>` restricts the scan (PR gate).
- `--strict` exits `1` on any hit in the strict sections (A panics, B
  swallowing, C lint suppression, L crypto, M injection, N UB/concurrency,
  O performance, P API hygiene); non-strict sections report without failing.
- `--section <X>` runs a single section.
- Honours inline `// audit-allow: <reason>` markers as the only exemption
  mechanism.

**Typical gate:**

```sh
# Pre-commit — whole tree
scripts/audit-bad-patterns.sh --strict

# Pre-merge — only the files in your change
scripts/audit-bad-patterns.sh --strict --files \
  src/modules/scanners/my_new_scanner.rs
```

## Codebase-wide observations (non-module code — for reference)

A whole-tree run (`find src -name '*.rs'`, ~486 files) for the same matrix
also passes for `.unwrap()`, `.expect(`, `Box<dyn Error>`, `Result<T, ()>`,
`static mut`, `transmute`, `panic!()`, SQL/command injection — the framework
has been progressively hardened. The matches that *do* show up in non-module
code are by-design and explained here so the catalogue and reality stay in
sync:

| Pattern | Where | Why allowed |
|---|---|---|
| `md5::compute` | `src/native/rdp.rs`, `src/modules/creds/generic/postgres_bruteforce.rs` | RDP NTLMv1 / Postgres MD5 password auth — the protocol mandates MD5. |
| `use sha1::` | `src/modules/creds/generic/mysql_bruteforce.rs`, `src/modules/exploits/safeline/pre_auth_tfa.rs` | MySQL native challenge-response uses SHA-1 by spec. |
| `des::Des` | `src/modules/exploits/vnc/*`, `src/modules/creds/generic/vnc_bruteforce.rs`, TightVNC, TP-Link config blob | RFB / vendor blob format spec mandates single-DES. |
| `RC4` (mention) | `src/modules/scanners/ssl_scanner.rs`, `src/native/obfuscator_engine.rs`, `src/modules/exploits/payloadgens/obfuscator.rs` | Scanner enumerates weak ciphers; payload obfuscator implements RC4 as one of 24 obfuscation methods. |
| `rand::random()` | `src/native/rdp.rs`, `src/modules/scanners/snmp_scanner.rs`, `src/modules/scanners/nbns_scanner.rs` | Non-security RNG (transaction IDs, NetBIOS xid). |
| `std::mem::zeroed()` | `src/native/network.rs`, `src/modules/exploits/dos/null_syn_exhaustion.rs` | All inside `unsafe { }` blocks for `libc::sockaddr_*` / `libc::rlimit` / `libc::mmsghdr` (FFI structs). |
| `accept_invalid_certs(true)` / `danger_accept_invalid_certs(true)` | scanners + DoS modules | By design (P4) — security scanners must talk to self-signed targets. |
| `UdpSocket::bind("0.0.0.0:0")` | DoS / scanner / px4 | Binding ephemeral *source* port for outbound — not a listener. |
| `.lock().unwrap_or_else(\|e\| e.into_inner())` | `src/output.rs` (51 sites) | Standard "recover from poisoned mutex by re-using the inner data" — not `.unwrap()`, handles poison gracefully. |
| `tokio::spawn(bg);` (no await) | `src/modules/scanners/dmarc_check.rs`, `dns_recursion.rs` | Intentional fire-and-forget heartbeats; the framework treats them as best-effort. |
| `libc::` (240 hits) | `src/native/*`, `src/bluetooth/*`, `src/modules/exploits/dos/*` | Raw-socket / FFI layer by design; tracked as E5 so *new* module code is pushed toward the `crate::native` wrappers. |
| `.blocking_lock()` (11 hits) | `src/bluetooth/{bnep,avdtp,rfcomm}.rs`, `smp_invalid_curve.rs` | Bluetooth channel mutexes reached from sync call sites; tracked as F8 because `blocking_lock` panics inside an async context. |
| `process::exit(1)` (1 hit) | `src/main.rs` | CLI entrypoint; tracked as A17. New code should return an exit code/`Err` so destructors and the output spool run. |

These should *not* be propagated into new modules; the catalogue tables
(L–P) document the strict rule.

## What to do when the script reports a hit

1. **Don't** silence with `#[allow(...)]` — that's banned (C1).
2. **Don't** swap one banned pattern for another — e.g. replacing
   `.unwrap()` with `.unwrap_or_default()` is *worse* (a panic at least
   reports something; a silent default lies).
3. **Do** consult the table for the appropriate fix idiom and use one of the
   helpers in `src/utils/network.rs`:
   - `crate::utils::http_get_status_body(&client, &url)`
   - `crate::utils::http_get_status_headers_body(&client, &url)`
   - `crate::utils::header_string(&headers, "name")`
   - `crate::native::hex::encode(&bytes)`
   - `crate::utils::url_encode(s)`

4. **Do** keep error context as the chain travels up — every `?` should be
   on a `with_context(|| ...)?` so debugging a mass scan tells the operator
   *which target* and *which step* failed.

## Pattern history (what each fix wave caught)

| Wave | Patterns added | Hits caught and fixed |
|------|---|---|
| 1 — Initial | A1, A2, A3, B1, B4, B5, B8, C1 | 92 modules with at least one match |
| 2 — Wider | A4, A5, A13, A14, B2, B3, B6, B7, B9, C2, A15, J6 | 5 (timeout `Err(_)`, JSON ok-swallow, `_scheme` shims, `Ok(_)` on response) |
| 3 — Deep | D1–D5, E1–E4, F1–F7, G1–G3, H1–H4 | 8 (debug-format version compare, `as u16/u64` casts, `&buf[..n]` raw slicing, `XXXXXX` placeholder URL, `buf[0]` direct index) |
| 4 — Mega | I1, I2, J1–J5, K1, K2 | 0 |
| 5 — External mega-regex adapted | A16–A18, C4–C5, D1/D2 completion, D6–D7, E1/E4 completion, E5, F8, J3/J4 completion, N5–N8 | 54 patterns seeded at current counts in both baselines (190 total); probes rejected with counts in "External probes evaluated and intentionally not gated" above |

The strict gate must return **0** for every entry in the matrix above on the
current tree; any hit fails the build.
