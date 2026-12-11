# Interactive Shell

Rustsploit's shell (`src/shell.rs`) provides an ergonomic command palette with shortcuts, module/target state tracking, and honeypot detection. Launch it with:

```bash
cargo run
```

---

## Command Palette

All commands are **case-insensitive** and support aliases:

| Command | Shortcuts | Description |
|---------|-----------|-------------|
| `help` | `h`, `?` | Show command reference |
| `modules` | `list`, `ls`, `m` | List all discovered modules |
| `modules <category>` | | List the modules in one category (`exploits`, `scanners`, `creds`, …) |
| `find <kw>` | `search`, `f`, `f1` | Search modules by path, name, description or CVE id |
| `use <path>` | `u <path>` | Select a module. Accepts a full path, a short name, or a leaf name (`use ssh_bruteforce`); an unknown name produces a "did you mean" suggestion |
| `info [path]` | `i` | Show module metadata (CVE, author, rank) |
| `history` | `hist` | Show the command history, newest first — this session included. (Ctrl-R searches the same list live) |
| `desktop` | `de` | Show the detected desktop environment and whether desktop notifications are available |
| `desktop notify <msg>` | | Send a test desktop notification (KDE Plasma / GNOME) |
| `back` | `b`, `clear`, `reset` | Deselect current module and target |
| `set target <val>` | `t <val>` | Set target (IPv4/IPv6/hostname/CIDR) |
| `set subnet <CIDR>` | `sn <CIDR>`, `subnet <CIDR>` | Set target to a CIDR subnet (validates CIDR, then sets it as the target) |
| `show_target` | `st`, `showtarget` | Display current target |
| `clear_target` | `ct`, `cleartarget` | Clear target |
| `run` | `go`, `exec`, `ra` | Execute the selected module |
| `run -j` | | Run module as background job |
| `setg <key> <val>` | `sg` | Set a global option (persists across modules) |
| `unsetg <key>` | `ug` | Remove a global option |
| `show options` | `so` | Display all global options (now includes `scan_order`, `exclusions`, `target_rps`, `module_rps`) |
| `creds` | | List stored credentials |
| `creds add` | | Add a credential interactively |
| `creds search <q>` | | Search credentials by host/service/user |
| `creds delete <id>` | | Delete a credential by ID |
| `creds invalidate <id>` | | Mark a credential invalid (keeps it, flags it as not working) |
| `creds validate <id>` | | Mark a credential valid again |
| `creds clear` | | Clear all credentials |
| `hosts` | | List tracked hosts |
| `hosts add <ip>` | | Add a host to the workspace |
| `hosts delete <ip>` | | Remove a tracked host (and its services) |
| `hosts clear` | | Clear every tracked host |
| `services` | `svcs` | List tracked services |
| `services add` | | Add a service (prompts for host/port/protocol/service) |
| `services add <host> <port> <svc>` | | One-shot form — no prompts |
| `services add <h> <p> <proto> <svc>` | | One-shot form with an explicit protocol |
| `services clear` | | Clear every tracked service (hosts are kept) |
| `services delete <host> <port>` | | Remove a tracked service by host and port |
| `notes <ip> <text>` | | Add a note to a host |
| `loot` | | List collected loot |
| `loot add` | | Add loot interactively |
| `loot search <q>` | | Search loot |
| `loot add <path>` | | Add a file on disk as loot |
| `loot delete <id>` | | Delete a loot entry by ID |
| `loot clear` | | Clear the loot store |
| `workspace [name]` | `ws` | Show or switch workspaces |
| `sessions` | `ss` | List active reverse sessions |
| `sessions start [port]` | | Start a reverse-TCP listener. With no port it uses 4444; a bad port is rejected, not silently defaulted |
| `socks` | | List the SOCKS proxy manager's live sessions |
| `resource <file>` | `rc` | Execute a resource script |
| `makerc <file>` | | Write the command history to a replayable resource script (`&`/`;` chains are expanded, one command per line) |
| `spool <file>` | | Log the whole console transcript to file. Starting a second spool closes the first (with a `# Spool ended …` trailer) and warns |
| `spool off` | | Stop console logging |
| `export json|csv|summary <f>` | | Export all data. The format is case-insensitive; exactly one filename |
| `jobs` | `j` | List background jobs |
| `jobs -k <id>` | | Kill a background job |
| `jobs clean` | | Remove every finished job from the table (reports how many, so a no-op is visible) |
| `tommy` | `guide`, `walkthrough` | Interactive guided walkthrough / tutorial |
| `db_import <file>` | `nmap_import`, `di` | Import nmap scan results into the workspace |
| `save_profile <file>` | `sp` | Save session state — module, target and every global option — to a profile |
| `load_profile <file>` | `lp` | Load a saved session profile |
| `exit` | `quit`, `q` | Leave the shell |

Every command above also has a man-style page: `help <topic>` (e.g.
`help sessions`, `help creds`, `help mass-scan`). An unknown topic prints the
full list of available topics.|

---

## Example Session

```text
rsf> f1 ssh
rsf> u creds/generic/ssh_bruteforce
rsf> set target 10.10.10.10
rsf> go
```

---

## Command Chaining

Execute multiple commands on one line using the `&` or `;` separator (both are
sequential — there is no parallel/background semantics implied by `&`):

```text
rsf> u creds/generic/ssh_bruteforce & set target 10.10.10.10 & go
rsf> f1 ssh ; u creds/generic/ssh_bruteforce ; set target 192.168.1.1
```

Commands are parsed and executed left-to-right. Useful for scripting quick workflows.

Chain details:

- Up to **32** segments per line (`MAX_COMMAND_CHAIN_LENGTH`); a longer line is
  truncated with a warning rather than silently dropping the tail.
- Empty segments (a stray `&`) are skipped.
- A failed segment does **not** abort the chain — every module reports its own
  errors, so one bad target does not stop a 10-module sweep.
- `exit` anywhere in a chain leaves the shell immediately.
- A `#` line in a resource script is a comment; nesting a resource script inside
  another is capped at `MAX_RESOURCE_DEPTH`.

To run a module against every host in a subnet, just `set target <CIDR>` (or
`random`) and `run` — the dispatcher fans out automatically; there is no
separate `run_all` command.

---

## Target Normalization

When you run `set target`, the value is normalized and validated automatically. Supported formats:

| Format | Example |
|--------|---------|
| IPv4 | `192.168.1.1` |
| IPv4 + port | `192.168.1.1:8080` |
| IPv6 | `::1`, `2001:db8::1` |
| IPv6 + port | `[::1]:8080` |
| Hostname | `example.com`, `example.com:443` |
| URL | `http://example.com:8080` |
| CIDR | `192.168.1.0/24`, `2001:db8::/32` |

Security checks (length, control characters, path traversal) are enforced at the framework level.

### Multi-Target Support

The framework-level dispatcher handles multiple target types transparently for all modules. You do not need per-module support for these formats:

| Format | Example |
|--------|---------|
| Comma-separated | `t 192.168.1.1, 192.168.1.2, 192.168.1.3` |
| CIDR range | `t 192.168.1.0/24` |
| File of targets | `t /path/to/targets.txt` |
| Random scanning | `t random` or `t 0.0.0.0/0` |
| Sequential scanning | `t seq` (from `1.0.0.0`), `t seq:1.2.3.4` (explicit start) |

All modules benefit from this automatically -- the dispatcher expands multi-target values and invokes the module once per resolved target.

> **Note:** `random`, `0.0.0.0/0`, and bare `0.0.0.0` all trigger the
> full-internet sweep path. Each sweep prints an advisory (effective port,
> concurrency, host cap, timeout, exclusion count) and asks for confirmation on
> an interactive terminal; API / piped runs proceed without prompting.

### Mass-scan order: random vs. sequential

A full-public-IPv4 sweep can run in two orders, both honoring the exclusion list
(`setg exclusions …`):

- **Random** (default) — `t random` / `t 0.0.0.0/0` / `t 0.0.0.0`: walks the
  public IPv4 space in a ZMap-style randomized order (cyclic-group permutation —
  stateless, O(1) memory, no repeats) up to `max_random_hosts` (default 10,000,
  auto-raised to the full public space when unset on a literal full sweep).
- **Sequential** — `t seq` / `t seq:<start-ip>`, or flip `0.0.0.0/0`/`random` into
  order with `setg scan_order sequential`: walks `1.0.0.0 → 223.255.255.255` in
  order, skipping excluded/reserved ranges. **Unbounded** by default (Ctrl+C to
  stop) unless you set `max_random_hosts`; it checkpoints the high-water IP, so a
  killed scan **resumes** from where it left off on the next run. Set
  `setg scan_order random` to switch back.

---

## Honeypot Detection

After a target is set, Rustsploit automatically runs a honeypot check before module execution:

- Scans **30 common ports** with a 200 ms timeout each.
- If **11 or more** ports are open, it warns that the target is likely a honeypot.
- Runs automatically on every `run`/`go` invocation.

Manual call (from module code): `crate::utils::network::quick_honeypot_check(ip)`

---

## Global Options (`set` / `setg`)

`set` and `setg` both write to the persistent global options store
(`~/.rustsploit/global_options.json`). They are functionally identical — `set`
is the shorter form, `setg` is kept for Metasploit muscle memory. Both are
checked by `cfg_prompt_*` functions after per-request custom_prompts and the
RunContext target, and before interactive stdin.

```text
rsf> set port 8080
rsf> setg concurrency 50
rsf> show options
rsf> unset port
rsf> unsetg concurrency
```

`set` and `setg` route these keys to a dedicated handler rather than storing
them as options: `target` / `t` (sets the target), `subnet` / `sn` (validates
CIDR, then sets the target), `port` and `source_port` (validated 1–65535;
`source_port 0` clears), and `verbose` (also flips the live shell verbosity).
The **key is matched case-insensitively** — `set TARGET 1.2.3.4` behaves exactly
like `set target 1.2.3.4`; an option that has no handler is stored verbatim.

`set LHOST <ip>` is deliberately **rejected** with a message naming
`source_port`: `LHOST` normalises to a `source_ip` key that nothing in the
framework reads, so storing it would look like a success and bind nothing.

### Metasploit Aliases

The shell accepts Metasploit-style option names and maps them to Rustsploit keys:

| Metasploit name | Rustsploit key | Example |
|-----------------|----------------|---------|
| `RHOST` / `RHOSTS` | `target` | `set RHOST 10.0.0.1` |
| `RPORT` | `port` | `set RPORT 443` |
| `LPORT` | `source_port` | `set LPORT 31337` |
| `THREADS` | `concurrency` | `set THREADS 100` |
| `MODULE_TIMEOUT` | `timeout` | `set MODULE_TIMEOUT 30` |

### Common Global Options

| Option | Example | Effect |
|--------|---------|--------|
| `port` | `set port 443` | Default port for all modules |
| `source_port` | `set source_port 31337` | Outbound source port for all TCP/UDP connections |
| `honeypot_detection` | `set honeypot_detection n` | Disable honeypot checks before `run` |
| `timeout` | `set timeout 30` | Connection/probe timeout (seconds) — passed through to probe functions |
| `concurrency` | `set concurrency 50` | Default thread/task count for brute-force and fan-out |
| `verbose` | `set verbose y` | Verbose output |
| `username_wordlist` | `set username_wordlist users.txt` | Default username wordlist |
| `password_wordlist` | `set password_wordlist pass.txt` | Default password wordlist |
| `stop_on_success` | `set stop_on_success y` | Stop on first valid credential |
| `save_results` | `set save_results y` | Auto-save results to file |
| `combo_mode` | `set combo_mode y` | Full user x pass combination mode |
| `module_timeout` | `set module_timeout 60` | Per-target deadline in scheduler |
| `max_random_hosts` | `set max_random_hosts 10000` | Cap for random mass scan |
| `global_rps` | `set global_rps 100` | Process-wide rate limit (requests/sec) |
| `module_rps` | `set module_rps 50` | Per-module rate limit |
| `target_rps` | `set target_rps 10` | Per-target rate limit |
| `prescan` | `set prescan auto` | Pre-scan tool for CIDR (auto/masscan/zmap/none) |
| `prescan_rate` | `set prescan_rate 1000` | Pre-scan packets per second |
| `scan_order` | `set scan_order sequential` | Mass-scan order for `0.0.0.0/0`/`random`: `random` (default) or `sequential` |
| `exclusions` | `set exclusions 10.0.0.0/8,@/path/file` | CIDRs/ranges to skip in mass scans (`""`=defaults, `none`/`internal`=no filtering) |
| `target_mac` | `setg target_mac AA:BB:CC:DD:EE:FF` | wpair: target a single Fast Pair device |
| `adapter` | `setg adapter 1` | wpair: BLE adapter index |
| `scan_secs` | `setg scan_secs 20` | wpair: BLE scan window (3–300 s) |
| `model_id` | `setg model_id 0x0582FD` | wpair: Fast Pair model ID when not in the advert |
| `antispoofing_key` | `setg antispoofing_key <base64>` | wpair: Provider Anti-Spoofing public key |
| `gfp_metadata_url` | `setg gfp_metadata_url <tmpl>` | wpair: metadata API URL template (`{model_id}`/`{api_key}`) |
| `gfp_api_key` | `setg gfp_api_key <key>` | wpair: metadata API key |
| Any custom key | `set my_key value` | Modules read via `cfg_prompt_*` |

### Source Port Binding

`set source_port <port>` binds all outbound TCP and UDP connections to the
specified source port. This is enforced at the framework level through the
network wrappers (`tcp_connect_str`, `tcp_connect_addr`, `blocking_tcp_connect`,
`udp_bind`) — including connections made through third-party libraries (FTP,
Telnet) that receive pre-connected streams from these wrappers.

```text
rsf> set source_port 31337
rsf> use creds/generic/ssh_bruteforce
rsf> set target 10.0.0.1
rsf> run
[*] All connections will originate from source port 31337
```

---

## Resource Scripts

Automate workflows by writing commands to a file and executing them:

```text
rsf> resource scan_network.rc
```

Script format (one command per line, `#` for comments):
```text
# scan_network.rc
set target 192.168.1.0/24
use scanners/port_scanner
run
```

Auto-loads `~/.rustsploit/startup.rc` on shell startup if it exists. Use `makerc history.rc` to save your command history.

---

## Data Management

Rustsploit tracks engagement data across sessions:

- **Credentials** (`creds`): Store discovered credentials with host, port, service, username, and type
- **Hosts** (`hosts`): Track discovered hosts with hostname, OS, and notes
- **Services** (`services`): Track discovered services per host
- **Loot** (`loot`): Store collected evidence (configs, hashes, firmware)
- **Workspaces** (`workspace`): Isolate data per engagement

Export all data with `export json report.json`, `export csv report.csv`, or `export summary report.txt`.

### Per-run output auto-save

Every shell / CLI module run also auto-appends its full console output (stdout + stderr) to a per-run file under the loot directory:

```text
~/.rustsploit/loot/<module> <YYYY-MM-DD_HH-MM-SS> results.txt
```

Files are opened in **append** mode, so a multi-host mass scan accumulates into one run file instead of racing to overwrite it. This is automatic and independent of `spool` (which logs the whole session) and of any module's own `save_results` option. API / MCP runs are not duplicated to disk — their output is returned to the caller.

---

## Background Jobs

Run modules in the background with `run -j`:

```text
rsf> use creds/generic/ssh_bruteforce
rsf> set target 192.168.1.1
rsf> run -j
[*] Job 1 started: creds/generic/ssh_bruteforce against 192.168.1.1
rsf> jobs
rsf> jobs -k 1
```

---

## Shell Architecture

Key details from `src/shell.rs`:

- **`ShellContext`** — stores `current_module`, `current_target`, and `verbose` flag.
- **`execute_single_command()`** — the command dispatcher, extracted as a standalone function for resource script support.
- **`split_command` / `resolve_command`** — normalize shortcut aliases to canonical keys.
- **`render_help()`** — prints the colorized command table.
- **`build_prompt()`** — the prompt shows the selected module's leaf name (`rsf(knob_probe)> `), so the operator always knows what `run` will act on.
- **Selective persistence** — `global_options.json`, `creds.json`, workspace files, and loot are persisted across sessions in `~/.rustsploit/`. Transient shell state (selected module, current target, verbose flag) is reset on exit. The command history lives in `~/.rustsploit/history.txt` and is saved on **every** exit path, including an abnormal one.

### Navigation

- **Tab completion** shows a **list** rather than cycling through candidates one at a time — the registry holds ~700 modules, and circular completion meant pressing Tab dozens of times to reach the one you wanted. The candidate list is capped at 64 entries.
- Module paths complete after `use `, `u `, `info ` and `run `; command names complete on the last whitespace-separated token, so `set tar<TAB>` completes the value instead of replacing the whole line.
- **Short names work everywhere.** `use ssh_bruteforce`, `use creds/generic/ssh_bruteforce` and `use exploits/bluetooth/knob_probe` all resolve, and `use` and `info` agree on how a name is interpreted.
- **A wrong name suggests the right one.** `use` and `run` both print a "did you mean" line, preferring a suffix match over an edit distance.
- **`find` searches more than the path** — the module name, description and CVE references too, so `find CVE-2021-44228` or `find log4shell` finds something.

Tab completion and command history are powered by `rustyline`.
