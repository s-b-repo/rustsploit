//! Built-in MCP Prompts — reusable workflow instructions an MCP client can
//! offer the model as slash-command style templates.
//!
//! Launching straight into `run_module` is the failure mode these exist to
//! prevent: a bare model picks a plausible-sounding exploit, guesses prompt
//! keys, and runs it against the wrong target shape. Each prompt here walks
//! the model through the discovery steps the framework already exposes
//! (`module_info` for capabilities/options, the `rustsploit:///` resources
//! for engagement state) before any execution.

/// One advertised prompt (`prompts/list`).
pub struct PromptDef {
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub arguments: &'static [PromptArgDef],
}

/// One prompt argument (`prompts/list` → `arguments[]`).
pub struct PromptArgDef {
    pub name: &'static str,
    pub description: &'static str,
    pub required: bool,
}

/// All built-in prompts.
pub fn all_prompts() -> Vec<PromptDef> {
    vec![
        PromptDef {
            name: "assess_target",
            title: "Plan an assessment",
            description: "Structured workflow for assessing one target with RustSploit: \
                          discover services first, then pick proven modules, then record findings.",
            arguments: &[PromptArgDef {
                name: "target",
                description: "IP, hostname, or CIDR to assess",
                required: true,
            }],
        },
        PromptDef {
            name: "run_module_safely",
            title: "Run a module correctly",
            description: "Run one named module against one target: read its info/capabilities/options \
                          first, then execute with the right prompts and interpret the findings.",
            arguments: &[
                PromptArgDef {
                    name: "module_path",
                    description: "Full module path, e.g. scanners/redis_scanner",
                    required: true,
                },
                PromptArgDef {
                    name: "target",
                    description: "Target for the module (host, or Bluetooth MAC for radio modules)",
                    required: true,
                },
            ],
        },
        PromptDef {
            name: "summarize_engagement",
            title: "Summarize the engagement",
            description: "Read the current workspace (hosts, services, credentials, loot) and \
                          summarize what is known, what is proven, and what remains.",
            arguments: &[PromptArgDef {
                name: "focus",
                description: "Optional focus, e.g. a host, service, or credential type",
                required: false,
            }],
        },
        PromptDef {
            name: "check_unauthenticated_exposure",
            title: "Check unauthenticated exposure",
            description: "Find and run the unauthenticated-access checks for a service \
                          (scanners first, then the matching exploit module).",
            arguments: &[PromptArgDef {
                name: "service",
                description: "Service/product to check, e.g. ollama, mlflow, ray, redis (default: any)",
                required: false,
            }],
        },
    ]
}

const ASSESS_TARGET: &str = "\
Plan and begin an authorized assessment of {target} with RustSploit. Follow this order:\n\
\n\
1. Call `get_target`, then `set_target` with {target} if it is not already set.\n\
2. Discover before exploiting: run a service/port scanner module (`search_modules` for \
\"port\" or the product name, then `module_info`, then `run_module` with background:true \
for anything broader than a single host). Poll `list_jobs` for background runs.\n\
3. Record what you learn with `add_host` / `add_service` instead of keeping it only in chat.\n\
4. For each exposed service, call `search_modules`, then `module_info` on the best match. \
Check `capabilities.target_kind` (network modules take the host above; radio modules take a \
Bluetooth MAC; local modules ignore the target) and the `options` list — pass the values the \
module needs through run_module's `prompts` map rather than guessing.\n\
5. Run the module. Read the structured result: `findings[]` (kind/target/message/data) is the \
verdict; the text is the human log. A `vulnerable` finding is proven exposure, `banner`/`note` \
findings are fingerprinting only.\n\
6. Store anything sensitive or reusable with `add_cred` / `add_loot`. Secrets are masked in \
listings unless you explicitly pass reveal:true.\n\
7. Finish with a short summary: services found, proven exposures (with the finding that proved \
each), and recommended next modules. Do not run exploit modules against targets outside the \
stated scope.";

const RUN_MODULE_SAFELY: &str = "\
Run the RustSploit module {module_path} against {target} correctly:\n\
\n\
1. Call `module_info` for {module_path} first. Note:\n\
   - `capabilities.target_kind`: network = use {target}; radio = {target} must be a Bluetooth \
device address (AA:BB:CC:DD:EE:FF); local = the module works on local state and largely \
ignores the target.\n\
   - `capabilities.requires_root`, `capabilities.interactive`.\n\
   - `options`: the exact prompt keys this module reads. Supply every value it needs via \
run_module's `prompts` map (string values, e.g. {\"port\": \"8080\"}); unset keys fall back to \
global options, then to module defaults.\n\
   - `default_port` if the module has one and no port option is listed.\n\
2. If the run is broad (CIDR, comma-list, or `random`) or may exceed a couple of minutes, call \
`run_module` with background:true and poll `list_jobs`; otherwise run it in the foreground.\n\
3. Report the outcome from the structured result: success flag, each finding's kind/message/data, \
and anything in stderr. Quote evidence; do not inflate a banner/note finding into a proven \
vulnerability.";

const SUMMARIZE_ENGAGEMENT: &str = "\
Summarize the current RustSploit engagement{focus_clause}. Read the live state — do not rely on \
conversation memory:\n\
\n\
- Resource `rustsploit:///status` for counts and the active workspace.\n\
- Resource `rustsploit:///workspace` for tracked hosts and services.\n\
- Resource `rustsploit:///credentials` for credential metadata (secrets are masked there by \
design; mention usernames/hosts/services, never invent secret values).\n\
- Resource `rustsploit:///loot` for collected evidence metadata.\n\
\n\
Produce: (1) scope — workspace and tracked targets; (2) services exposed per host; \
(3) credentials held (masked); (4) loot/evidence collected; (5) gaps — services with no \
follow-up module run yet, hosts with no services recorded. If a section is empty, say so \
plainly rather than guessing.";

const CHECK_UNAUTH_EXPOSURE: &str = "\
Check for unauthenticated exposure of {service_clause} with RustSploit:\n\
\n\
1. Call `search_modules` with the service/product name and note the scanner and exploit modules.\n\
2. For the scanner module, call `module_info` (options + target_kind), then `run_module` against \
the target the operator named (ask if none was given). Prefer foreground for a single host, \
background:true for a subnet.\n\
3. Read `findings[]` in the structured result. Only claim exposure when a finding kind is \
`vulnerable` (for scanners) or the exploit module reports proven unauthenticated access; a \
`banner` finding proves only that the service answers.\n\
4. If the scanner shows unauthenticated access, call `module_info` on the matching exploit \
module and run it (respecting its confirm/option prompts) to prove impact, then record the \
result with `add_host`/`add_service`/`add_loot` as appropriate.\n\
5. Summarize: what was checked, what responded, what is proven exposed, and what each proof \
consisted of.";

/// Render one prompt by name. `arguments` is the client's argument map
/// (string values). Returns `(description, message_texts)`; `None` for an
/// unknown prompt or a missing required argument (the caller maps both to a
/// JSON-RPC error rather than a silent empty prompt).
pub fn get_prompt(
    name: &str,
    arguments: Option<&serde_json::Map<String, serde_json::Value>>,
) -> Option<(String, Vec<String>)> {
    let arg = |key: &str| -> String {
        match arguments {
            Some(map) => match map.get(key) {
                Some(serde_json::Value::String(s)) => s.trim().to_string(),
                Some(serde_json::Value::Null) => String::new(),
                Some(other) => other.to_string(),
                None => String::new(),
            },
            None => String::new(),
        }
    };
    let defs = all_prompts();
    let def = defs.iter().find(|d| d.name == name)?;
    for required in def.arguments.iter().filter(|a| a.required) {
        if arg(required.name).is_empty() {
            return None;
        }
    }
    let (description, body) = match name {
        "assess_target" => (
            def.description.to_string(),
            ASSESS_TARGET.replace("{target}", &arg("target")),
        ),
        "run_module_safely" => (
            def.description.to_string(),
            replace_placeholders_once(
                RUN_MODULE_SAFELY,
                &[
                    ("{module_path}", &arg("module_path")),
                    ("{target}", &arg("target")),
                ],
            ),
        ),
        "summarize_engagement" => {
            let focus = arg("focus");
            let clause = if focus.is_empty() {
                String::new()
            } else {
                format!(" with focus on {}", focus)
            };
            (
                def.description.to_string(),
                SUMMARIZE_ENGAGEMENT.replace("{focus_clause}", &clause),
            )
        }
        "check_unauthenticated_exposure" => {
            let service = arg("service");
            let clause = if service.is_empty() {
                "any service in scope".to_string()
            } else {
                service
            };
            (
                def.description.to_string(),
                CHECK_UNAUTH_EXPOSURE.replace("{service_clause}", &clause),
            )
        }
        _ => return None,
    };
    Some((description, vec![body]))
}

/// Replace literal placeholders in a single left-to-right pass so a value
/// containing another placeholder token (e.g. `module_path = "{target}"`)
/// is never substituted a second time.
fn replace_placeholders_once(template: &str, replacements: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while !rest.is_empty() {
        let next_match = replacements
            .iter()
            .filter_map(|(needle, val)| rest.find(needle).map(|pos| (pos, *needle, *val)))
            .min_by_key(|(pos, _, _)| *pos);
        match next_match {
            Some((pos, needle, val)) => {
                if let Some(prefix) = rest.get(..pos) {
                    out.push_str(prefix);
                }
                out.push_str(val);
                let after = pos.saturating_add(needle.len());
                rest = rest.get(after..).unwrap_or("");
            }
            None => {
                out.push_str(rest);
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn placeholder_replacement_is_single_pass() {
        let args = json!({"module_path": "scanners/{target}", "target": "192.0.2.10"})
            .as_object()
            .cloned();
        match get_prompt("run_module_safely", args.as_ref()) {
            Some((_desc, messages)) => {
                assert!(messages.iter().any(|m| m.contains("scanners/{target}"))); // audit-allow: test
            }
            None => panic!("known prompt must render"), // audit-allow: test
        }
    }

    #[test]
    fn known_prompt_renders_with_arguments() {
        let args = json!({"target": "192.0.2.10"}).as_object().cloned();
        match get_prompt("assess_target", args.as_ref()) {
            Some((_desc, messages)) => {
                assert!(messages.iter().any(|m| m.contains("192.0.2.10"))); // audit-allow: test
                assert!(messages.iter().any(|m| m.contains("background:true"))); // audit-allow: test
            }
            None => panic!("known prompt must render"), // audit-allow: test
        }
    }

    #[test]
    fn missing_required_argument_is_none() {
        match get_prompt("run_module_safely", None) {
            Some(_) => panic!("missing required args must not render"), // audit-allow: test
            None => {}
        }
    }

    #[test]
    fn unknown_prompt_is_none() {
        match get_prompt("no_such_prompt", None) {
            Some(_) => panic!("unknown prompt must not render"), // audit-allow: test
            None => {}
        }
    }
}
