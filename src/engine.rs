//! The decision engine — ONE pipeline for every language.
//!
//! Languages differ only in syntax, so the only per-language thing is a
//! `Scanner`. Guards, settings lookup, precedence, and message text are shared.
//! Adding a language is: write a scanner, add one row to the registry in
//! `syntax`, add a `[lang.<name>]` config section. Nothing here changes.
//!
//! Design rule, enforced by tests: every construct a scanner can name MUST be a
//! settable key and MUST take its verdict from configuration. No code path here
//! returns Ask or Deny from a hard-coded rule.
//!
//! The single deliberate exception is the protected-path check in `decide_file`,
//! which exists so vouch cannot be made to disarm itself.
//!
//! Message rule: a prompt says what the SETTING would allow in general, not just
//! what this one command is — turning a construct on is a standing decision, so
//! its scope has to be stated, along with the fact that guards still apply.

use crate::config::{Action, Config};
use crate::paths::{normalize, resolve_links};
use crate::protocol::Decision;

/// First lines of the protection reasons, pinned because the emission step
/// of mode-keyed shadow classifies protection asks by them — writer and
/// parser side by side so they cannot drift, the same pattern doctor's
/// rule-4 marker uses (see `parse_undeclared_option_line`).
pub const PROTECTED_FILE_LINE: &str = "vouch stopped on: protected file";
pub const WRITE_WALL_LINE: &str = "vouch stopped on: write wall";

/// Whether an ASK is a protection ask — the protected-list ask (either
/// site) or the `ask_paths` wall ask: vouch's deliberate always-fires
/// protections, the class that survives `stand_down = "keep-deny"`. Reads
/// the reason's FIRST line only; the banner, when present, is appended
/// after the reason and cannot reach it. Never called on a deny — the
/// `deny_paths` wall shares the wall first line and survives keep-deny by
/// verdict alone.
pub fn is_protection_ask(reason: &str) -> bool {
    matches!(reason.lines().next(), Some(l) if l == PROTECTED_FILE_LINE || l == WRITE_WALL_LINE)
}

fn is_guard_ask(reason: &str) -> bool {
    reason.lines().next().map_or(false, |l| {
        l.starts_with("vouch stopped on: ") && l.ends_with(" (guard)")
    }) || reason.contains(" (guard)")
}

fn is_specific_diagnostic_ask(reason: &str) -> bool {
    reason.contains("by reference:") || reason.contains("a callable was handed over")
}

fn is_policy_ask(reason: &str) -> bool {
    reason.contains("write.allow_paths")
        || reason.contains("read.allow_paths")
        || reason.contains("write.scope")
        || reason.contains("[[write.scope]]")
        || reason.contains("path outside every allowed area")
        || reason.contains("link target outside allowed area")
        || reason.contains("run.trust_nothing_under")
        || reason.contains("unresolved_path")
}

fn is_construct_ask(reason: &str) -> bool {
    reason.starts_with("vouch stopped on: ") && !reason.starts_with("vouch stopped on: unmodeled_command")
}

fn is_unmodeled_command_ask(reason: &str) -> bool {
    reason.starts_with("vouch stopped on: unmodeled_command")
}

/// Diagnostic specificity score for reasons of EQUAL action rank:
/// - Level 6: Protection ask (protected file, write wall)
/// - Level 5: Guard ask (dangerous operation described by a guard rule)
/// - Level 4: Specific diagnostic / by-reference finding (callable_argument, rebound_name, etc.)
/// - Level 3: Policy ask (write.allow_paths, read.allow_paths, write.scope, unresolved_path)
/// - Level 2: General construct ask (redirect, subshell, dynamic_command, etc.)
/// - Level 1: Unmodeled command ask (no description of program)
/// - Level 0: Generic fallback
fn reason_specificity(r: &str) -> u8 {
    if is_protection_ask(r) {
        6
    } else if is_guard_ask(r) {
        5
    } else if is_specific_diagnostic_ask(r) {
        4
    } else if is_policy_ask(r) {
        3
    } else if is_construct_ask(r) {
        2
    } else if is_unmodeled_command_ask(r) {
        1
    } else {
        0
    }
}

/// Whether a new (action, reason) takes the recorded-reason slot from the
/// held one — a strictly higher action rank always takes the slot (Deny > Ask > Allow).
/// At EQUAL action rank, a more diagnostically specific reason displaces a less specific
/// one (M2.211), preventing generic write policy or construct asks from masking
/// by-reference findings, guards, or protections. At equal specificity, the held reason
/// stays (first writer wins among equals).
fn wins_reason_slot(a: Action, reason: &str, held: &Option<(Action, String)>) -> bool {
    match held {
        None => true,
        Some((w, held_r)) => {
            if rank(a) > rank(*w) {
                true
            } else if rank(a) < rank(*w) {
                false
            } else {
                reason_specificity(reason) > reason_specificity(held_r)
            }
        }
    }
}

/// Plain-language description of a construct: what allowing it would permit
/// from now on. Help text, not policy.
fn describe(name: &str) -> &'static str {
    match name {
        "dynamic_command" => "the program name comes from a variable, so vouch cannot tell in advance which program runs",
        "dynamic_redirect" => "the output file comes from a variable, so vouch cannot tell in advance which file is written",
        "subshell" => "a nested command runs and its output is used here; the nested command itself is judged on its own",
        "background" => "the command is started in the background",
        "heredoc" => "input is supplied inline in the command",
        "function_def" => "a function is defined",
        "parse_failure" => "vouch could not read the command at all",
        "unmodeled_command" => "vouch has no description of what this program does",
        "type_literal" => "a .NET type is referenced, e.g. [System.IO.File]::Delete — vouch cannot follow what the type does",
        "call_operator" => "& is used to invoke something, and vouch may not be able to resolve what",
        "method_call" => "a method is called on an object",
        "expression" => "this is a PowerShell expression, not a command; vouch cannot say what it evaluates to",
        "redirect" => "output is written to a file",
        "assignment" => "a variable is assigned",
        "env_assignment" => "an environment variable is assigned",
        "keyword_foreach" => "a foreach loop; vouch reads the body but not how many times or over what",
        "keyword_while" => "a while loop; vouch reads the body but not the exit condition",
        "keyword_do" => "a do loop; vouch reads the body but not the exit condition",
        "keyword_switch" => "a switch statement; vouch reads the branches but not which is taken",
        "keyword_trap" => "an error trap",
        "keyword_class" => "a class definition",
        "keyword_try" => "a try/catch block",
        "unbalanced_quotes" => "the quotes do not balance, so vouch cannot split the command reliably",
        "unresolved_path" => "a written path still contains a variable, so vouch cannot tell which file it lands on",
        "evaluated_input" => "this runs text that is fetched or read at the moment it executes, so the thing that actually runs is not in the command vouch was given",
        "splatting" => "the parameters come from a hashtable, so vouch can see which program runs but not which paths or switches it is given",
        "wrap_depth_exceeded" => "this nests one wrapper inside another more times than vouch will follow, so the layers past the limit were never scanned",
        "dynamic_call" => "this calls something whose name vouch could not resolve — a variable, or the result of another expression — so it cannot tell what actually runs",
        "callback_argument" => "this hands a function to a call that will invoke it, and vouch cannot see what that function does",
        "callable_argument" => "a callable was handed over and vouch could not resolve it or fully judge what it does",
        "rebound_name" => "this uses a name whose meaning the line itself changed — a snippet rebinding it, or an assignment to a variable the shell reads when it looks a program name up — so vouch will not read it as the name's original meaning",
        "args_from_input" => "this runs a command whose arguments are read from standard input or from a file, so what that command acts on is not stated anywhere on the line",
        "wrap_unlocated" => "this program is described as running another command, and vouch could not find the command it was told to expect — so whatever runs inside the wrapper was never read",
        "wrap_ambiguous" => "a flag on this wrapper is described by nothing vouch knows, so it cannot tell whether the flag takes the next token as its value or whether the next token is the command that runs",
        "unreadable_language" => "this hands off a snippet in a language vouch has no scanner for, so it cannot tell what the snippet does — not even whether it writes anything",
        "unread_verb" => "vouch cannot determine which operation this command names because quoting, expansion, or an undescribed flag makes the verb unreadable",
        "brace_expansion" => "the shell rewrites a braced word into several words before the program runs, and this one is a form vouch does not reproduce — so the arguments the program really receives are not the ones on the line",
        "unmodeled_import" => "a top-level import statement names an unmodeled module outside the curated known-inert standard library set, executing code at import time",
        _ => "vouch recognises this but cannot follow what it does",
    }
}

fn act(a: Action, reason: String) -> Decision {
    match a {
        Action::Allow => Decision::Allow(reason),
        Action::Ask => Decision::Ask(reason),
        Action::Deny => Decision::Deny(reason),
    }
}

fn rank(a: Action) -> u8 {
    match a {
        Action::Allow => 0,
        Action::Ask => 1,
        Action::Deny => 2,
    }
}

/// A construct added after a config was written has no entry in it. Rather than
/// vouch picking a default, it inherits the one the user already declared for
/// the SAME kind of blindness. `dynamic_command` is that declaration: "vouch
/// cannot tell in advance what this does."
///
/// Returns the construct whose declared value should stand in, if any.
fn inherits_from(name: &str) -> Option<&'static str> {
    match name {
        // The code being run is not in the command at all.
        "evaluated_input" => Some("dynamic_command"),
        // The arguments come from a hashtable the scanner cannot read.
        "splatting" => Some("dynamic_command"),
        // `brace_expansion` is deliberately NOT here, and the absence is the
        // decision (spec 2026-08-20 §9.3): a config that never named it gets
        // the ask, not a value borrowed from `dynamic_command`. Inheritance is
        // how a construct comes to be settled by a key nobody wrote about it,
        // and a rewrite the shell performs on a literal line is not the same
        // blindness as a name that only exists at run time.
        _ => None,
    }
}

/// The action a construct actually got AND the setting that produced it, or
/// None when the config says nothing about it.
///
/// The setting travels with the action because a prompt has to be able to name
/// what decided it (§5), and for an inherited construct that is the DONOR's
/// key, not its own — naming its own would name a setting the operator never
/// wrote and whose value would not change the answer.
fn construct_setting_for(cfg: &Config, lang: &str, name: &str) -> Option<(Action, String)> {
    let (a, key) = deciding_construct_key(cfg, lang, name)?;
    Some((a, format!("lang.{lang}.constructs.{key}")))
}

/// The bare key whose configured value decides a construct's action: its own
/// name when the operator set it, else the donor's on inheritance
/// (`inherits_from`). `None` when neither is configured — the caller then
/// falls back to Ask, still naming `name` itself, since nothing was actually
/// decided.
fn deciding_construct_key<'a>(
    cfg: &Config,
    lang: &str,
    name: &'a str,
) -> Option<(Action, &'a str)> {
    if let Some(a) = cfg.named_construct_action(lang, name) {
        return Some((a, name));
    }
    let donor = inherits_from(name)?;
    let a = cfg.named_construct_action(lang, donor)?;
    Some((a, donor))
}

/// The action for a construct, falling back to an inherited declaration
/// before falling back to Ask — paired with the KEY that decided it (the
/// donor's on inheritance), so a caller can build a reason naming the setting
/// that actually turns the prompt off (CLAUDE.md §5) rather than a key the
/// operator never wrote and whose value would not change the answer.
fn construct_action_for(cfg: &Config, lang: &str, name: &str) -> (Action, String) {
    deciding_construct_key(cfg, lang, name)
        .map(|(a, key)| (a, key.to_string()))
        .unwrap_or_else(|| (Action::Ask, name.to_string()))
}

/// The prompt text for a construct, exposed so a test can assert that EVERY
/// construct names its own setting — the claim criterion 2 actually makes.
pub fn construct_reason_for(lang: &str, name: &str) -> String {
    construct_reason(lang, name)
}

/// `name` is the key the reason should NAME — callers reached through
/// `construct_action_for` pass the deciding key it returned (the donor's on
/// inheritance), not the construct that was actually detected, so the
/// setting this prints is one that genuinely changes the answer.
fn construct_reason(lang: &str, name: &str) -> String {
    format!(
        "vouch stopped on: {name}\n  \
         what that means: {}\n  \
         to allow this permanently, set lang.{lang}.constructs.{name} = \"allow\"\n  \
         that setting applies to EVERY command using this, from now on\n  \
         guards still apply — allowing this does not allow what a command does",
        describe(name)
    )
}

/// The sentence recorded in `grants` when a construct's OWN setting is what
/// allowed a line — the allow-side mirror of `construct_reason`, needed
/// because `worst` drops an Allow reason on the floor (see the guard-override
/// site's identical note): the final match only reads `grants`/`by_setting`
/// for an Allow verdict, so a construct that decided Allow — including one
/// that decided it by INHERITANCE, `key` then naming the donor — has to say
/// so here or the reason silently falls back to "allowed by vouch policy"
/// and the setting that actually decided the line is never named (CLAUDE.md
/// §5's "name the decider", extended to allows).
fn construct_grant(lang: &str, key: &str) -> String {
    format!("allowed by lang.{lang}.constructs.{key} = \"allow\" — {}", describe(key))
}

struct ScriptConstructDecision {
    action: Action,
    deciding_key: String,
    entry_num: usize,
    matched_under: String,
    sha256_matched: bool,
    why_place: String,
}

fn script_pattern_matches_canonical(
    pattern: &str,
    canonical_file: &str,
    home: &str,
    project_root: Option<&str>,
) -> Option<bool> {
    if let Ok(canon_pat) = crate::paths::canonical_existing_pattern_root(pattern, home, project_root) {
        return Some(canon_pat.matches(canonical_file));
    }
    let expanded = expand(pattern, home, project_root)?;
    let tree = expanded.ends_with("/**");
    let stem = expanded.strip_suffix("/**").unwrap_or(&expanded);
    let resolved_stem = normalize(&resolve_links(stem), home);
    if tree {
        Some(glob_match(
            &format!("{}/**", resolved_stem.trim_end_matches('/')),
            canonical_file,
        ))
    } else {
        Some(crate::paths::paths_eq(&resolved_stem, canonical_file))
    }
}

fn resolve_script_construct_override(
    cfg: &Config,
    lang: &str,
    name: &str,
    global_action: Action,
    prov: &crate::guards::InspectedScriptProvenance,
    home: Option<&str>,
    project_root: Option<&str>,
) -> Option<ScriptConstructDecision> {
    let lang_cfg = cfg.lang(lang)?;
    if lang_cfg.script_constructs.is_empty() {
        return None;
    }
    let here_home = home.unwrap_or("");
    let mut best: Option<ScriptConstructDecision> = None;

    for (idx, rule) in lang_cfg.script_constructs.iter().enumerate() {
        let Some((&want, deciding_key)) = rule
            .constructs
            .get(name)
            .map(|a| (a, name))
            .or_else(|| {
                inherits_from(name)
                    .and_then(|donor| rule.constructs.get(donor).map(|a| (a, donor)))
            })
        else {
            continue;
        };

        let sha256_matched = match &rule.sha256 {
            Some(digests) => {
                if !digests.iter().any(|d| d.eq_ignore_ascii_case(&prov.sha256_hex)) {
                    continue;
                }
                true
            }
            None => false,
        };

        let is_loosening = rank(want) < rank(global_action);
        let reached: Option<(String, String)> = if is_loosening {
            if !prov.place_proven {
                None
            } else {
                rule.under.iter().find_map(|pat| {
                    match script_pattern_matches_canonical(
                        pat,
                        &prov.canonical_path,
                        here_home,
                        project_root,
                    ) {
                        Some(true) => Some((
                            pat.clone(),
                            format!("inspected script file: {}", prov.canonical_path),
                        )),
                        _ => None,
                    }
                })
            }
        } else if !prov.place_proven {
            Some((
                rule.under.join(", "),
                format!(
                    "vouch cannot prove the working directory for relative script '{}' matches the directory it was inspected against",
                    prov.canonical_path
                ),
            ))
        } else {
            let mut matched_pat: Option<String> = None;
            let mut unresolved_pats: Vec<String> = Vec::new();
            for pat in &rule.under {
                match script_pattern_matches_canonical(
                    pat,
                    &prov.canonical_path,
                    here_home,
                    project_root,
                ) {
                    Some(true) => {
                        matched_pat = Some(pat.clone());
                        break;
                    }
                    Some(false) => {}
                    None => unresolved_pats.push(pat.clone()),
                }
            }
            if let Some(pat) = matched_pat {
                Some((
                    pat,
                    format!("inspected script file: {}", prov.canonical_path),
                ))
            } else if !unresolved_pats.is_empty() && !sha256_matched {
                Some((
                    unresolved_pats.join(", "),
                    format!(
                        "inspected script file: {}\n  pattern '{}' could not be resolved in this context, and a restricting rule applies until proven outside",
                        prov.canonical_path,
                        unresolved_pats.join(", ")
                    ),
                ))
            } else {
                None
            }
        };

        let Some((matched_under, why_place)) = reached else {
            continue;
        };

        if best.as_ref().map_or(true, |b| rank(want) > rank(b.action)) {
            best = Some(ScriptConstructDecision {
                action: want,
                deciding_key: deciding_key.to_string(),
                entry_num: idx + 1,
                matched_under,
                sha256_matched,
                why_place,
            });
        }
    }

    best
}

/// Folds every `(key, detail, lang_override)` construct the wrapper-EXPANSION
/// walk raised into `worst` — same shape as the parse-failure and wrap-depth
/// channels just above, kept as its own function so a synthetic entry can
/// drive the routing directly in a test without a real producer (none lands
/// with this change; see the `Expanded` struct doc). Attributed to the HOST
/// language when `lang_override` is `None` (`wrap_unlocated`,
/// `evaluated_input`); `unreadable_language` carries its own snippet's
/// language instead, so a javascript snippet on a bash line names
/// `lang.javascript.constructs.unreadable_language`, matching the identical
/// construct on the tool path (M2.79/M2.73).
fn fold_expansion_constructs(
    cfg: &Config,
    lang: &str,
    constructs: &[(String, String, Option<String>)],
    worst: &mut Option<(Action, String)>,
    grants: &mut Vec<String>,
) {
    for (key, detail, lang_override) in constructs {
        let key_lang = lang_override.as_deref().unwrap_or(lang);
        let (a, setting_key) = construct_action_for(cfg, key_lang, key);
        if a == Action::Allow {
            remember(grants, construct_grant(key_lang, &setting_key));
        }
        let reason = format!("{}\n  {detail}", construct_reason(key_lang, &setting_key));
        if wins_reason_slot(a, &reason, worst) {
            *worst = Some((a, reason));
        }
    }
}

/// The action, as the config spells it — the word an operator would type.
fn action_word(a: Action) -> &'static str {
    match a {
        Action::Allow => "allow",
        Action::Ask => "ask",
        Action::Deny => "deny",
    }
}

/// `overrode` is the sentence a place-scoped override wrote about itself, or
/// `None` when the global `[guards]` action decided. It REPLACES the setting
/// line rather than sitting beside it: when an override decided,
/// `guards.<name>` is not the setting that turns this prompt off, and naming it
/// would hand the operator an off-switch that does not switch anything off
/// (CLAUDE.md §5).
fn guard_reason(hit: &crate::guards::Hit, a: Action, overrode: Option<&str>) -> String {
    let mut lines = Vec::new();
    lines.push(format!("vouch stopped on: {} (guard)", hit.guard));
    if let Some(desc) = crate::guards::guard_description(&hit.guard) {
        lines.push(format!("  what that means: {desc}"));
    }
    lines.push(format!("  command: {}", hit.detail));
    if let Some(resolved) = &hit.resolved_target {
        lines.push(format!("  resolved: {}", resolved));
    } else if let Some(unres) = &hit.unresolvable_target {
        lines.push(format!("  {}", unres));
    }
    lines.push(format!(
        "  rule source: {}",
        if hit.source.trim().is_empty() {
            "unspecified"
        } else {
            hit.source.as_str()
        }
    ));
    lines.push("  guards ask every time on purpose — approving this once does not create a rule".to_string());
    lines.push(match overrode {
        Some(s) => format!("  setting: {s}"),
        None => format!(
            "  setting: guards.{} (currently \"{}\")",
            hit.guard,
            action_word(a)
        ),
    });
    lines.join("\n")
}

/// The whole decision, for any language.
pub fn decide_command(cfg: &Config, lang: &str, src: &str) -> Decision {
    decide_command_in(cfg, lang, src, None, None)
}

/// Same as `decide_command`, with an optional explicit knowledge reference.
pub fn decide_command_with_knowledge(
    cfg: &Config,
    lang: &str,
    src: &str,
    kb: Option<&crate::guards::Knowledge>,
) -> Decision {
    decide_command_in_with_knowledge(cfg, lang, src, None, None, kb)
}

/// Same, with the context needed to check file writes the command performs.
pub fn decide_command_in(
    cfg: &Config,
    lang: &str,
    src: &str,
    home: Option<&str>,
    project_root: Option<&str>,
) -> Decision {
    decide_command_at(cfg, lang, src, home, project_root, None)
}

/// Same as `decide_command_in`, with an optional explicit knowledge reference.
pub fn decide_command_in_with_knowledge(
    cfg: &Config,
    lang: &str,
    src: &str,
    home: Option<&str>,
    project_root: Option<&str>,
    kb: Option<&crate::guards::Knowledge>,
) -> Decision {
    decide_command_at_with_knowledge(cfg, lang, src, home, project_root, None, kb)
}

/// With the working directory, so relative write targets resolve. Without it,
/// `rm -f scripts/x.py` looks like a path outside every scope — a real false
/// positive found by diffing against live traffic.
///
/// `None` here means the CALLER has no directory to offer and is content for
/// a relative target to be judged as written — the pre-cwd behaviour every
/// `decide_command`/`decide_command_in` caller still gets. It does NOT mean
/// "the directory is unknown": for that, which is a hole and must ask, see
/// `decide_command_in_unknown_dir`.
pub fn decide_command_at(
    cfg: &Config,
    lang: &str,
    src: &str,
    home: Option<&str>,
    project_root: Option<&str>,
    cwd: Option<&str>,
) -> Decision {
    decide_command_at_with_knowledge(cfg, lang, src, home, project_root, cwd, None)
}

/// Same as `decide_command_at`, with an optional explicit knowledge reference.
pub fn decide_command_at_with_knowledge(
    cfg: &Config,
    lang: &str,
    src: &str,
    home: Option<&str>,
    project_root: Option<&str>,
    cwd: Option<&str>,
    kb: Option<&crate::guards::Knowledge>,
) -> Decision {
    decide_command_from_with_knowledge(cfg, lang, src, home, project_root, start_state(cwd), kb)
}

/// For a caller that knows the command runs SOMEWHERE it cannot name, and
/// says why. Every relative destination is then unresolvable rather than
/// judged as written, which is the difference between a verdict about the
/// command and a verdict about wherever the vouch process happens to have
/// been started.
///
/// This is what a tool snippet gets when its `[[tool]]` entry makes no
/// `cwd_from_call` claim (spec 2026-08-05 §Schema rule 4). It is deliberately
/// a separate entry point rather than a change to what `cwd: None` means:
/// `decide_command_in` callers — `vouch explain`'s library twin, the corpus
/// replay, the property walk — genuinely have no directory and have judged
/// relative targets as written since before working directories were plumbed
/// through, and turning that into an ask would change what those numbers
/// measure without anyone deciding to.
pub fn decide_command_in_unknown_dir(
    cfg: &Config,
    lang: &str,
    src: &str,
    home: Option<&str>,
    project_root: Option<&str>,
    cause: &str,
) -> Decision {
    decide_command_in_unknown_dir_with_knowledge(cfg, lang, src, home, project_root, cause, None)
}

/// Same as `decide_command_in_unknown_dir`, with an optional explicit knowledge reference.
pub fn decide_command_in_unknown_dir_with_knowledge(
    cfg: &Config,
    lang: &str,
    src: &str,
    home: Option<&str>,
    project_root: Option<&str>,
    cause: &str,
    kb: Option<&crate::guards::Knowledge>,
) -> Decision {
    decide_command_from_with_knowledge(
        cfg,
        lang,
        src,
        home,
        project_root,
        CdState::Unknown(cause.to_string()),
        kb,
    )
}


pub(crate) fn scan_with_config(cfg: &Config, lang: &str, src: &str) -> Result<crate::syntax::Scan, String> {
    if lang == "powershell" {
        crate::powershell_worker::parse_with_fallback(src, cfg)
    } else {
        match crate::syntax::scanner_for(lang) {
            Some(s) => s.scan(src),
            None => Err(format!("unsupported language: {lang}")),
        }
    }
}

/// Traces command execution through all six stages of the decision pipeline:
/// 1. Syntax & Tokenization
/// 2. Working Directory Context
/// 3. Protected File Boundary
/// 4. Guard Rules & Target Resolution
/// 5. Filesystem Write Verification
/// 6. Program Recognition & Verdict
pub fn trace_command_at(
    cfg: &Config,
    lang: &str,
    src: &str,
    home: Option<&str>,
    project_root: Option<&str>,
    cwd: Option<&str>,
) -> DecisionTrace {
    let decision = decide_command_at(cfg, lang, src, home, project_root, cwd);
    let mut steps = Vec::new();

    if crate::syntax::scanner_for(lang).is_none() && lang != "powershell" {
        steps.push(PipelineStep {
            name: "Syntax & Tokenization",
            title: format!("unsupported language: {lang}"),
            details: vec!["vouch does not have a parser registered for this language".to_string()],
        });
        return DecisionTrace {
            steps,
            decision,
            evaluations: Vec::new(),
        };
    }

    let mut scan = match scan_with_config(cfg, lang, src) {
        Ok(s) => s,
        Err(e) => {
            steps.push(PipelineStep {
                name: "Syntax & Tokenization",
                title: format!("syntax parse error ({e})"),
                details: vec![format!("error: {e}"), format!("setting: lang.{lang}.constructs.parse_failure")],
            });
            return DecisionTrace {
                steps,
                decision,
                evaluations: Vec::new(),
            };
        }
    };

    let assigned = assignments_in_effect(&scan.assignments);
    let start = start_state(cwd);
    for c in scan.commands.iter_mut() {
        c.head = resolve_with_assignments(&c.head, &c.env_assigns, start.known_dir());
    }

    let kb = crate::guards::in_effect();
    let caps = |l: &str| cfg.lang(l).and_then(|lc| lc.wrap_depth).unwrap_or(4);
    let mut fork = crate::guards::ForkCursor::new(&[]);
    let expanded = collect_expanded(
        kb,
        &scan,
        lang,
        &caps,
        &mut fork,
        start.known_dir(),
        Some(cfg.max_script_bytes(lang)),
    );

    // Step 1: Syntax & Tokenization
    let mut step1_details = Vec::new();
    step1_details.push(format!("language: {lang}"));
    step1_details.push(format!("raw text: {}", src.trim()));
    step1_details.push(format!("top-level commands: {}", scan.commands.len()));
    step1_details.push(format!("expanded execution commands: {}", expanded.cmds.len()));
    for (idx, cmd) in expanded.cmds.iter().enumerate() {
        let head = crate::guards::base(&cmd.head);
        step1_details.push(format!("  [{}] {} {}", idx + 1, head, cmd.args.join(" ")));
    }
    if !assigned.is_empty() {
        let mut ass_keys: Vec<_> = assigned.keys().collect();
        ass_keys.sort();
        step1_details.push(format!("assignments: {}", ass_keys.iter().map(|k| format!("${k}")).collect::<Vec<_>>().join(", ")));
    }
    steps.push(PipelineStep {
        name: "Syntax & Tokenization",
        title: format!("parsed {} execution command(s)", expanded.cmds.len()),
        details: step1_details,
    });

    // Step 2: Working Directory Context
    let resolve = |c: &crate::shell::Cmd, raw: &str| resolve_with_assignments(raw, &c.env_assigns, start.known_dir());
    let timeline = scoped_cd_timelines(
        kb,
        &expanded.cmds,
        &expanded.execution_sites,
        &expanded.scope_parents,
        &expanded.langs,
        &expanded.inherited_run_dir,
        &resolve,
        home,
        is_cdpath_bound(&assigned),
        &start,
    );
    let mut step2_details = Vec::new();
    let initial_dir = start.known_dir().unwrap_or("none (process working dir)");
    step2_details.push(format!("initial working directory: {initial_dir}"));
    for (idx, cmd) in expanded.cmds.iter().enumerate() {
        let base_set = timeline.base_set_at(idx, &expanded.cmds);
        let place = base_set.single_known().unwrap_or("unresolved directory");
        let head = crate::guards::base(&cmd.head);
        step2_details.push(format!("  [{}] {head} running in: {place}", idx + 1));
    }
    steps.push(PipelineStep {
        name: "Working Directory Context",
        title: format!("tracked execution locations for {} command(s)", expanded.cmds.len()),
        details: step2_details,
    });

    // Step 3: Protected File Boundary
    let mut step3_details = Vec::new();
    let mut protected_hit = false;
    if let Some(h) = home {
        for site in &expanded.snippets {
            if let Some(hit) = mentions_protected(cfg, h, project_root, &site.src) {
                protected_hit = true;
                step3_details.push(format!("snippet mentions protected path: {hit}"));
            }
        }
        for (idx, c) in expanded.cmds.iter().enumerate() {
            let here_set = timeline.base_set_at(idx, &expanded.cmds);
            let here_pwd = here_set.single_known().or_else(|| start.known_dir());
            for arg in &c.args {
                let resolved = resolve_with_assignments(arg, &c.env_assigns, here_pwd);
                if let Some(hit) = mentions_protected(cfg, h, project_root, &resolved) {
                    protected_hit = true;
                    step3_details.push(format!("command argument mentions protected path: {hit}"));
                }
            }
        }
    }
    if !protected_hit {
        step3_details.push("no vouch configuration or protected paths referenced".to_string());
    }
    steps.push(PipelineStep {
        name: "Protected File Boundary",
        title: if protected_hit { "protected configuration path referenced".to_string() } else { "cleared (no protected paths)".to_string() },
        details: step3_details,
    });

    // Step 4: Guard Rules & Target Resolution
    let mut step4_details = Vec::new();
    let hits = crate::guards::check_each_in(kb, &expanded.cmds, &expanded.langs);
    let mut resolved_hits = Vec::new();
    for (i, mut hit) in hits {
        let base_set = timeline.base_set_at(i, &expanded.cmds);
        let here_pwd = base_set.single_known().or_else(|| start.known_dir());
        let (res_target, unres_target) = resolve_guard_target_for(&expanded.cmds[i], &expanded.cmds[i].env_assigns, here_pwd);
        hit.resolved_target = res_target;
        hit.unresolvable_target = unres_target;
        step4_details.push(format!("guard tripped: {}", hit.guard));
        step4_details.push(format!("  command: {}", hit.detail));
        if let Some(r) = &hit.resolved_target {
            step4_details.push(format!("  resolved: {r}"));
        } else if let Some(u) = &hit.unresolvable_target {
            step4_details.push(format!("  {u}"));
        }
        let action = cfg.guard_action(&hit.guard);
        resolved_hits.push((i, hit, action, None));
    }
    if resolved_hits.is_empty() {
        step4_details.push("all commands cleared guard rule checks".to_string());
    }
    steps.push(PipelineStep {
        name: "Guard Rules & Target Resolution",
        title: if resolved_hits.is_empty() { "cleared (0 guard rules tripped)".to_string() } else { format!("{} guard rule(s) tripped", resolved_hits.len()) },
        details: step4_details,
    });

    // Step 5: Filesystem Write Verification
    let mut step5_details = Vec::new();
    if scan.redirect_targets.is_empty() {
        step5_details.push("no redirection or file write streams".to_string());
    } else {
        for target in &scan.redirect_targets {
            step5_details.push(format!("redirect destination: {target}"));
        }
    }
    steps.push(PipelineStep {
        name: "Filesystem Write Verification",
        title: if scan.redirect_targets.is_empty() { "read-only / no redirection writes".to_string() } else { format!("{} redirect write destination(s)", scan.redirect_targets.len()) },
        details: step5_details,
    });

    // Step 6: Program Recognition & Verdict
    let mut step6_details = Vec::new();
    let unmodeled_items: Vec<UnmodeledItem> = Vec::new();
    let evals = compute_command_accounting(
        &scan.commands,
        &expanded.top_level_owner,
        &expanded.langs,
        &resolved_hits,
        &unmodeled_items,
        kb,
        cfg,
        lang,
    );
    for (idx, ev) in evals.iter().enumerate() {
        step6_details.push(format!("command #{}: {} -> {}", idx + 1, ev.summary, ev.status));
    }
    let outcome_title = match &decision {
        Decision::Allow(_) => "verdict: ALLOW",
        Decision::Ask(_) => "verdict: ASK",
        Decision::Deny(_) => "verdict: DENY",
        Decision::Abstain => "verdict: ABSTAIN",
    };
    steps.push(PipelineStep {
        name: "Program Recognition & Verdict",
        title: outcome_title.to_string(),
        details: step6_details,
    });

    DecisionTrace {
        steps,
        decision,
        evaluations: evals,
    }
}

/// The directory a command line STARTS in, before any directory change in it.
fn start_state(cwd: Option<&str>) -> CdState {
    match cwd {
        Some(d) if !d.is_empty() => CdState::Known(d.to_string()),
        _ => CdState::NoDirectory,
    }
}

/// How many readings of one line's ambiguous wrappers vouch will judge before
/// it stops enumerating and says so.
///
/// Past this, the line has more undescribed wrapper flags than a verdict can
/// meaningfully be composed from, and enumerating further is guessing at
/// scale rather than at one token: `wrap_unlocated` says the walk could not
/// place the wrapped command, which is exactly what has happened.
const MAX_WRAPPER_READINGS: usize = 8;

/// The decision for one line, over EVERY reading of its ambiguous wrappers.
///
/// An undescribed dash-led token in a wrapper's arguments leaves the wrapped
/// command's head genuinely ambiguous — `command --unknown rm -rf d` either
/// hands `rm` to `--unknown` as a value or runs it. Picking one reading is a
/// guess either way, so vouch judges both and composes:
///
/// - every reading agreed → that verdict, reasoned by the reading the entry's
///   own vocabulary implies (the all-zero one), since the vocabulary never
///   says the undescribed flag takes a value;
/// - the readings disagreed → the most restrictive verdict, never lowered,
///   carrying `wrap_ambiguous` to name the flag that caused the split and the
///   key that would describe it.
///
/// A superseded design removed the wrapped command from judgement altogether
/// when its position was ambiguous; that was found unsound, because the
/// reading it dropped is the one that runs.
fn decide_command_from_with_knowledge(
    cfg: &Config,
    lang: &str,
    src: &str,
    home: Option<&str>,
    project_root: Option<&str>,
    start: CdState,
    kb_opt: Option<&crate::guards::Knowledge>,
) -> Decision {
    let scan = match scan_with_config(cfg, lang, src) {
        Ok(s) => s,
        Err(_) if crate::syntax::scanner_for(lang).is_none() && lang != "powershell" => return Decision::Abstain,
        Err(e) => {
            let reason = format!(
                "vouch could not read this {lang} command ({e})\n  \
                 either the command is malformed, or vouch's parser has a gap — \
                 this is not a judgement about what the command does\n  \
                 setting: lang.{lang}.constructs.parse_failure"
            );
            return act(cfg.construct_action(lang, "parse_failure"), reason);
        }
    };

    let in_effect_kb;
    let kb = match kb_opt {
        Some(k) => k,
        None => {
            in_effect_kb = crate::guards::in_effect();
            in_effect_kb
        }
    };

    // Fast path: evaluate reading 0 (all choices 0).
    let (base_verdict, root_points) =
        judge_parsed(cfg, lang, scan.clone(), home, project_root, start.clone(), &[], kb);

    // If no fork offers choices (factor > 1), pass 0 is the entire answer.
    let root_split = root_points.iter().enumerate().find(|(_, p)| p.factor > 1);
    let Some((root_at, root_point)) = root_split else {
        return base_verdict;
    };

    // Splitting discovery from judgement (M2.142(a)):
    // Prefixes that encounter subsequent forks only require the branch fork list,
    // discovered cheaply via wrapper expansion without running guards, write checks,
    // or place scopes. Full decision evaluation is performed only for terminal leaf readings.
    let mut frontier: Vec<Vec<usize>> = Vec::new();
    let mut done: Vec<(Vec<usize>, Decision)> = Vec::new();
    let mut split: Option<crate::guards::ForkPoint> = Some(root_point.clone());

    for k in 0..root_point.factor {
        let mut next = Vec::new();
        next.resize(root_at, 0);
        next.push(k);
        frontier.push(next);
    }

    while let Some(prefix) = frontier.pop() {
        let points = discover_fork_points(kb, cfg, &scan, lang, &start, &prefix);
        match points.iter().enumerate().skip(prefix.len()).find(|(_, p)| p.factor > 1) {
            Some((at, point)) => {
                if split.is_none() {
                    split = Some(point.clone());
                }
                for k in 0..point.factor {
                    let mut next = prefix.clone();
                    next.resize(at, 0);
                    next.push(k);
                    frontier.push(next);
                }
            }
            None => {
                let verdict = if prefix.iter().all(|k| *k == 0) {
                    base_verdict.clone()
                } else {
                    let (v, _) = judge_parsed(cfg, lang, scan.clone(), home, project_root, start.clone(), &prefix, kb);
                    v
                };
                done.push((prefix, verdict));
            }
        }
        if done.len() + frontier.len() > MAX_WRAPPER_READINGS {
            let detail = match &split {
                Some(p) => format!(
                    "`{}` and the flags after it leave more readings of `{}`'s arguments than \
                     vouch will judge",
                    p.token, p.program
                ),
                None => "this line has more wrapper readings than vouch will judge".to_string(),
            };
            let (a, key) = construct_action_for(cfg, lang, "wrap_unlocated");
            let reason = format!("{}\n  {detail}", construct_reason(lang, &key));
            return match a {
                Action::Allow => match base_verdict {
                    Decision::Allow(_) => {
                        with_extra_reason(base_verdict, &construct_grant(lang, &key))
                    }
                    stricter => stricter,
                },
                _ if rank(a) > decision_rank(&base_verdict) => act(a, reason),
                _ => with_extra_reason(base_verdict, &reason),
            };
        }
    }

    // The all-zero reading always exists: every split pushes a `0` branch, and
    // extending an all-zero prefix with `0` keeps it all-zero. `expect` rather
    // than a fallback, because a missing one would mean the enumeration above
    // stopped reporting its own choices.
    let (_, vocabulary_reading) = done
        .iter()
        .find(|(picks, _)| picks.iter().all(|k| *k == 0))
        .expect("the reading every entry's vocabulary implies is always enumerated");
    let top = done.iter().map(|(_, d)| decision_rank(d)).max().unwrap_or(0);
    let disagreed = done.iter().any(|(_, d)| decision_rank(d) != top);
    if !disagreed {
        return vocabulary_reading.clone();
    }
    // Deterministic across runs: the frontier is a stack, so the order
    // verdicts land in `done` depends on how the splits interleaved. Choosing
    // by the picks vector makes the reason the same every time.
    let mut strictest: Vec<&(Vec<usize>, Decision)> =
        done.iter().filter(|(_, d)| decision_rank(d) == top).collect();
    strictest.sort_by(|a, b| a.0.cmp(&b.0));
    let restrictive = strictest[0].1.clone();
    let Some(point) = split else { return restrictive };
    // The ambiguity note is itself settable (§5): turning it off leaves the
    // restrictive verdict standing and its own reason speaking, and turning it
    // to deny raises the line, which is the only direction a construct is ever
    // allowed to move a verdict it did not cause.
    let (a, key) = construct_action_for(cfg, lang, "wrap_ambiguous");
    let detail = format!(
        "`{}` is described by nothing vouch knows about `{}`, so it cannot tell whether the \
         token after it is that flag's value or the command that runs — both readings were \
         judged and the stricter answer is the one above\n  to remove the ambiguity, describe \
         `{}` in my-knowledge.toml under that program's `value_options` (it takes a value) or \
         `no_value_options` (it does not)",
        point.token, point.program, point.token
    );
    match a {
        // Allowed — and the allow SAYS so. Every other construct channel
        // records the grant that let a line through, so an operator reading
        // an allow can see which setting decided it; this one returned the
        // readings' own verdict silently, which is the same prompt-with-no-
        // named-setting defect in the allow direction (CLAUDE.md §5). Two
        // independent cleanup reviews found it in the same pass.
        Action::Allow => with_extra_reason(restrictive, &construct_grant(lang, &key)),
        _ if rank(a) > decision_rank(&restrictive) => {
            act(a, format!("{}\n  {detail}", construct_reason(lang, &key)))
        }
        _ => with_extra_reason(restrictive, &format!("{}\n  {detail}", construct_reason(lang, &key))),
    }
}

/// The strictness of a whole decision, on the same scale `rank` gives an
/// `Action`. Abstain ranks WITH ask: it is what vouch says when it will not
/// answer, and a reading that will not answer must never be composed as if it
/// had allowed.
fn decision_rank(d: &Decision) -> u8 {
    match d {
        Decision::Allow(_) => rank(Action::Allow),
        Decision::Ask(_) | Decision::Abstain => rank(Action::Ask),
        Decision::Deny(_) => rank(Action::Deny),
    }
}

/// Adds a second paragraph to a decision's reason, keeping the verdict.
/// `Abstain` carries no reason to add one to, so it is returned unchanged.
fn with_extra_reason(d: Decision, extra: &str) -> Decision {
    match d {
        Decision::Allow(r) => Decision::Allow(format!("{r}\n  {extra}")),
        Decision::Ask(r) => Decision::Ask(format!("{r}\n  {extra}")),
        Decision::Deny(r) => Decision::Deny(format!("{r}\n  {extra}")),
        Decision::Abstain => Decision::Abstain,
    }
}

fn assignments_in_effect(
    assignments: &[(String, Option<String>)],
) -> std::collections::HashMap<String, Option<String>> {
    assignments.iter().cloned().collect()
}

/// Whether CDPATH is bound: command-line prefix/same-line assignments take
/// precedence (empty clears it, unreadable fails closed, non-empty binds it),
/// falling back to the ambient process environment (M2.45).
fn is_cdpath_bound(assigned: &std::collections::HashMap<String, Option<String>>) -> bool {
    match assigned.get("CDPATH") {
        Some(Some(val)) => !val.is_empty(),
        Some(None) => true,
        None => std::env::var_os("CDPATH").map(|s| !s.is_empty()).unwrap_or(false),
    }
}

/// Resolve one scanner token exactly as the decision path does: the last
/// same-line assignment wins (including an unreadable poisoned value), absent
/// names may use the process environment, and recursive expansion is bounded.
fn resolve_with_assignments(
    raw: &str,
    assigned: &std::collections::HashMap<String, Option<String>>,
    pwd: Option<&str>,
) -> String {
    let lookup = |name: &str| match assigned.get(name) {
        Some(value) => value.clone(),
        None if name == "PWD" => pwd.map(str::to_string),
        None => std::env::var(name).ok(),
    };
    let mut text = crate::paths::unquote(raw).to_string();
    for _ in 0..4 {
        let next = crate::paths::expand_env_with(&text, &lookup);
        if next == text {
            break;
        }
        text = next;
    }
    crate::paths::unquote(&text).to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandEvaluation {
    pub head: String,
    pub summary: String,
    pub status: String,
    pub action: Action,
}

#[derive(Debug, Clone)]
pub struct PipelineStep {
    pub name: &'static str,
    pub title: String,
    pub details: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct DecisionTrace {
    pub steps: Vec<PipelineStep>,
    pub decision: Decision,
    pub evaluations: Vec<CommandEvaluation>,
}

fn contains_variable_syntax(s: &str) -> bool {
    let ch: Vec<char> = s.chars().collect();
    for i in 0..ch.len() {
        if ch[i] == '$' {
            if i + 1 < ch.len()
                && (ch[i + 1].is_ascii_alphanumeric() || ch[i + 1] == '_' || ch[i + 1] == '{')
            {
                return true;
            }
        }
        if ch[i] == '%' {
            if let Some(end) = (i + 1..ch.len()).find(|&j| ch[j] == '%') {
                let name: String = ch[i + 1..end].iter().collect();
                if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    return true;
                }
            }
        }
    }
    false
}

fn extract_variable_names(raw: &str) -> Vec<String> {
    let mut names = Vec::new();
    let ch: Vec<char> = raw.chars().collect();
    let mut i = 0;
    while i < ch.len() {
        if ch[i] == '%' {
            if let Some(end) = (i + 1..ch.len()).find(|&j| ch[j] == '%') {
                let name: String = ch[i + 1..end].iter().collect();
                if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    names.push(name);
                    i = end + 1;
                    continue;
                }
            }
        }
        if ch[i] == '$' {
            let is_dollar_env = ch.len() >= i + 5
                && ch[i + 1].to_ascii_lowercase() == 'e'
                && ch[i + 2].to_ascii_lowercase() == 'n'
                && ch[i + 3].to_ascii_lowercase() == 'v'
                && ch[i + 4] == ':';
            if is_dollar_env {
                let start = i + 5;
                let end = (start..ch.len())
                    .find(|&j| !(ch[j].is_ascii_alphanumeric() || ch[j] == '_'))
                    .unwrap_or(ch.len());
                let name: String = ch[start..end].iter().collect();
                if !name.is_empty() {
                    names.push(name);
                    i = end;
                    continue;
                }
            } else if ch.get(i + 1) == Some(&'{') {
                if let Some(end) = (i + 2..ch.len()).find(|&j| ch[j] == '}') {
                    let name: String = ch[i + 2..end].iter().collect();
                    if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                        names.push(name);
                        i = end + 1;
                        continue;
                    }
                }
            } else {
                let start = i + 1;
                let end = (start..ch.len())
                    .find(|&j| !(ch[j].is_ascii_alphanumeric() || ch[j] == '_'))
                    .unwrap_or(ch.len());
                let name: String = ch[start..end].iter().collect();
                if !name.is_empty() {
                    names.push(name);
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
    names
}

fn resolve_guard_target_for(
    cmd: &crate::syntax::Cmd,
    assigned: &std::collections::HashMap<String, Option<String>>,
    pwd: Option<&str>,
) -> (Option<String>, Option<String>) {
    let lookup = |name: &str| match assigned.get(name) {
        Some(value) => value.clone(),
        None if name == "PWD" => pwd.map(str::to_string),
        None => std::env::var(name).ok(),
    };

    let mut has_var = false;
    let mut unresolvable: Option<String> = None;

    for arg in &cmd.args {
        if contains_variable_syntax(arg) {
            has_var = true;
            let names = extract_variable_names(arg);
            for n in names {
                if lookup(&n).is_none() {
                    if unresolvable.is_none() {
                        unresolvable = Some(format!("vouch could not work out what ${n} is"));
                    }
                }
            }
        }
    }

    if let Some(unres) = unresolvable {
        return (None, Some(unres));
    }

    if has_var {
        let resolved_args: Vec<String> = cmd
            .args
            .iter()
            .map(|a| resolve_with_assignments(a, assigned, pwd))
            .collect();
        let head = crate::guards::base(&cmd.head);
        let joined = format!("{} {}", head, resolved_args.join(" "));
        return (Some(joined.chars().take(200).collect()), None);
    }

    (None, None)
}

/// Discover fork points for one prefix of ambiguous wrapper choices using only
/// the expansion walk (M2.142(a)), without running full decision adjudication.
fn discover_fork_points(
    kb: &crate::guards::Knowledge,
    cfg: &Config,
    scan: &crate::syntax::Scan,
    lang: &str,
    start: &CdState,
    picks: &[usize],
) -> Vec<crate::guards::ForkPoint> {
    let caps = |l: &str| cfg.lang(l).and_then(|lc| lc.wrap_depth).unwrap_or(4);
    let mut fork = crate::guards::ForkCursor::new(picks);
    let _ = collect_expanded(
        kb,
        scan,
        lang,
        &caps,
        &mut fork,
        start.known_dir(),
        Some(cfg.max_script_bytes(lang)),
    );
    fork.points().to_vec()
}

/// The whole decision, under ONE reading of every ambiguous wrapper.
///
/// `picks` selects a reading at each fork the walk meets, in visit order; an
/// empty vector takes the reading each entry's own vocabulary implies. The
/// fork points it met come back alongside the verdict, so the driver above
/// can enumerate the readings it has not tried yet.
#[allow(dead_code)]
fn judge_once(
    cfg: &Config,
    lang: &str,
    src: &str,
    home: Option<&str>,
    project_root: Option<&str>,
    start: CdState,
    picks: &[usize],
) -> (Decision, Vec<crate::guards::ForkPoint>) {
    let scan = match scan_with_config(cfg, lang, src) {
        Ok(s) => s,
        Err(_) => return (Decision::Abstain, Vec::new()),
    };

    judge_parsed(cfg, lang, scan, home, project_root, start, picks, crate::guards::in_effect())
}

/// The whole decision, under ONE reading of every ambiguous wrapper, over an already-parsed Scan.
fn judge_parsed(
    cfg: &Config,
    lang: &str,
    mut scan: crate::syntax::Scan,
    home: Option<&str>,
    project_root: Option<&str>,
    start: CdState,
    picks: &[usize],
    kb: &crate::guards::Knowledge,
) -> (Decision, Vec<crate::guards::ForkPoint>) {
    let mut fork = crate::guards::ForkCursor::new(picks);
    let mut worst: Option<(Action, String)> = None;

    // Variables assigned in this same text. A later assignment to the same
    // name wins, which is the order the shell would apply — poisoned (`None`)
    // entries included, so a name whose LAST write is poisoned stays poisoned
    // even if an earlier write in the same text was readable.
    let assigned = assignments_in_effect(&scan.assignments);
    // A name whose last same-line write vouch could not read must resolve to
    // NOTHING — never fall through to the judging process's own environment
    // (M2.122). The two cases a lookup can land in are different questions:
    // the name is ABSENT from this text's own assignments (fall through to
    // the environment, unchanged from before), or it is PRESENT with a
    // poisoned last write (answer `None` outright, and stop — env is not
    // consulted for a name this text itself just tried and failed to set).
    // 0. Resolve the PROGRAM NAME the same way a written path is resolved.
    //
    // `PY="C:/…/python.exe" "$PY" -c "…"` states the program one token earlier,
    // and vouch was reading the head as the literal text `"$PY"` — unknown
    // program, no wrapper, snippet never examined. Written paths have been
    // resolved this way since 2026-07-25; heads were not, so the same command
    // got two different answers depending on which half you looked at.
    for c in scan.commands.iter_mut() {
        c.head = resolve_with_assignments(&c.head, &c.env_assigns, start.known_dir());
    }

    // 1. Guards — what the command DOES. Same set for every language.
    //
    // `collect_expanded` (below) walks `scan.commands` one top-level command
    // at a time and expands wrappers. Each top-level occurrence keeps its
    // outer order; a parsed child keeps its scanner-local order and scope;
    // synthetic wrapper occurrences inherit attribution without claiming a
    // scanner event. Expanding the whole list and indexing `scan.order` by
    // position in the result would read some other command's order.
    // How many layers of wrapper nesting the walk below scans before it stops
    // and reports rather than silently dropping the rest (M2.55): the
    // operator's own `lang.<name>.wrap_depth`, or the built-in default when
    // they have not set one.
    let caps = |l: &str| cfg.lang(l).and_then(|lc| lc.wrap_depth).unwrap_or(4);
    let Expanded {
        cmds: all_cmds,
        execution_sites: all_execution_sites,
        scope_parents,
        scope_table,
        langs: all_langs,
        provenance: all_provenance,
        args_from_input: all_args_from_input,
        args_complete: all_args_complete,
        snippets,
        wrap_depth_exceeded,
        parse_failures,
        constructs: expansion_constructs,
        inherited_run_dir: all_inherited,
        top_level_owner: _,
        assignments: all_assignments,
    } = collect_expanded(
        kb,
        &scan,
        lang,
        &caps,
        &mut fork,
        start.known_dir(),
        Some(cfg.max_script_bytes(lang)),
    );

    // Heredocs captured in THIS text that the locator (inside
    // `collect_expanded` -> `expand_wrappers_with_sources`) did not consume
    // keep today's `heredoc` construct — the same predicate the locator used
    // to decide whether to consume it, applied here to decide whether to
    // mark it. A consumed heredoc's body already went through `scan_snippet`
    // as a normal wrapped snippet (it is in `snippets` above), so it is not
    // touched again here — marking it too would double the ask channel §4
    // forbids. Computed as a plain bool first (rather than calling
    // `scan.note` from inside a loop borrowing `scan.heredocs`) since `note`
    // needs `&mut scan` and this walk needs `&scan` for the whole pass.
    let any_heredoc_unconsumed = scan.heredocs.iter().any(|heredoc| {
        scan.commands
            .get(heredoc.cmd_index)
            .is_some_and(|consumer| {
                let standalone_eligible =
                    standalone_eligible_at(&all_args_complete, &all_args_from_input, heredoc.cmd_index);
                crate::guards::heredoc_feeds(kb, consumer, lang, heredoc, standalone_eligible).is_none()
            })
    });
    if any_heredoc_unconsumed {
        scan.note("heredoc");
    }

    // 1a. Where each of those commands RUNS.
    //
    // Resolve a token the way the shell itself would:
    //   1. drop the quotes the parser kept on the token
    //   2. substitute variables assigned literally in this same command
    //   3. substitute variables set in the environment vouch shares
    // to a fixed point, so `$a = "C:/x"; $b = "$a/y"; > "$b/z"` resolves.
    // Bounded: a self-referential assignment must not spin. What is left
    // after that is genuinely not knowable in advance.
    //
    // (`assigned` is built once above, before heads are resolved, and is the
    // same map used here — one resolution rule for names and paths.)
    let resolve = |c: &crate::shell::Cmd, raw: &str| resolve_with_assignments(raw, &c.env_assigns, start.known_dir());

    // Where a RELATIVE write actually lands.
    //
    // `cd /c/Users/dev/.claude && echo x > settings.json` writes the protected
    // file, but resolving `settings.json` against the hook's own working
    // directory said it landed somewhere harmless, and it was allowed. The
    // destination is stated in plain sight one command earlier, exactly like a
    // literal assignment.
    //
    // Every destination is judged in the directory it actually lands in: the
    // directory a run-dir flag sent that one command to, else the directory
    // state at that command's own position in the sequence.
    //
    // It sits HERE, above the guard, write and recognition passes, because
    // "which directory is this command in" is no longer a question only a
    // write asks: recognition asks it per occurrence too (M2.46), and a place
    // rule will ask it of every command in the line. Building it twice would
    // be two answers to one question. Nothing about the write pass changes:
    // `home` is now handed over as the `Option` it already was, and the write
    // pass still refuses to run without one.
    let timeline = scoped_cd_timelines(
        kb,
        &all_cmds,
        &all_execution_sites,
        &scope_parents,
        &all_langs,
        &all_inherited,
        &resolve,
        home,
        is_cdpath_bound(&assigned),
        &start,
    );

    // 1b. A wrapped snippet is a whole script, not just a list of program
    // names. Its redirects and its own constructs have to be merged in, or
    // `cmd /c "echo x > <protected>"` writes a file that no rule ever sees —
    // guards looked through the wrapper while redirects did not.
    // Code vouch has no parser for. It cannot say what the code does, but it
    // CAN see a protected path spelled out inside it — and the protected rule
    // is the one rule with no setting behind it, so letting an unreadable
    // snippet name that file and pass would make the guarantee untrue.
    // `python -c "open('…/settings.json','w')"` was ALLOW until 2026-07-25.
    //
    // Runs for EVERY snippet language, not only `"opaque"` — kept
    // permanently, not just until every language has a scanner. For a
    // scanned language this is redundant in the limit (a real parse of the
    // same text sees the same path), but harmless: at worst a false ask on a
    // mention that is not actually a write. What it buys is the window a
    // scanned-but-not-yet-described language would otherwise leave open — a
    // registered scanner with no entries for it yet still has SOMETHING
    // looking at protected names inside its snippets.
    if let Some(home) = home {
        for site in &snippets {
            if let Some(hit) = mentions_protected(cfg, home, project_root, &site.src) {
                let reason = format!(
                    "{PROTECTED_FILE_LINE}\n  {hit}\n  \
                     this file controls vouch itself, so no write.allow_paths entry can \
                     open it — the protected list is checked first and wins\n  \
                     the only way to change that is to take this path out of \
                     [protected] in your own config, deliberately\n  \
                     (named inside code vouch cannot read, so it cannot tell whether \
                     the code writes it)"
                );
                if wins_reason_slot(Action::Ask, &reason, &worst) {
                    worst = Some((Action::Ask, reason));
                }
            }
        }
    }

    // Constructs found INSIDE a wrapped snippet, kept as (language, name)
    // pairs rather than merged into `scan.constructs` — each resolves under
    // its OWN language below (channel 2), never the host's: a python
    // `dynamic_call` nested in a bash line is settable as
    // `lang.python.constructs.dynamic_call`, not bash's (spec's
    // shared-vocabulary paragraph, "on every path").
    let mut snippet_constructs: Vec<(
        String,
        String,
        String,
        Option<crate::guards::InspectedScriptProvenance>,
    )> = Vec::new();
    // Engine scopes for the redirects the fold below appends, parallel to
    // `scan.redirect_targets` and `None` for every redirect the outer scan
    // found itself.
    //
    // Its own channel rather than a value written into `scan.redirect_scope`,
    // because that one holds SCANNER ids, which only this line's own
    // `scope_table` can translate. A snippet's ids belong to a different
    // numbering entirely: translating them through the outer table would
    // silently name some unrelated scope, or none (M2.225).
    let mut injected_redirect_scope: Vec<Option<usize>> =
        vec![None; scan.redirect_targets.len()];
    for site in &snippets {
        let plang = &site.lang;
        if crate::syntax::scanner_for(plang).is_none() {
            continue;
        }
        let site_script_prov = site.inspected_script.as_ref().map(|prov| {
            let mut p = prov.clone();
            if p.relative_target {
                let base_set = timeline.base_set_at(p.runner_occurrence, &all_cmds);
                p.place_proven = match (base_set.single_known(), p.inspected_cwd.as_deref()) {
                    (Some(dir), Some(insp_cwd)) => {
                        let norm_dir = normalize(&resolve_links(dir), "");
                        crate::paths::paths_eq(&norm_dir, insp_cwd)
                    }
                    _ => false,
                };
            }
            p
        });
        for j in 0..site.redirect_targets.len() {
            let placed = site
                .redirect_scope
                .get(j)
                .copied()
                .flatten()
                .and_then(|k| site.scopes.get(k).copied());
            let (order, chain) = match placed {
                Some(_) => (
                    site.redirect_order
                        .get(j)
                        .cloned()
                        .unwrap_or(crate::syntax::Order::Unordered),
                    site.redirect_chain.get(j).copied().flatten(),
                ),
                None => (site.wrapper_order.clone(), site.wrapper_chain),
            };
            scan.redirect_order.push(order);
            scan.redirect_scope.push(site.wrapper_scope);
            scan.redirect_chain.push(chain);
            injected_redirect_scope.push(placed);
        }
        scan.redirect_targets.extend(site.redirect_targets.iter().cloned());
        scan.redirect_env.extend(site.redirect_env.iter().cloned());
        for c in &site.constructs {
            let detail = site
                .construct_details
                .iter()
                .find(|(n, _)| n == c)
                .map(|(_, d)| d.clone())
                .unwrap_or_default();
            snippet_constructs.push((plang.clone(), c.clone(), detail, site_script_prov.clone()));
        }
        for heredoc in &site.heredocs {
            if let Some(consumer) = site.commands.get(heredoc.cmd_index) {
                let standalone_eligible = true;
                if crate::guards::heredoc_feeds(kb, consumer, plang, heredoc, standalone_eligible).is_none() {
                    snippet_constructs.push((
                        plang.clone(),
                        "heredoc".to_string(),
                        String::new(),
                        site_script_prov.clone(),
                    ));
                }
            }
        }
    }
    // The four redirect channels are read positionally against each other
    // (`redirect_chain`'s doc comment, M2.229). The fold above is the one
    // place outside the scanners that appends to them, and it has now shortened
    // a channel twice — `redirect_scope` (M2.221, IMPORTANT 2) and
    // `redirect_chain` after it, because a channel added later does not
    // inherit the folds the older ones already had. Neither was reachable by
    // the scanner-level lockstep test, which asserts over one scan and cannot
    // see what happens after. This is that test's missing half.
    debug_assert_eq!(
        scan.redirect_targets.len(),
        scan.redirect_order.len(),
        "redirect_order fell out of lockstep with redirect_targets in the snippet fold"
    );
    debug_assert_eq!(
        scan.redirect_targets.len(),
        scan.redirect_scope.len(),
        "redirect_scope fell out of lockstep with redirect_targets in the snippet fold"
    );
    debug_assert_eq!(
        scan.redirect_targets.len(),
        scan.redirect_chain.len(),
        "redirect_chain fell out of lockstep with redirect_targets in the snippet fold"
    );
    debug_assert_eq!(
        scan.redirect_targets.len(),
        scan.redirect_env.len(),
        "redirect_env fell out of lockstep with redirect_targets in the snippet fold"
    );
    // The fifth channel, added by M2.225 and read by index against the same
    // four. It is a parallel array, which this file's own comments warn about,
    // and this is the check that makes a desync loud instead of silent.
    debug_assert_eq!(
        scan.redirect_targets.len(),
        injected_redirect_scope.len(),
        "injected_redirect_scope fell out of lockstep with redirect_targets in the snippet fold"
    );
    // Guards resolve per HIT, not per guard NAME, because a `[[run.guards]]`
    // override answers per place: `rm -rf a && cd <tree> && rm -rf b` trips one
    // guard from two directories, and collapsing them to one hit before the
    // place is known throws away the difference. `check_each` therefore hands
    // over every hit with the index of the command that tripped it, and the
    // whole set is resolved before anything is said about it.
    let here_home = home.unwrap_or("");
    // What a PLACE recognised, in the words the allow reason uses. Declared
    // here rather than at the recognition pass because a place rule can now let
    // a line through from TWO passes — a guard override that loosens, and a
    // zone or scoped entry — and an allow that names only one of them reads as
    // one rule deciding what two rules decided.
    let mut grants: Vec<String> = Vec::new();
    let mut resolved: Vec<(usize, crate::guards::Hit, Action, Option<String>)> = Vec::new();
    for (i, mut hit) in crate::guards::check_each_in(kb, &all_cmds, &all_langs) {
        let base_set = timeline.base_set_at(i, &all_cmds);
        let here_pwd = base_set.single_known().or_else(|| start.known_dir());
        let (res_target, unres_target) = resolve_guard_target_for(&all_cmds[i], &all_cmds[i].env_assigns, here_pwd);
        hit.resolved_target = res_target;
        hit.unresolvable_target = unres_target;
        // Where this one command runs: its position in the line, then its own
        // run-dir flag. Same call the write pass and the recognition pass make
        // — one command, one run place.
        // One walk of the timeline, read both ways: `base_at` IS
        // `base_set_at(..).collapse()`, so asking for both walked the same
        // position twice on every command of every tool call.
        let base = base_set.collapse();
        let clang = occurrence_lang(&all_langs, i, lang);
        let (state, _) = run_dir_place(
            kb,
            &all_cmds[i],
            clang,
            &base,
            inherited_at(&all_inherited, i),
            &|raw| resolve(&all_cmds[i], raw),
        );
        let (a, overrode) = if hit.unread_verb.is_some() {
            let lang = occurrence_lang(&all_langs, i, lang);
            let (a, _) = construct_action_for(cfg, lang, "unread_verb");
            (a, None)
        } else {
            // A plural set asks the question of every candidate and keeps the
            // strictest answer, which is §4.3 read literally in BOTH
            // directions: a restriction applies if ANY candidate is inside a
            // tightening tree, a grant requires EVERY candidate proven inside
            // a loosening one. Neither needs its own arm —
            // `resolve_guard_action` already refuses a grant on an unproven
            // place and applies a restriction to one, so a member vouch cannot
            // place still narrows the line and one escaping member still
            // refuses the grant.
            //
            // The consequence worth stating, because the collapsed reading got
            // it backwards: a set whose members are every one PROVEN outside
            // every tightening tree reaches the global action and does not
            // ask. Collapsing turned that set into `Unknown`, which says "vouch
            // cannot prove where this runs" about a line where it has proven
            // every possibility. Doubt narrows; a set of known directories is
            // not doubt (operator decision 2026-09-03).
            //
            // A SINGLETON resolves ONCE, against the place already computed
            // above. This runs for every guard hit on every tool call and a
            // singleton is the overwhelmingly common case, so the plural
            // branch is never entered to reach an answer already in hand.
            let members = &base_set.states;
            if members.len() <= 1 {
                resolve_guard_action(
                    cfg,
                    &hit.guard,
                    &place_of(&state, here_home),
                    unproven_cause(&state),
                    here_home,
                    project_root,
                )
            } else {
                let per_candidate = BaseSet::fold_ranked(members, |member| {
                    let (member_state, _) = run_dir_place(
                        kb,
                        &all_cmds[i],
                        clang,
                        member,
                        inherited_at(&all_inherited, i),
                        &|raw| resolve(&all_cmds[i], raw),
                    );
                    resolve_guard_action(
                        cfg,
                        &hit.guard,
                        &place_of(&member_state, here_home),
                        unproven_cause(&member_state),
                        here_home,
                        project_root,
                    )
                });
                let (won, sentences) =
                    per_candidate.expect("a set of more than one member has a first member");
                // Several sentences read as one, in the order the candidates
                // were walked, so the prompt names every entry holding the line.
                (won, (!sentences.is_empty()).then(|| sentences.join("\n  ")))
            }
        };
        // An override that LOOSENS is what let this hit through, and `worst`
        // drops an Allow on the floor — so the sentence would be lost with it.
        // It goes in the grant list instead, where the allow reason reads it.
        // `remember` is what dedupes, exactly as it does for a zone.
        if let (Action::Allow, Some(s)) = (a, &overrode) {
            remember(&mut grants, format!("allowed by {s}"));
        }
        resolved.push((i, hit, a, overrode));
    }
    // The guard pass's own verdict: the strictest action any hit resolved to,
    // reasoned about by the FIRST hit that reached it — which is what the old
    // dedupe-then-`rank(a) > rank(*w)` walk produced, and stays byte-identical
    // when no override is configured.
    if let Some(top) = resolved.iter().map(|(_, _, a, _)| *a).max_by_key(|a| rank(*a)) {
        let (command_index, hit, _, overrode) =
            resolved.iter().find(|(_, _, a, _)| *a == top).unwrap();
        let mut reason = if let Some(token) = &hit.unread_verb {
            let lang = occurrence_lang(&all_langs, *command_index, lang);
            let (_, key) = construct_action_for(cfg, lang, "unread_verb");
            format!(
                "{}\n  vouch could not determine the command's verb at token {:?}",
                construct_reason(lang, &key),
                token
            )
        } else {
            guard_reason(hit, top, overrode.as_deref())
        };
        // [review] Every OTHER guard a place rule decided at this same action
        // names itself too. One line can trip two overridden guards, and a
        // prompt that named only the first left the operator turning off a rule
        // that was not the whole answer — the same "name every decider" the
        // zone pass settled for allows. Only OVERRIDDEN guards are added, so a
        // prompt with no place rule in it is untouched.
        let mut named: Vec<&str> = vec![hit.guard.as_str()];
        for (_, h, a, o) in &resolved {
            let (Some(s), true) = (o, *a == top) else {
                continue;
            };
            if named.contains(&h.guard.as_str()) {
                continue;
            }
            named.push(h.guard.as_str());
            reason.push_str(&format!(
                "\n  this line also trips {} (guard), and a place rule decided that too\n  \
                 setting: {s}",
                h.guard
            ));
        }
        if wins_reason_slot(top, &reason, &worst) {
            worst = Some((top, reason));
        }
    }

    // 1c. File writes performed BY the command — redirect targets and the
    // arguments the knowledge file says a program writes to. Without this,
    // `echo x > C:/Windows/y` and `cp a C:/Windows/b` skip [write] entirely,
    // which they did until 2026-07-25.
    if let (Some(home), true) = (home, !scan.commands.is_empty() || !scan.redirect_targets.is_empty())
    {
        // Every destination, already placed in the directory it lands in,
        // with the run-dir provenance to show when a run-dir flag decided it,
        // and the program that produced it. That last one is what a
        // `[[write.scope]]` rule is matched against, so it has to survive the
        // whole walk — targets used to be stripped to bare paths here, and a
        // scope rule reaching `decide_file` with no program to match would be
        // a rule that could never fire.
        // The fourth member is the OCCURRENCE's own language — the same
        // `all_langs[i]`-else-host resolution every other per-snippet
        // construct uses — carried alongside the path so the consumption
        // loop below can key `unresolved_path` to the occurrence that
        // produced this target rather than to the whole line's host
        // language (M2.79).
        let mut targets: Vec<TargetEntry<'_>> = Vec::new();
        let mut unplaced: Vec<Unplaced<'_>> = Vec::new();

        // Which `[[write.scope]]` rule claims a program's write, if any. One
        // definition, so the two arms that answer for an UNPROVABLE
        // destination and `decide_file_for`, which answers for a provable one,
        // cannot end up disagreeing about which rule governs a command.
        // Redirects belong to the shell, not to the program: they are never
        // resolved against a run-dir flag's directory (spec §3.5), and for the
        // same reason no write scope judges them — `git init > log.txt` writes
        // that log through the shell, whoever the program is. Their producing
        // program is `None`.
        for (i, t) in scan.redirect_targets.iter().enumerate() {
            // A redirect hangs off a command, and once bodies sequence
            // locally a sequence number recurs in every scope — so the owner
            // is found by the pair the two provably share: the redirect's
            // recorded (scope, order), matched against each expanded
            // command's execution site. Scanner scope ids map through
            // `scope_table`; a wrapper-injected redirect carries its
            // wrapper's own scanner entry and so finds the wrapper's site.
            // An absent scope, an untranslatable scope, or an unordered
            // position finds no owner and resolves as unplaceable — the
            // fail-closed direction. Only sites holding a scanner-reported
            // position may own a redirect: a synthesized occurrence's
            // inherited order is attribution, not an event.
            // A redirect the snippet fold injected carries its scope already
            // translated (M2.225): the snippet's own numbering is not this
            // scan's, so `scope_table` has nothing to say about it. Everything
            // else is a scanner id this line's own table translates.
            let eng_scope = injected_redirect_scope.get(i).copied().flatten().or_else(|| {
                scan.redirect_scope
                    .get(i)
                    .copied()
                    .flatten()
                    .and_then(|ss| scope_table.get(ss).copied())
            });
            let order = scan
                .redirect_order
                .get(i)
                .cloned()
                .unwrap_or(crate::syntax::Order::Unordered);
            // A Seq order is unique per scope, so first-match wins. An
            // UNORDERED redirect order still names its owner when exactly
            // one scanner-reported site in the scope shares it — an or-tail
            // writer, whose chain facts then place it (design §4.2) — and
            // stays unowned when several could, which is the fail-closed
            // direction.
            let owner = eng_scope.and_then(|scope| {
                let mut matches = all_execution_sites.iter().enumerate().filter(|(_, site)| {
                    site.scope == scope && site.scanner_order && site.order == order
                });
                match (matches.next(), matches.next()) {
                    (Some((index, _)), None) => Some(index),
                    (Some((index, _)), Some(_)) => {
                        matches!(order, crate::syntax::Order::Seq(_)).then_some(index)
                    }
                    _ => None,
                }
            });
            // An unowned redirect places by (scope, order) AND its own chain:
            // a compound's redirect is anchored at the construct's position,
            // and a compound is not a `Cmd`, so no execution site can ever
            // own it. Handing the fallback the chain the scanner recorded is
            // what lets an `&&`-proven mover count as certified there, exactly
            // as it does for a redirect that does have an owning command.
            let redirect_chain = scan.redirect_chain.get(i).copied().flatten();
            let redirect_base = owner
                .map(|index| timeline.base_set_at(index, &all_cmds))
                .unwrap_or_else(|| match eng_scope {
                    Some(scope) => {
                        timeline.scope_base_at(scope, &order, redirect_chain.as_ref())
                    }
                    None => BaseSet::of(CdState::Unknown(UNPLACED_POS_CD.to_string())),
                });
            // One pushed target per CANDIDATE (design §4.3): the existing
            // worst-wins fold over targets then gives ask-if-any-escapes and
            // allow-only-if-all for free, and the ask names the escaping
            // candidate because that candidate's own composed path is what
            // was pushed. An Unknown member is always a singleton (the set
            // constructor absorbs), so the Nowhere arm never truncates a
            // sibling; an absolute target composes identically from every
            // member and is pushed once via the dedup.
            let r_pwd = redirect_base.single_known().or_else(|| start.known_dir());
            let red_env = scan.redirect_env.get(i).unwrap_or(&assigned);
            let resolved = resolve_with_assignments(t, red_env, r_pwd);
            // The redirect's own occurrence, when it has one: the owning
            // command's language, exactly as every other per-occurrence
            // lookup here resolves it. An unowned redirect (a compound's own,
            // anchored at the construct rather than a command) has no
            // occurrence to name and reads as the host's.
            let rlang = owner.and_then(|idx| all_langs.get(idx).map(String::as_str)).unwrap_or(lang);
            let mut pushed: Vec<String> = Vec::new();
            for member in &redirect_base.states {
                match place(&resolved, member) {
                    Placed::At(p) => {
                        if !pushed.contains(&p) {
                            pushed.push(p.clone());
                            let (owner_head, owner_prefix_assigns, owner_env_assigns) = if let Some(idx) = owner {
                                if let Some(cmd) = all_cmds.get(idx) {
                                    (Some(crate::guards::base(&cmd.head)), Some(cmd.prefix_assigns.clone()), Some(cmd.env_assigns.clone()))
                                } else {
                                    (None, None, None)
                                }
                            } else {
                                (None, None, None)
                            };
                            targets.push(TargetEntry {
                                target: p,
                                provenance: None,
                                by: None,
                                clang: rlang,
                                cmd_head: owner_head,
                                prefix_assigns: owner_prefix_assigns,
                                env_assigns: owner_env_assigns,
                            });
                        }
                    }
                    Placed::Nowhere(cause) => {
                        unplaced.push(Unplaced {
                            generic: where_it_lands(rlang, &cause, Some(&resolved)),
                            cause,
                            what: Some(resolved.clone()),
                            by: None,
                            lang: rlang,
                        });
                        break;
                    }
                }
            }
        }

        for (i, c) in all_cmds.iter().enumerate() {
            let clang = occurrence_lang(&all_langs, i, lang);
            let wt = crate::guards::written_paths_in(kb, c, clang);
            if wt.paths.is_empty() && !wt.run_dir_dest && wt.unknowable.is_empty() {
                continue;
            }
            // Which program produced these destinations, read the SAME way
            // `written_paths` just derived them: `base_name` for the head (the
            // normalisation the knowledge file is matched on), `subcommand_of`
            // for the verb, and `then_of` for the verb's second word — the
            // position `sub_write.then` is matched at, which is what makes a
            // `git worktree add` scope govern exactly the writes the `git
            // worktree add` destination walk found. A scope rule matched on a
            // second, slightly different reading of any of the three would
            // govern a different set of commands than the one whose writes
            // vouch derived.
            let verb = crate::guards::verb_of_in(kb, c, clang);
            let sub = match &verb {
                crate::guards::VerbWord::Word(word) => Some(word.clone()),
                crate::guards::VerbWord::Absent | crate::guards::VerbWord::Unknown(_) => None,
            };
            let by: By = Some((
                crate::guards::base_name(&c.head),
                verb,
                crate::guards::then_of_in(kb, c, clang),
            ));

            // A token after the subcommand that no entry describes: vouch
            // cannot tell whether it consumes the token after it, so it
            // cannot say which argument is the destination. Naming the token
            // is the whole answer — guessing either way is the wrong ALLOW
            // this changeset exists to remove.
            let mut named: Vec<&String> = Vec::new();
            for tok in &wt.unknowable {
                if named.contains(&tok) {
                    continue;
                }
                named.push(tok);
                unplaced.push(Unplaced {
                    generic: which_token(clang, tok, sub.as_deref().unwrap_or("")),
                    cause: format!(
                        "'{tok}' after '{}' is not described, so vouch cannot tell which \
                         argument is the destination",
                        sub.as_deref().unwrap_or("")
                    ),
                    what: None,
                    by: by.clone(),
                    lang: clang,
                });
            }

            let here_set = timeline.base_set_at(i, &all_cmds);
            let here_pwd = here_set.single_known().or_else(|| start.known_dir());
            let paths: Vec<String> = wt.paths.iter().map(|p| resolve_with_assignments(p, &c.env_assigns, here_pwd)).collect();
            // A run-dir flag only has to resolve when something depends on
            // it. `git -C a -C b status` writes nothing, and a read must
            // never gain a standing prompt.
            let needs_base = wt.run_dir_dest
                || paths.iter().any(|p| is_relative(p) || drive_relative(p).is_some());
            // The run-dir resolution itself is `run_dir_place`, shared with the
            // guard and recognition passes so one command has ONE run place
            // per candidate. The `needs_base` gate stays here and only here:
            // it is a WRITE concern (`git -C a -C b status` writes nothing,
            // and a read must never gain a standing prompt), whereas a place
            // rule asks where every command runs whether it writes or not. A
            // relative run-dir flag value composes against every candidate
            // (design §4.3); the provenance sentence is built from a
            // singleton and is dropped otherwise, since it narrates ONE
            // directory.
            let (base_set, provenance) = if !needs_base {
                (here_set.clone(), None)
            } else {
                let mut states = Vec::with_capacity(here_set.states.len());
                let mut prov = None;
                for member in &here_set.states {
                    let (state, p) = run_dir_place(
                        kb,
                        c,
                        clang,
                        member,
                        inherited_at(&all_inherited, i),
                        &|raw| resolve(c, raw),
                    );
                    states.push(state);
                    prov = p;
                }
                let set = BaseSet::from_states(states);
                let provenance =
                    if here_set.states.len() == 1 && set.states.len() == 1 { prov } else { None };
                (set, provenance)
            };

            if wt.run_dir_dest {
                // The destination IS the directory the command runs in —
                // there is no path in the command to fall back on. One
                // pushed target per Known candidate (design §4.3): the
                // worst-wins fold downstream then allows only when every
                // candidate is allowed, and the ask names the escaping one.
                let mut pushed: Vec<String> = Vec::new();
                for member in &base_set.states {
                    match member {
                        CdState::Known(d) => {
                            if !pushed.contains(d) {
                                pushed.push(d.clone());
                                targets.push(TargetEntry {
                                    target: d.clone(),
                                    provenance: provenance.clone(),
                                    by: by.clone(),
                                    clang,
                                    cmd_head: Some(crate::guards::base(&c.head)),
                                    prefix_assigns: Some(c.prefix_assigns.clone()),
                                    env_assigns: Some(c.env_assigns.clone()),
                                });
                            }
                        }
                        CdState::Unknown(cause) => unplaced.push(Unplaced {
                            generic: where_it_lands(clang, cause, None),
                            cause: cause.clone(),
                            what: None,
                            by: by.clone(),
                            lang: clang,
                        }),
                        CdState::NoDirectory => unplaced.push(Unplaced {
                            generic: where_it_lands(clang, NO_CWD, None),
                            cause: NO_CWD.to_string(),
                            what: None,
                            by: by.clone(),
                            lang: clang,
                        }),
                    }
                }
            }
            // Whether THIS program's destination can be on another machine.
            // Per entry, never a global shape test (M2.131.4): `host:d` is
            // remote for `scp` and is a local file with a colon in its name
            // for `cp` — on NTFS, an alternate data stream of the file before
            // the colon, which is a real write.
            let remote_ok = crate::guards::entry_for_cmd(kb, c, clang)
                .is_some_and(|e| e.remote_dest);
            for p in paths {
                if remote_ok && is_remote_spec(&p) {
                    continue;
                }
                // Per candidate, deduplicated in both directions — an
                // absolute path composes identically from every member and
                // is pushed once, and one path's identical unplaceable
                // cause is reported once. EVERY member is judged: an early
                // member's Nowhere must never skip a later member's real
                // composed target, or a deny under that target is lost
                // (Task 5 review, F1).
                let mut pushed: Vec<String> = Vec::new();
                let mut unplaced_causes: Vec<String> = Vec::new();
                for member in &base_set.states {
                    match place(&p, member) {
                        Placed::At(t) => {
                            if !pushed.contains(&t) {
                                pushed.push(t.clone());
                                targets.push(TargetEntry {
                                    target: t,
                                    provenance: if is_relative(&p) { provenance.clone() } else { None },
                                    by: by.clone(),
                                    clang,
                                    cmd_head: Some(crate::guards::base(&c.head)),
                                    prefix_assigns: Some(c.prefix_assigns.clone()),
                                    env_assigns: Some(c.env_assigns.clone()),
                                });
                            }
                        }
                        Placed::Nowhere(cause) => {
                            if !unplaced_causes.contains(&cause) {
                                unplaced_causes.push(cause.clone());
                                unplaced.push(Unplaced {
                                    generic: where_it_lands(clang, &cause, Some(&p)),
                                    cause,
                                    what: Some(p.clone()),
                                    by: by.clone(),
                                    lang: clang,
                                });
                            }
                        }
                    }
                }
            }
        }

        for u in unplaced {
            // The action AND the setting behind it: a scoped destination whose
            // setting is stricter than the scope's ask is decided by that
            // setting, and the prompt has to name it rather than the scope.
            // Keyed to the OCCURRENCE that produced this write (`u.lang`),
            // not the host — the same split this task exists to remove
            // (M2.79 review, Important): a python-snippet write whose base
            // cannot be proven must still name python's own setting.
            let declared = construct_setting_for(cfg, u.lang, "unresolved_path");
            let generic = declared.as_ref().map_or(Action::Ask, |(a, _)| *a);
            // A destination vouch cannot place, produced by a program a
            // `[[write.scope]]` rule governs: the scope is why this one
            // matters, so the ask names the rule and keeps the walk's cause
            // instead of the generic text (spec prompt table, "write scope,
            // target unprovable"). Ask is a FLOOR here, not a choice — a rule
            // that restricts applies until vouch can prove the write lands
            // inside its trees, so `lang.<lang>.constructs.unresolved_path`
            // = "allow" must not open a scoped program's unprovable write.
            // A stricter setting still wins.
            let (a, reason) = match scope_for(&cfg.write.scope, &u.by) {
                Some(ScopeFor::Rule(rule)) => {
                    let stricter = declared.as_ref().filter(|(a, _)| rank(*a) > rank(Action::Ask));
                    (
                        stricter.map_or(Action::Ask, |(a, _)| *a),
                        scope_unprovable(
                            rule,
                            &u.cause,
                            u.what.as_deref(),
                            stricter.map(|(a, s)| (s.as_str(), *a)),
                        ),
                    )
                }
                Some(ScopeFor::Unprovable(rule, verb_cause)) => {
                    let stricter = declared.as_ref().filter(|(a, _)| rank(*a) > rank(Action::Ask));
                    let cause = format!("{verb_cause}; {}", u.cause);
                    (
                        stricter.map_or(Action::Ask, |(a, _)| *a),
                        scope_unprovable(
                            rule,
                            &cause,
                            u.what.as_deref(),
                            stricter.map(|(a, s)| (s.as_str(), *a)),
                        ),
                    )
                }
                None => (generic, u.generic),
            };
            if wins_reason_slot(a, &reason, &worst) {
                worst = Some((a, reason));
            }
        }

        for entry in targets {
            let t = entry.target;
            let provenance = entry.provenance;
            let by = entry.by;
            let clang = entry.clang;
            let cmd_head = entry.cmd_head;
            let prefix_assigns = entry.prefix_assigns;
            let env_assigns = entry.env_assigns;
            if t == "/dev/null" || t.eq_ignore_ascii_case("nul") {
                continue;
            }
            // An alternate data stream is a write to the file it hangs off,
            // so that file is what the rules answer about — and it is the
            // path the prompt should name, rather than a spelling with a
            // stream suffix nobody can add to an allow list (M2.131.4).
            let t = stream_base(&t).unwrap_or(t);
            // Still holding a variable after both expansions: assigned earlier
            // in the same command, or command substitution. vouch cannot name
            // where this lands, so it gets its own setting rather than being
            // waved through as if it were a known path.
            let resolved = normalize(&t, home);
            if resolved.contains('$') || resolved.contains('`') || resolved.contains('%') {
                // A path vouch cannot resolve is a path it cannot confirm is
                // allowed, so it takes the action already declared for exactly
                // that case — `[write] default` — rather than a default vouch
                // invents. An explicit constructs entry overrides it.
                // Which setting that action came from, so a scoped prompt can
                // name its real decider — here it is `write.default` whenever
                // the operator named no construct, and that is a different
                // sentence from the construct's own. Keyed to the OCCURRENCE
                // that produced this target (`clang`, carried on the pushed
                // target itself), not the line's host language — the same
                // per-snippet keying every other construct uses (M2.79).
                let (declared, setting) = match cfg.named_construct_action(clang, "unresolved_path")
                {
                    Some(a) => (a, format!("lang.{clang}.constructs.unresolved_path")),
                    None => (cfg.write.default, "write.default".to_string()),
                };
                // The second unprovable shape, answered the same way as the
                // unplaceable one above: a scope RESTRICTS, so a destination
                // it cannot be proven to cover asks, and the ask names the
                // scope instead of a setting that would not turn it off —
                // unless that setting is STRICTER than the scope's ask, in
                // which case it is the decider and gets named.
                let (a, reason) = match scope_for(&cfg.write.scope, &by) {
                    Some(ScopeFor::Rule(rule)) => {
                        let stricter = rank(declared) > rank(Action::Ask);
                        (
                            if stricter { declared } else { Action::Ask },
                            scope_unprovable(
                                rule,
                                describe("unresolved_path"),
                                Some(&t),
                                stricter.then_some((setting.as_str(), declared)),
                            ),
                        )
                    }
                    Some(ScopeFor::Unprovable(rule, verb_cause)) => {
                        let stricter = rank(declared) > rank(Action::Ask);
                        (
                            if stricter { declared } else { Action::Ask },
                            scope_unprovable(
                                rule,
                                &format!("{verb_cause}; {}", describe("unresolved_path")),
                                Some(&t),
                                stricter.then_some((setting.as_str(), declared)),
                            ),
                        )
                    }
                    None => {
                        let unres_vars = find_unresolved_variables(&t);
                        let var_display = if unres_vars.is_empty() {
                            t.clone()
                        } else {
                            format!("${}", unres_vars.join(", $"))
                        };
                        let head_str = cmd_head.as_deref().unwrap_or("command");

                        let intra_cmd_desc = if let Some(ref pa) = prefix_assigns {
                            if unres_vars.iter().any(|v| pa.contains(v)) {
                                "found".to_string()
                            } else {
                                "None".to_string()
                            }
                        } else {
                            "None".to_string()
                        };

                        let preceding_desc = if let Some(ref ea) = env_assigns {
                            let pa_set: std::collections::HashSet<_> = prefix_assigns.as_ref().map(|v| v.iter().collect()).unwrap_or_default();
                            if unres_vars.iter().any(|v| ea.contains_key(v) && !pa_set.contains(v)) {
                                "found".to_string()
                            } else {
                                "None".to_string()
                            }
                        } else {
                            "None".to_string()
                        };

                        let env_desc = if unres_vars.iter().any(|v| std::env::var(v).is_ok()) {
                            "found".to_string()
                        } else {
                            "None".to_string()
                        };

                        let reason = format!(
                            "vouch stopped on: unresolved_path\n  \
                             written path for '{head_str}' contains unresolvable variable '{var_display}'\n  \
                             attempted resolution sources:\n    \
                             - intra-command assignments: {intra_cmd_desc}\n    \
                             - intra-line preceding assignments: {preceding_desc}\n    \
                             - environment variables: {env_desc}\n  \
                             what that means: {}\n  \
                             to allow this permanently, set lang.{clang}.constructs.unresolved_path = \"allow\"\n  \
                             that setting applies to EVERY command using this, from now on\n  \
                             guards still apply — allowing this does not allow what a command does\n  \
                             the path: {t}",
                            describe("unresolved_path")
                        );
                        (declared, reason)
                    }
                };
                if wins_reason_slot(a, &reason, &worst) {
                    worst = Some((a, reason));
                }
                continue;
            }
            // The action is the one the write rules RETURNED, not
            // `write.default` read a second time. Since the wall and a write
            // scope answer for themselves — deny outright, ask outright — a
            // config with `write.default = "allow"` would otherwise downgrade
            // a walled or out-of-scope destination to an allow, and the rule
            // that refused it would decide nothing. `write.default` still
            // answers when nothing else did: `decide_file_for` returns it
            // through `act` in its own last arm, and that Ask or Deny arrives
            // here as exactly the action it already was.
            let (a, reason) = match decide_file_for_by(
                cfg,
                home,
                project_root,
                &t,
                by.as_ref(),
            ) {
                Decision::Ask(r) => (Action::Ask, r),
                Decision::Deny(r) => (Action::Deny, r),
                Decision::Allow(_) | Decision::Abstain => continue,
            };
            let mut reason = format!("{reason}\n  (written by the command, not by a file tool)");
            if let Some(p) = &provenance {
                reason.push_str(&format!("\n  {p}"));
            }
            if wins_reason_slot(a, &reason, &worst) {
                worst = Some((a, reason));
            }
        }
    }

    // 1c2. Command file reads: check operands against [read] ask_paths / deny_paths
    if let (Some(home), true) = (home, !all_cmds.is_empty()) {
        for (i, c) in all_cmds.iter().enumerate() {
            let clang = occurrence_lang(&all_langs, i, lang);
            let read_paths = crate::guards::read_targets_in(kb, c, clang);
            if read_paths.is_empty() {
                continue;
            }
            let here_set = timeline.base_set_at(i, &all_cmds);
            let here_pwd = here_set.single_known().or_else(|| start.known_dir());
            for p in read_paths {
                let resolved = if is_relative(&p) {
                    match here_pwd {
                        Some(d) => format!("{}/{}", d.trim_end_matches('/'), p),
                        None => p,
                    }
                } else {
                    p
                };
                match decide_read(cfg, home, project_root, &resolved) {
                    Decision::Ask(r) => {
                        if wins_reason_slot(Action::Ask, &r, &worst) {
                            worst = Some((Action::Ask, r));
                        }
                    }
                    Decision::Deny(r) => {
                        if wins_reason_slot(Action::Deny, &r, &worst) {
                            worst = Some((Action::Deny, r));
                        }
                    }
                    Decision::Allow(_) | Decision::Abstain => {}
                }
            }
        }
    }

    // 1d. Commands that run text obtained at execution time. The code is not
    // in what vouch was handed — EXCEPT where it is: an occurrence whose
    // standard input vouch HOLDS (a here-document the locator consumed and
    // scanned, provably that command's input) has nothing left to warn about,
    // and saying otherwise was a false prompt. Every other way of arriving at
    // standard input — a pipe, a file, a stream, an unproven source — still
    // asks, named and settable rather than silently passed.
    //
    // Channel 3: keyed by the CONSUMING entry's own declared snippet
    // language when it named one vouch can actually scan (`wrap_lang`), not
    // the host command's — a python entry that declares `evaluates_input`
    // trips `lang.python.constructs.evaluated_input`, and a host-language
    // allow of the same construct name must not silently cover it.
    for (i, c) in all_cmds.iter().enumerate() {
        let provenance = all_provenance
            .get(i)
            .copied()
            .unwrap_or(crate::guards::SourceProvenance::Direct);
        // The same fold the recognition loop below reads — one definition, two
        // separate loops over the same parallel vectors.
        let standalone_eligible =
            standalone_eligible_at(&all_args_complete, &all_args_from_input, i);
        let clang = occurrence_lang(&all_langs, i, lang);
        let (triggered, wrap_lang, hint) = crate::guards::evaluates_input_provenance(
            kb,
            c,
            clang,
            provenance,
            standalone_eligible,
        );
        if !triggered {
            continue;
        }
        // Keyed by the CONSUMING entry's own declared snippet language when
        // it named one vouch can scan, else by the OCCURRENCE's own
        // language (`clang`, already bound above) — the same order §1d1
        // uses for the identical construct. An entry that wraps no further
        // text (python's `eval`, `subprocess.run`) declares no wrap_lang at
        // all, and falling back to the HOST language there made
        // `lang.python.constructs.evaluated_input` unable to silence a
        // python occurrence while `lang.bash`'s could, backwards from every
        // other per-snippet construct (M2.79).
        let ckey = wrap_lang
            .as_deref()
            .filter(|l| crate::syntax::scanner_for(l).is_some())
            .unwrap_or(clang);
        let (a, key) = construct_action_for(cfg, ckey, "evaluated_input");
        if a == Action::Allow {
            remember(&mut grants, construct_grant(ckey, &key));
        }
        let mut reason = construct_reason(ckey, &key);
        if let Some(h) = hint {
            let pairing =
                if h.pair_no_value_options { ", and in `no_value_options`," } else { "" };
            reason.push_str(&format!(
                "\n  if none of these flags runs anything by itself, listing them in \
                 `standalone_flags`{pairing} on the entry for `{}` removes this ask",
                crate::guards::base_name(&c.head)
            ));
        }
        if wins_reason_slot(a, &reason, &worst) {
            worst = Some((a, reason));
        }
    }

    // 1d1. A script FILE handed to an interpreter (M2.118). The code's
    // LOCATION is on the line and its CONTENT is not, which is the same
    // blindness §1d names and therefore the same construct — `bash s.sh` was
    // allowed whole-program while `curl … | bash` already asked, for no
    // reason an operator could have predicted from either.
    //
    // Keyed exactly as §1d keys its own: by the CONSUMING entry's declared
    // snippet language when it named one vouch can scan, else the
    // occurrence's own. `python s.py` and `curl … | python` are one
    // program's one blindness in two spellings, and they must name one
    // off-switch (`lang.python.constructs.evaluated_input`) rather than two.
    for (i, c) in all_cmds.iter().enumerate() {
        if all_provenance.get(i).copied() == Some(crate::guards::SourceProvenance::InspectedScript) {
            continue;
        }
        let (triggered, wrap_lang) = crate::guards::runs_file_positional(kb, c);
        if !triggered {
            continue;
        }
        let clang = wrap_lang
            .as_deref()
            .filter(|l| crate::syntax::scanner_for(l).is_some())
            .unwrap_or_else(|| occurrence_lang(&all_langs, i, lang));
        let (a, key) = construct_action_for(cfg, clang, "evaluated_input");
        if a == Action::Allow {
            remember(&mut grants, construct_grant(clang, &key));
        }
        let reason = construct_reason(clang, &key);
        if wins_reason_slot(a, &reason, &worst) {
            worst = Some((a, reason));
        }
    }

    // 1d3. An assignment to a name the SHELL itself consults (M2.120). Two
    // channels, one question: a command's own prefix words (which include an
    // `env`-carried assignment — the operand walk records those as the
    // unwrapped command's prefix), and the same-line assignments the scan
    // recorded, which reach every later command on the line.
    //
    // A `lookup` name says the program that runs may not be the program the
    // knowledge describes, so the description is not evidence about it —
    // `rebound_name`, the same construct python already raises when a snippet
    // rebinds a described name. A `startup` name says the shell runs code
    // named on the line that vouch has not read — `evaluated_input`, the same
    // construct a script file and a pipe-fed interpreter raise.
    //
    // Under the occurrence's own language: an assignment inside a scanned
    // powershell snippet is powershell's, whatever typed the outer line.
    {
        let mut rebinding: Vec<(&str, &str, &str)> = Vec::new();
        for (i, c) in all_cmds.iter().enumerate() {
            let clang = occurrence_lang(&all_langs, i, lang);
            if let Some((name, effect)) = crate::guards::env_name_effect(kb, &c.prefix_assigns, clang)
            {
                rebinding.push((name, effect, clang));
            }
            if let Some(assigns) = all_assignments.get(i) {
                if let Some((name, effect)) = crate::guards::env_name_effect(kb, assigns, clang) {
                    rebinding.push((name, effect, clang));
                }
            }
            // The program-side spelling of the same thing: a command told to
            // put a path in the shell's own lookup table under some name
            // (M2.113). One construct, because it is one consequence — the
            // name no longer means what the knowledge says it means.
            if let Some(flag) = crate::guards::rebinds_a_name(kb, c, clang) {
                rebinding.push((flag, "flag", clang));
            }
        }
        let same_line: Vec<String> = scan.assignments.iter().map(|(n, _)| n.clone()).collect();
        if let Some((name, effect)) = crate::guards::env_name_effect(kb, &same_line, lang) {
            rebinding.push((name, effect, lang));
        }
        for (label, effect, clang) in rebinding {
            let construct = if effect == "startup" { "evaluated_input" } else { "rebound_name" };
            let (a, key) = construct_action_for(cfg, clang, construct);
            if a == Action::Allow {
                remember(&mut grants, construct_grant(clang, &key));
            }
            let detail = match effect {
                "startup" => format!(
                    "`{label}` names a file the shell runs before the command on this line, \
                     and vouch has not read it"
                ),
                "flag" => format!(
                    "`{label}` puts a path of its own into the shell's lookup table, so a \
                     name later on this line runs that path instead of the program vouch \
                     describes"
                ),
                _ => format!(
                    "`{label}` is a name the shell itself reads when it looks a program up, \
                     so vouch cannot tell which program will run"
                ),
            };
            let reason = format!("{}\n  {detail}", construct_reason(clang, &key));
            if wins_reason_slot(a, &reason, &worst) {
                worst = Some((a, reason));
            }
        }
    }

    // 1d4. A command whose arguments will be APPENDED from a channel this
    // line never names (M2.116). `echo f.txt | xargs touch` records a `touch`
    // with no arguments at all, and "no destination recorded" is not "no
    // destination" — it is a destination arriving from somewhere vouch cannot
    // read. Every claim an appended token could change therefore fails
    // closed; the ones it could not (`xargs echo`) stay quiet.
    //
    // Placed AFTER the guard and write passes on purpose, and it relies on
    // the recorded-reason rule that a later ask of EQUAL rank does not
    // displace an earlier one: a rule that already matched tokens present ON
    // THE LINE keeps its own, more specific reason, and this ask speaks only
    // where nothing else already did.
    for (i, c) in all_cmds.iter().enumerate() {
        if !all_args_from_input.get(i).copied().unwrap_or(false) {
            continue;
        }
        let clang = occurrence_lang(&all_langs, i, lang);
        if !crate::guards::appended_args_could_change_the_answer(kb, c, clang) {
            continue;
        }
        fold_expansion_constructs(
            cfg,
            clang,
            &[(
                "args_from_input".to_string(),
                format!(
                    "`{}` is run with arguments read from standard input or a file, so what it \
                     acts on is not on this line at all",
                    crate::guards::base_name(&c.head)
                ),
                None,
            )],
            &mut worst,
            &mut grants,
        );
    }

    // 1d2b and 1d2c run BEFORE 1d2 in source, though their step numbers sort
    // after it — the step numbers are the spec's own structure (brief §5)
    // and stay as they are named there. Source order is decision-bearing
    // here: `callback_argument_used` (1d2, below) and `by_reference_invocations`
    // /`unresolved_callback_argument` (1d2b/1d2c) can both be true of the SAME
    // command — the same "callable-shaped occupant of a declared callback
    // slot" condition drives both — and `worst`'s tie-break is strict `>`
    // (first writer keeps a tied rank). Running the generic 1d2 first let it
    // claim the tied Ask slot with its one-size sentence before 1d2b/1d2c's
    // more specific, per-reference reason ever ran, silently discarding the
    // better reason every time the two tied (task 4 review C1). Running the
    // specific loops first fixes that without touching the tie-break rule
    // itself, which other callers still rely on.

    // 1d2b. Invocations a command makes BY REFERENCE (M2.89): a resolved
    // callable argument that occupies a slot the matched entry declares in
    // `callback_args`, judged as its own call — no arguments, and no place
    // in any ordered pass. `map(shutil.rmtree, dirs)` never scans as a call
    // to `shutil.rmtree` at all; `by_reference_invocations` builds the
    // synthetic command this loop judges, gated the same way 1d2 is (spec
    // §5.2, Ruling A).
    //
    // Isolation (spec §5.4, the brief's Step 5 point 4): the synthetic
    // command is judged from a LOCAL vector and never appended to
    // `all_cmds`, so it contributes nothing to `all_langs`' ordering, the cd
    // walk, or run-place resolution. A referenced mover's destination is
    // unknowable — vouch cannot say whether, when, or how often the
    // reference runs — so it must not mint a directory the process may never
    // have had. That unprovable place is represented by a dummy
    // `CdState::Unknown`, the same enum the real cd walk already carries a
    // cause in, resolved through the same `place_of`/`unproven_cause`/
    // `resolve_guard_action` a real command's place would be.
    for (i, c) in all_cmds.iter().enumerate() {
        let clang = occurrence_lang(&all_langs, i, lang);
        for by in crate::guards::by_reference_invocations(kb, c) {
            let state = CdState::Unknown(
                "this call is made by reference — vouch does not know whether, when, or how \
                 often it runs"
                    .to_string(),
            );

            // Step 5.1: the same guard evaluation the ordinary path runs,
            // reproduced for this one synthetic command — `check_in` plus
            // the same per-hit `resolve_guard_action`/`unread_verb` split
            // the real guard pass above uses, and the same top-rank-with-
            // ties reasoning (a place-scoped restrict override can still
            // apply to an unprovable place — `resolve_guard_action`'s own
            // `Place::Unproven` arm says so).
            let mut by_resolved: Vec<(crate::guards::Hit, Action, Option<String>)> = Vec::new();
            for hit in crate::guards::check_in(kb, &by.cmd, "python") {
                let (a, overrode) = if hit.unread_verb.is_some() {
                    let (a, _) = construct_action_for(cfg, clang, "unread_verb");
                    (a, None)
                } else {
                    resolve_guard_action(
                        cfg,
                        &hit.guard,
                        &place_of(&state, here_home),
                        unproven_cause(&state),
                        here_home,
                        project_root,
                    )
                };
                if let (Action::Allow, Some(s)) = (a, &overrode) {
                    remember(&mut grants, format!("allowed by {s}"));
                }
                by_resolved.push((hit, a, overrode));
            }
            if let Some(top) = by_resolved.iter().map(|(_, a, _)| *a).max_by_key(|a| rank(*a)) {
                let (hit, _, overrode) = by_resolved.iter().find(|(_, a, _)| *a == top).unwrap();
                let mut reason = if let Some(token) = &hit.unread_verb {
                    let (_, key) = construct_action_for(cfg, clang, "unread_verb");
                    format!(
                        "{}\n  vouch could not determine the command's verb at token {:?}",
                        construct_reason(clang, &key),
                        token
                    )
                } else {
                    guard_reason(hit, top, overrode.as_deref())
                };
                reason.push_str(&format!("\n  by reference: {}", by.head));
                let mut named: Vec<&str> = vec![hit.guard.as_str()];
                for (h, a, o) in &by_resolved {
                    let (Some(s), true) = (o, *a == top) else {
                        continue;
                    };
                    if named.contains(&h.guard.as_str()) {
                        continue;
                    }
                    named.push(h.guard.as_str());
                    reason.push_str(&format!(
                        "\n  this line also trips {} (guard), and a place rule decided that too\n  \
                         setting: {s}",
                        h.guard
                    ));
                }
                if wins_reason_slot(top, &reason, &worst) {
                    worst = Some((top, reason));
                }
            }

            // Step 5.2: the same write-target resolution — an unfilled
            // `writes` position must report an unresolved destination,
            // never no write at all. `by.cmd` carries no arguments, so
            // `written_paths_in`'s `arg_N`/`last_arg`/`all_args` arms can
            // only ever produce `python::MARKER` (a value vouch cannot
            // name) or nothing at all (a mode-gated write with no mode to
            // say "yes, writing" — `open` handed over bare stays a read).
            // There is no concrete path to test with `place()`, which is
            // exactly the shape pass 1c's own unresolved-VALUE branch (the
            // `targets` loop's `resolved.contains('$')` arm above) already
            // answers for a real command: a `[[write.scope]]` restriction
            // on the referenced program still governs an unresolved
            // destination, so `scope_for` is checked here the same way —
            // this used to skip straight to the generic construct action,
            // which let a by-reference write bypass a configured scope
            // entirely (task 4 review C5), and a comment here once claimed
            // scope is never checked for this case, which was false (M3).
            let wt = crate::guards::written_paths_in(kb, &by.cmd, "python");
            if !wt.paths.is_empty() || wt.run_dir_dest || !wt.unknowable.is_empty() {
                let (declared, setting) = match cfg.named_construct_action(clang, "unresolved_path")
                {
                    Some(a) => (a, format!("lang.{clang}.constructs.unresolved_path")),
                    None => (cfg.write.default, "write.default".to_string()),
                };
                let scope_by: By = Some((
                    crate::guards::base_name(&by.cmd.head),
                    crate::guards::verb_of_in(kb, &by.cmd, "python"),
                    crate::guards::then_of_in(kb, &by.cmd, "python"),
                ));
                let cause = "no arguments to resolve a destination from";
                let (a, reason) = match scope_for(&cfg.write.scope, &scope_by) {
                    Some(ScopeFor::Rule(rule)) => {
                        let stricter = rank(declared) > rank(Action::Ask);
                        (
                            if stricter { declared } else { Action::Ask },
                            scope_unprovable(
                                rule,
                                cause,
                                Some(&by.head),
                                stricter.then_some((setting.as_str(), declared)),
                            ),
                        )
                    }
                    Some(ScopeFor::Unprovable(rule, verb_cause)) => {
                        let stricter = rank(declared) > rank(Action::Ask);
                        (
                            if stricter { declared } else { Action::Ask },
                            scope_unprovable(
                                rule,
                                &format!("{verb_cause}; {cause}"),
                                Some(&by.head),
                                stricter.then_some((setting.as_str(), declared)),
                            ),
                        )
                    }
                    None => (
                        declared,
                        format!(
                            "{}\n  by reference: {} ({cause})",
                            construct_reason(clang, "unresolved_path"),
                            by.head
                        ),
                    ),
                };
                if wins_reason_slot(a, &reason, &worst) {
                    worst = Some((a, reason));
                }
            }

            // Step 5.3: a claim on the matched entry this argument-less
            // invocation cannot evaluate — raise `callable_argument` naming
            // the head and what the claim is, rather than quietly failing
            // to match (spec §5.2, task 4 review C2/C3). Only the
            // rule-with-conditions claim is an actual guard vouch could not
            // finish evaluating; every other claim (an unmodeled head, a
            // directory move, a wrap, a run-file, evaluated input, a handle
            // write) names something with no guard behind it at all, so the
            // shared `construct_reason` closing line — "guards still apply"
            // — would assert a guard that is not there (task 4 review I4).
            //
            // This always raises its own reason, including at a tie with
            // 1d2's `callback_argument`. Fix round 1 deferred to 1d2's
            // generic reason on a tie whenever this claim was the "no
            // description at all" case, on the theory the two reasons were
            // equally uninformative. That theory was false (fix round 2,
            // Finding C): this reason always ends with `by reference:
            // {head}` — the resolved reference itself, the single most
            // useful word in the prompt — and 1d2's own reason never names
            // any head at all. A difference in configured rank still
            // decides which reason wins on its own merits; removing the
            // deferral only changes which of two TIED reasons gets
            // reported, and the one that names the head is strictly the
            // more informative of the two.
            if let Some(claim) = &by.unevaluable {
                let (a, key) = construct_action_for(cfg, clang, "callable_argument");
                if a == Action::Allow {
                    remember(&mut grants, construct_grant(clang, &key));
                }
                let closing = if by.unevaluable_guard_backed {
                    "guards still apply — allowing this does not allow what a command does"
                        .to_string()
                } else {
                    "this is not a guard — the entry names something vouch cannot see from a \
                     call with no arguments, and there is no separate guard behind it to still \
                     apply"
                        .to_string()
                };
                let reason = format!(
                    "vouch stopped on: {key}\n  \
                     what that means: {}\n  \
                     to allow this permanently, set lang.{clang}.constructs.{key} = \"allow\"\n  \
                     that setting applies to EVERY command using this, from now on\n  \
                     {closing}\n  \
                     by reference: {} ({claim})",
                    describe(&key),
                    by.head
                );
                if wins_reason_slot(a, &reason, &worst) {
                    worst = Some((a, reason));
                }
            }
        }
    }

    // 1d2c. A callable-shaped reference vouch could not resolve
    // (`CallableArg::Unresolved`) in a slot the matched entry declares in
    // `callback_args` — the `Unresolved` twin of 1d2b, gated the same way
    // (M2.89 Ruling A): an unnameable reference outside a declared slot is
    // no more an invocation than a named one is.
    //
    // This loop always raises its own reason, including at a tie with
    // 1d2's `callback_argument`. Fix round 1 deferred to 1d2's generic
    // reason on a tie, on the theory this loop's claim ("could not tell
    // what it names") carried no more information than 1d2's own generic
    // reason ("cannot see what that function does"). That theory was false
    // (fix round 2, Finding C): 1d2's reason presupposes vouch knows what
    // was handed over and only can't see its effects, while this loop's
    // claim is that vouch could not even resolve what was handed over —
    // a materially different and more specific fact. The deferral also
    // made `an_unresolvable_callable_raises_the_construct` permanently red
    // for the wrong recorded reason (it blamed `map` being unmodeled, but
    // the tie-deferral would have kept masking `callable_argument` even
    // once `map` is described, since the default config ties both
    // constructs' ranks) — that test's own doc comment is corrected
    // alongside this fix. A difference in configured rank still decides
    // which reason wins on its own merits; removing the deferral only
    // changes which of two TIED reasons gets reported.
    for (i, c) in all_cmds.iter().enumerate() {
        if !crate::guards::unresolved_callback_argument(kb, c) {
            continue;
        }
        let clang = occurrence_lang(&all_langs, i, lang);
        let (a, key) = construct_action_for(cfg, clang, "callable_argument");
        if a == Action::Allow {
            remember(&mut grants, construct_grant(clang, &key));
        }
        let reason = format!(
            "{}\n  a callable was handed over and vouch could not tell what it names",
            construct_reason(clang, &key)
        );
        if wins_reason_slot(a, &reason, &worst) {
            worst = Some((a, reason));
        }
    }

    // 1d2. A call that occupies a declared `callback_args` slot with an
    // occupant that carries no callable mark and vouch could not read — a
    // subscript, a call result, a starred argument, any of which could
    // still be a function at runtime — or a `**` unpack that could be
    // filling one (task 2b, M2.86 fix round). A slot resolved to a
    // `CallableArg` (M2.89: `Named`, `Inline`, or `Unresolved`) is excluded
    // here and judged specifically by 1d2b/1d2c above instead — spec
    // §5.2's per-slot exclusivity: this generic construct and that specific
    // judgement are one slot's two outcomes, never two competing asks for
    // the same occupant (see `callback_argument_used`'s own doc comment).
    // Keyed on the OCCURRENCE's own language (`all_langs[i]`),
    // never the host language — the parse-failure loop below is the pattern
    // this copies, and §1d's `evaluated_input` loop above now keys the same
    // way (M2.79, closed 2026-09-05 by the evaluated_input seam); this loop
    // was written to match it rather than to repeat the defect.
    //
    // Runs AFTER 1d2b/1d2c on purpose (task 4 review C1) — see the comment
    // above 1d2b for why source order differs from the step numbers.
    for (i, c) in all_cmds.iter().enumerate() {
        if !crate::guards::callback_argument_used(kb, c) {
            continue;
        }
        let clang = occurrence_lang(&all_langs, i, lang);
        let (a, key) = construct_action_for(cfg, clang, "callback_argument");
        if a == Action::Allow {
            remember(&mut grants, construct_grant(clang, &key));
        }
        let reason = construct_reason(clang, &key);
        if wins_reason_slot(a, &reason, &worst) {
            worst = Some((a, reason));
        }
    }

    // 1e. The wrapper walk reached its depth cap while unwrapping this line.
    // Everything past the cap is exactly what nothing scanned, so this asks
    // rather than passing on a partial read (M2.55) — named under the
    // language of the layer where the cap was hit (`lang` shadowed here on
    // purpose: the source shape criterion 2's coverage scan looks for).
    if let Some(lang) = &wrap_depth_exceeded {
        let (a, key) = construct_action_for(cfg, lang, "wrap_depth_exceeded");
        if a == Action::Allow {
            remember(&mut grants, construct_grant(lang, &key));
        }
        let reason = format!(
            "{}\n  to scan more layers, set lang.{lang}.wrap_depth = <a larger number>",
            construct_reason(lang, &key)
        );
        if wins_reason_slot(a, &reason, &worst) {
            worst = Some((a, reason));
        }
    }

    // 1e2. Constructs the wrapper-EXPANSION walk itself raised, rather than
    // scanning a command's or a snippet's own text (that is §2/§2b below) —
    // distinct from `wrap_depth_exceeded` above, which is one cap-hit marker
    // per line; this channel carries however many the walk found. Attributed
    // to the HOST language, since the walk operates on the outer text.
    // Two producers push here: `wrap_unlocated`, from every wrap arm that was
    // told a payload exists and could not find it, and the `evaluated_input`
    // an `arg_<N>` slot holding an unreadable value raises. Distinct from the
    // cap path in `decide_command_from`, which raises `wrap_unlocated` about
    // the number of READINGS rather than about one arm's payload.
    fold_expansion_constructs(cfg, lang, &expansion_constructs, &mut worst, &mut grants);

    // 1f. A wrapped snippet the registry has a scanner for, but that did not
    // parse (channel 1). Named under the SNIPPET's own language, never the
    // host's, exactly like every other per-snippet construct (`lang`
    // shadowed here on purpose: the source shape criterion 2's coverage scan
    // looks for) — this is the site that used to discard the error silently
    // (`.unwrap_or_default()` inside `scan_snippet`, and the redundant
    // re-scan just above that only ever said `if let Ok`).
    for (plang, error) in &parse_failures {
        let lang = plang.as_str();
        let (a, key) = construct_action_for(cfg, lang, "parse_failure");
        if a == Action::Allow {
            remember(&mut grants, construct_grant(lang, &key));
        }
        let reason = format!(
            "{}\n  could not read: {error}",
            construct_reason(lang, &key)
        );
        if wins_reason_slot(a, &reason, &worst) {
            worst = Some((a, reason));
        }
    }

    // 2. Constructs — what vouch could not see through.
    for name in &scan.constructs {
        let (a, key) = construct_action_for(cfg, lang, name);
        if a == Action::Allow {
            remember(&mut grants, construct_grant(lang, &key));
        }
        let mut reason = construct_reason(lang, &key);
        if let Some((_, detail)) = scan.construct_details.iter().find(|(n, _)| n == name) {
            if !detail.is_empty() {
                reason = format!("{reason}\n  could not read: {detail}");
            }
        }
        if wins_reason_slot(a, &reason, &worst) {
            worst = Some((a, reason));
        }
    }
    // 2b. Constructs found INSIDE a wrapped snippet (collected at §1b above)
    // resolve under the snippet's OWN language, never the host's — channel 2
    // (`lang` shadowed here on purpose: the source shape criterion 2's
    // coverage scan looks for).
    for (plang, name, detail, script_prov) in &snippet_constructs {
        let lang = plang.as_str();
        let (global_a, key) = construct_action_for(cfg, lang, name);
        let script_override = script_prov.as_ref().and_then(|prov| {
            resolve_script_construct_override(
                cfg,
                lang,
                name,
                global_a,
                prov,
                home,
                project_root,
            )
        });
        let a = script_override.as_ref().map(|o| o.action).unwrap_or(global_a);
        if a == Action::Allow {
            if let Some(over) = &script_override {
                let sha_clause = if over.sha256_matched {
                    " (verified sha256 digest)"
                } else {
                    ""
                };
                remember(
                    &mut grants,
                    format!(
                        "allowed by [[lang.{lang}.script_constructs]] #{} (under = {:?}) — sets {} = \"allow\"{}{}; {}",
                        over.entry_num,
                        over.matched_under,
                        over.deciding_key,
                        sha_clause,
                        format!(" ({})", over.why_place),
                        describe(&over.deciding_key)
                    ),
                );
            } else {
                remember(&mut grants, construct_grant(lang, &key));
            }
        }
        let mut reason = construct_reason(lang, &key);
        if let Some(over) = &script_override {
            reason = format!(
                "{reason}\n  setting: [[lang.{lang}.script_constructs]] #{} (under = {:?}) sets {} = \"{}\"\n  {}",
                over.entry_num,
                over.matched_under,
                over.deciding_key,
                action_word(over.action),
                over.why_place
            );
        }
        if !detail.is_empty() {
            reason = format!("{reason}\n  could not read: {detail}");
        }
        if wins_reason_slot(a, &reason, &worst) {
            worst = Some((a, reason));
        }
    }

    // 3. Programs vouch has no description of. The shipped config sets this to
    // "ask" (2026-07-28) — absence of knowledge is not the permissive case,
    // which is the whole polarity claim in CLAUDE.md §1.
    //
    // It shipped as "allow" until then, justified by a measurement that
    // flipping it would prompt on 93.8% of recorded commands. That figure
    // described one machine on one day and was never evidence about anything
    // general; flipping it broke no test. `vouch trust`, program-location
    // conventions, and doctor are how recognition grows from here.
    //
    // Read one OCCURRENCE at a time over the expanded list, never over the
    // commands as WRITTEN. Guards have read the expanded list since wrappers
    // were first unwrapped, so `env someunknownprogram` was guarded on the real
    // program and RECOGNISED on the word `env`: the wrapper is described, so
    // the line was allowed and the program inside it was never checked at all.
    // Every wrapper — `env`, `sudo`, `xargs`, `bash -c`, `powershell -Command`
    // — was a way to spell a name vouch has never heard of and have it pass in
    // silence, which is the allow-list going quiet exactly where §1 says it
    // must speak up.
    //
    // Each occurrence is judged under ITS OWN language (`all_langs[i]`). A
    // snippet written in another scanner's syntax is not a claim about the host
    // language, and the setting that turns its prompt off is that language's
    // own (§5): a PowerShell snippet's unknown head is settable under
    // `lang.powershell.constructs.unmodeled_command`, and naming bash's there would
    // name an off-switch that does not turn it off.
    //
    // The zones, expanded once for the whole line: the globs do not change
    // between occurrences, only the places do. (`here_home` was hoisted to the
    // guard pass, which now asks the same "where does this run" question.)
    let trust = PlaceTrees::of(cfg.run.trust_all_under.as_ref(), here_home, project_root);
    let distrust = PlaceTrees::of(cfg.run.trust_nothing_under.as_ref(), here_home, project_root);
    let program_trust = ProgramTrustRules::of(cfg, here_home, project_root);

    let mut items: Vec<UnmodeledItem> = Vec::new();
    // The worst action any single occurrence asks for, and every language
    // whose setting is actually holding this prompt open.
    let mut unmodeled_action: Option<Action> = None;
    let mut settings_langs: Vec<String> = Vec::new();
    // (`grants` — what a PLACE recognised, in the words the allow reason uses —
    // is declared at the guard pass, which now contributes to it too.)
    //
    // The other kind of decider on an allowed line: an occurrence whose own
    // language allows unknown programs. Only ever printed beside a place's
    // own sentence — see where it is consumed.
    let mut by_setting: Vec<String> = Vec::new();
    for (i, c) in all_cmds.iter().enumerate() {
        if c.head.is_empty() {
            continue;
        }
        let clang = occurrence_lang(&all_langs, i, lang);
        let standalone_eligible =
            standalone_eligible_at(&all_args_complete, &all_args_from_input, i);
        // The place this occurrence runs in: the timeline, hoisted above
        // recognition for exactly this, read at the order of the command this
        // one was expanded from — then moved by the command's own run-dir flag.
        // [review] Without that second step a zone was settled on the SHELL's
        // directory while the same command's writes were judged at the flag's,
        // so `git -C <tree> <verb>` stepped around a zone that a `cd` into the
        // same tree would have entered.
        // One walk of the timeline, read both ways: `base_at` IS
        // `base_set_at(..).collapse()`, so asking for both walked the same
        // position twice on every command of every tool call.
        let base_set = timeline.base_set_at(i, &all_cmds);
        let base = base_set.collapse();
        let (state, _) = run_dir_place(
            kb,
            c,
            clang,
            &base,
            inherited_at(&all_inherited, i),
            &|raw| resolve(c, raw),
        );
        let place = place_of(&state, here_home);
        // The same question asked of every candidate the position could be in
        // (design 2026-08-30 §4.3, M2.228). Every run-place consumer below
        // reads the SET: 3a's distrust zone restricts if any member is
        // covered, and 3b's place-scoped entry and 3d's trust zone grant only
        // if every member is proven inside. `place` above is the collapsed
        // reading, kept for the program-location rule, which §4.3 holds to a
        // singleton on purpose.
        //
        // Each member's unproven CAUSE travels beside it, because a
        // restriction that fires on a candidate vouch could not place has to
        // name that candidate's own reason — the collapsed `PLURAL_BASES`
        // cause would say "more than one possible directory" about a member
        // whose real problem is something else entirely.
        //
        // Built unconditionally, on purpose. Gating them on a zone being
        // configured saves one small allocation per command and buys a
        // fail-OPEN hazard in exchange: every reader zips places against
        // causes, and an empty causes vector makes that zip yield nothing —
        // a restriction silently not applying, which is the one direction
        // this file must never fail in. The allocation is a static string's
        // copy; the hazard is a wrong allow.
        //
        // A singleton REUSES the `place` just computed rather than resolving
        // the same member a second time: this loop runs for every command on
        // every tool call, a singleton is the overwhelmingly common case, and
        // `run_dir_place` is not free. Recomputing it would have doubled the
        // gate's per-command work to reach an answer already in hand.
        let candidate_bases = &base_set.states;
        let mut places: Vec<Place> = Vec::with_capacity(candidate_bases.len().max(1));
        let mut causes: Vec<String> = Vec::with_capacity(candidate_bases.len().max(1));
        if candidate_bases.len() <= 1 {
            places.push(place.clone());
            causes.push(unproven_cause(&state).to_string());
        } else {
            for member in candidate_bases {
                let (member_state, _) = run_dir_place(
                    kb,
                    c,
                    clang,
                    member,
                    inherited_at(&all_inherited, i),
                    &|raw| resolve(c, raw),
                );
                causes.push(unproven_cause(&member_state).to_string());
                places.push(place_of(&member_state, here_home));
            }
        }

        // 3a. The distrust zone, FIRST (spec §Precedence for recognition,
        // step 1). It RESTRICTS, so it applies unless the place is provably
        // outside it, and it applies to described programs too — a zone that
        // spared them would be a no-op, since unknown programs already ask.
        // Its off-switch is the zone itself, never `unmodeled_command`, so it
        // is consulted before that setting is read at all.
        //
        // Asked of EVERY candidate, and the first one it covers stops the
        // line: a restriction applies if ANY directory this command could be
        // running in is under the zone, and a member vouch cannot place counts
        // as one of them. It stands down only where every candidate is PROVEN
        // outside every tree the zone could locate — a set of known
        // directories, none of them in the zone, is knowledge and not doubt,
        // so the zone has nothing to say about the line (operator decision
        // 2026-09-03). The collapsed reading asked there, because a plural set
        // became `Unproven` and an unproven place takes a restriction.
        if !distrust.is_empty() {
            let stop = BaseSet::reduce_restriction(&places, &causes, |place, cause| match place {
                Place::Proven(d) => match distrust.holding(d) {
                    Some(glob) => Some((
                        Action::Ask,
                        format!(
                            "vouch stopped on: run.trust_nothing_under\n  \
                             where this command runs: {d}\n  \
                             the tree that covers it: {glob}\n  \
                             what that means: nothing run from under this tree is recognised — \
                             described programs ask here too\n  \
                             to stop asking here, remove {glob} from run.trust_nothing_under"
                        ),
                    )),
                    // The place is proven and outside every tree vouch could
                    // LOCATE — but a pattern that names no directory here
                    // cannot be proven outside either, and a restriction
                    // applies until it is. [review] Dropping these silently
                    // turned a configured zone into no zone at all.
                    None if !distrust.unresolved.is_empty() => Some((
                        Action::Ask,
                        format!(
                            "vouch stopped on: run.trust_nothing_under\n  \
                             where this command runs: {d}\n  \
                             the pattern vouch could not resolve: {}\n  \
                             what that means: this command is outside every tree vouch could \
                             locate, but a pattern that names no directory on this machine cannot \
                             be proven outside, and a rule that restricts applies until it is\n  \
                             to stop asking here, spell that pattern so it resolves ($PROJECT_ROOT or $WORKSPACE_ROOT \
                              needs a repository or workspace) or remove it from run.trust_nothing_under",
                            distrust.unresolved.join(", ")
                        ),
                    )),
                    None => None,
                },
                // Nothing places this command, so it might be standing in the
                // tree: doubt narrows (spec §The one rule for uncertainty).
                Place::Unproven => Some((
                    Action::Ask,
                    format!(
                        "vouch stopped on: run.trust_nothing_under\n  \
                         vouch cannot prove where this command runs: {}\n  \
                         run.trust_nothing_under ({}) covers a place this command might be running \
                         in, and a rule that restricts applies unless vouch can prove the command \
                         runs outside it\n  \
                         to stop asking here, remove that tree from run.trust_nothing_under, or run \
                         the command where vouch can place it",
                        cause,
                        distrust.written()
                    ),
                )),
            });
            if let Some((act, reason)) = stop {
                if wins_reason_slot(act, &reason, &worst) {
                    worst = Some((act, reason));
                }
                continue;
            }
        }

        // 3b. An entry that describes it (spec step 2). A place-scoped entry
        // counts only where the place PROVES the command runs under its trees
        // — a grant, so an unproven place unlocks nothing. One walk answers
        // both questions: whether it was recognised, and by what.
        // Asked once per candidate (§4.3, M2.228). A scoped entry grants only
        // when EVERY directory this command could be running in is under its
        // trees: one member that the entry does not reach refuses the whole
        // thing, which is what the collapsed reading did for every plural set
        // before. `Yes` is place-independent, so a mix of `Yes` and `AtPlace`
        // still grants — the entry recognises the command either way, and only
        // the sentence differs.
        let recognised_places = BaseSet::reduce_grant(&places, |candidate| {
            let run_place = match candidate {
                Place::Proven(d) => Some(d.as_str()),
                Place::Unproven => None,
            };
            match crate::guards::recognition_at(
                kb,
                c,
                clang,
                crate::guards::RecognitionPlace {
                    dir: run_place,
                    home: here_home,
                    project_root,
                },
                standalone_eligible,
            ) {
                crate::guards::Recognised::AtPlace(glob) => {
                    let dir = match candidate {
                        Place::Proven(d) => Some(d.clone()),
                        Place::Unproven => None,
                    };
                    Some((Some(glob), dir))
                }
                crate::guards::Recognised::Yes => Some((None, None)),
                crate::guards::Recognised::No => None,
            }
        });
        if let Some(items) = recognised_places.filter(|_| !places.is_empty()) {
            let mut scoped_globs: Vec<String> = Vec::new();
            let mut scoped_dirs: Vec<String> = Vec::new();
            for (glob, dir) in items {
                if let Some(g) = glob {
                    if !scoped_globs.contains(&g) {
                        scoped_globs.push(g);
                    }
                }
                if let Some(d) = dir {
                    if !scoped_dirs.contains(&d) {
                        scoped_dirs.push(d);
                    }
                }
            }
            // The PLACE is what recognised this, so the allow says which entry
            // and which of its trees. With nothing scoped it was an ordinary
            // unscoped recognition and says nothing extra, exactly as before.
            if !scoped_globs.is_empty() {
                remember(
                    &mut grants,
                    format!(
                        "allowed by your entry for `{}`, which recognises it only under {} \
                         — this command runs at {}",
                        crate::guards::base_name(&c.head),
                        scoped_globs.join(", "),
                        if scoped_dirs.is_empty() {
                            // Unreachable: a scoped entry never matches
                            // without a place. Named rather than unwrapped,
                            // because a panic in the gate is a worse answer
                            // than a sentence.
                            "a place vouch cannot name".to_string()
                        } else {
                            scoped_dirs.join(", ")
                        }
                    ),
                );
            }
            continue;
        }

        // 3c. A proven program file whose canonical location AND logical name
        // satisfy one operator-written convention (spec step 3). The location
        // is computed once for this expanded occurrence, after its run-place
        // timeline exists. Python callables are not shell program heads.
        let program_answer = if matches!(clang, "bash" | "powershell") {
            let location = program_location_from_state(&c.head, &state, here_home);
            program_trust.answer(&location)
        } else {
            ProgramTrustAnswer::NoRelevantRule
        };
        if let ProgramTrustAnswer::Matched {
            entry,
            under,
            name_pattern,
            canonical_file,
        } = &program_answer
        {
            remember(
                &mut grants,
                format!(
                    "allowed by [[run.trust_program]] #{entry} — existing program file \
                     {canonical_file} is under {under} and its logical name matches \
                     {name_pattern}; guards and write rules still apply"
                ),
            );
            continue;
        }

        // 3d. A compatibility trust zone (spec step 4), which grants, so every
        // candidate directory this command could be running in has to be
        // proven inside a trusted tree — §4.3's grant clause. One unproven or
        // one escaping member refuses, which is exactly what the collapsed
        // reading did for the whole set before M2.228; what changes is that a
        // set whose members are ALL inside now grants, instead of being
        // refused for being plural. "Whatever it is" includes an unknown VERB
        // of a described program: 3b and 3c left that unrecognised like
        // anything else.
        let zone_hits: Option<Vec<(String, String)>> = BaseSet::reduce_grant(&places, |p| match p {
            Place::Proven(d) => trust.holding(d).map(|glob| (glob.to_string(), d.clone())),
            Place::Unproven => None,
        });
        if let Some(hits) = zone_hits.filter(|h| !h.is_empty()) {
            // Every decider is named, the same rule the guard pass follows for
            // overrides: a set covered by two different trees was let through
            // by both, and printing one would read as one rule deciding what
            // two decided.
            let mut globs: Vec<&str> = Vec::new();
            let mut dirs: Vec<&str> = Vec::new();
            for (glob, dir) in &hits {
                if !globs.contains(&glob.as_str()) {
                    globs.push(glob);
                }
                if !dirs.contains(&dir.as_str()) {
                    dirs.push(dir);
                }
            }
            remember(
                &mut grants,
                format!(
                    "allowed by run.trust_all_under ({}) — trusted because you trust \
                     commands run from {} ({})",
                    globs.join(", "),
                    if dirs.len() == 1 { "this location" } else { "every location this command could be running in" },
                    dirs.join(", ")
                ),
            );
            continue;
        }

        let a = cfg.construct_action(clang, "unmodeled_command");
        // An occurrence whose own language already allows unknown programs
        // cannot be what stopped this line, so it is neither described nor
        // named in the prompt — naming it would print a program alongside an
        // off-switch that has nothing to do with it.
        //
        // [review] It is still a DECIDER, though: a line where a zone
        // recognised one command and this setting waved another through was
        // journalled as "allowed by run.trust_all_under", which reads as one
        // rule deciding a line that two rules decided. The sentence is kept
        // aside and only printed beside a place's own — on its own it would
        // rewrite every ordinary allow reason on the machine.
        if a == Action::Allow {
            remember(
                &mut by_setting,
                format!(
                    "allowed by lang.{clang}.constructs.unmodeled_command = \"allow\" — vouch has no \
                     description of `{}` and that setting allows unknown programs",
                    crate::guards::base_name(&c.head)
                ),
            );
            continue;
        }

        // 3e. Nothing recognised it. What the place has to say about that
        // changes the prompt, so it is part of what makes this item distinct.
        let scopes = crate::guards::place_scopes(kb, &c.head, clang);
        let answer = if scopes.is_empty() {
            // Asked of every candidate, like the zone pass that just refused
            // the grant. A zone was MISSED only where it could have applied:
            // an unplaceable candidate might be standing in a trusted tree, so
            // that keeps the line — without it an operator standing in their
            // own zone sees vouch apparently ignoring their config.
            //
            // Where every candidate is PROVEN there is nothing vouch could
            // not prove, and saying so was the collapsed reading's false
            // sentence: it reported "cannot prove it runs there (more than one
            // possible directory)" about a line whose every possibility it had
            // proven. The grant was refused for a nameable reason instead, and
            // the escaping candidates are that reason.
            //
            // `resolved`, not the whole list: a zone whose patterns name no
            // directory here covers nowhere, so it is not a grant this
            // command missed.
            if trust.resolved.is_empty() {
                PlaceAnswer::Plain
            } else if let Some(cause) = places
                .iter()
                .zip(&causes)
                .find_map(|(p, cause)| matches!(p, Place::Unproven).then(|| cause.clone()))
            {
                PlaceAnswer::Missed { cause }
            } else {
                // Every candidate proven. Only a set with at least one member
                // inside a trusted tree missed anything; the rest never came
                // near the zone and get the ordinary unknown-program ask.
                let escaping: Vec<&str> = places
                    .iter()
                    .filter_map(|p| match p {
                        Place::Proven(d) if trust.holding(d).is_none() => Some(d.as_str()),
                        _ => None,
                    })
                    .collect();
                if escaping.len() == places.len() {
                    PlaceAnswer::Plain
                } else {
                    PlaceAnswer::MissedEscaping { escaping: escaping.join(", ") }
                }
            }
        } else {
            // A scoped entry for this very name exists and did not reach this
            // command. WHY decides the wording, and none of the four may end
            // in "write an entry" — that entry exists, and a second one for
            // the same name refuses the whole file.
            let entry_trees = PlaceTrees::of(Some(&scopes), here_home, project_root);
            // Per candidate, and the ORDER of these arms is the wording rule.
            // An unplaceable candidate wins: no remedy can be recommended while
            // one of the directories is unknown. Otherwise every candidate is
            // proven, and which arm applies is decided by the ones the entry
            // does NOT reach — because recognition needs every candidate
            // inside, so a single escaping member is the whole reason. Only
            // when the entry reaches all of them is the verb what excluded it.
            //
            // Getting this order wrong is not a wording nit: `Unproven`'s
            // remedy says a wider `only_under` cannot help while the place is
            // unknown, and on a fully-known set a wider `only_under` is
            // exactly the edit that would work. The collapsed reading sent the
            // operator away from the fix.
            let unplaceable = places
                .iter()
                .zip(&causes)
                .find_map(|(p, cause)| matches!(p, Place::Unproven).then(|| cause.clone()));
            let outside: Vec<&str> = places
                .iter()
                .filter_map(|p| match p {
                    Place::Proven(d) if entry_trees.holding(d).is_none() => Some(d.as_str()),
                    _ => None,
                })
                .collect();
            let why = match unplaceable {
                Some(cause) => ScopedMiss::Unproven(cause),
                // Outside every tree it could LOCATE — and if it could
                // locate none, "outside them" would be a claim about
                // trees that are not anywhere.
                None if !outside.is_empty() && entry_trees.resolved.is_empty() => {
                    ScopedMiss::Unlocatable
                }
                None if !outside.is_empty() => ScopedMiss::Outside {
                    runs_at: outside.join(", "),
                    unlocatable: entry_trees.unresolved.join(", "),
                },
                // Every candidate inside the trees and still unrecognised: the
                // entry's own `subcommands` list is what excluded it, never
                // the place.
                None => ScopedMiss::Verb {
                    runs_at: places
                        .iter()
                        .filter_map(|p| match p {
                            Place::Proven(d) => Some(d.as_str()),
                            Place::Unproven => None,
                        })
                        .collect::<Vec<_>>()
                        .join(", "),
                    verb: crate::guards::subcommand_of_in(kb, c, clang).map(str::to_string),
                },
            };
            PlaceAnswer::Scoped { trees: scopes.join(", "), why }
        };
        // One command at a time, so the description is about THIS occurrence
        // and is looked up under THIS occurrence's language.
        // The marker arrives beside the sentence it shaped: `narrow` is what a
        // flags-only run of THIS occurrence could list, the one thing that
        // tells apart the two populations that can collide here (spec
        // 2026-08-20 §6.1) and that the scoped-miss remedy further down reads
        // back.
        for (shown, desc, narrow) in
            crate::guards::unmodeled_descriptions(kb, &all_cmds[i..=i], clang, standalone_eligible)
        {
            if unmodeled_action.map_or(true, |w| rank(a) > rank(w)) {
                unmodeled_action = Some(a);
            }
            if !settings_langs.iter().any(|l| l == clang) {
                settings_langs.push(clang.to_string());
            }
            // Deduplicated by name, LANGUAGE, place, and prepared program-rule
            // answer together: two
            // occurrences that answer the same are one item, two that differ
            // are two. A name-only key printed one line carrying whichever
            // language and whichever place happened to be seen first, so half
            // a mixed-language prompt named the wrong syntax.
            let pos = items
                .iter()
                .position(|it| {
                    it.shown == shown
                        && it.lang == clang
                        && it.place == answer
                        && it.program == program_answer
                });
            match pos {
                None => items.push(UnmodeledItem {
                    occurrence: i,
                    shown,
                    desc,
                    lang: clang.to_string(),
                    place: answer.clone(),
                    program: program_answer.clone(),
                    narrow,
                }),
                // Today's code was push-if-absent, silently keeping whichever
                // occurrence was seen first. A collision now has to pick a
                // WINNER by the three-case rule, so this is a find-and-
                // REPLACE of the already-pushed item, never a skip.
                Some(idx) => match (items[idx].narrow.take(), narrow) {
                    // Two standalone shapes, equal sets: keep the one
                    // already there — its text already says the same thing.
                    (Some(a), Some(b)) if same_flag_set(&a.flags, &b.flags) => {
                        items[idx].narrow = Some(a);
                    }
                    // Two standalone shapes, DIFFERING sets: the entry could
                    // truthfully list either flag ONLY on the run that named
                    // it, so keeping either subset alone would leave the
                    // sibling run asking. Union them, order-preserving, and
                    // regenerate the description from the union so the
                    // printed text and the stored marker agree.
                    (Some(a), Some(b)) => {
                        let mut union = a.flags.clone();
                        for f in &b.flags {
                            if !union.contains(f) {
                                union.push(f.clone());
                            }
                        }
                        let united = crate::guards::ListableStandalone {
                            flags: union,
                            needs_case_key: a.needs_case_key || b.needs_case_key,
                        };
                        items[idx].desc = narrow_offer_desc(kb, c, clang, &united);
                        items[idx].narrow = Some(united);
                    }
                    // Some beside None: the None item (whole-program
                    // wording) is the safe winner — a narrow offer would
                    // leave the non-standalone sibling asking. Replace the
                    // already-pushed Some with THIS occurrence's None text.
                    (Some(_), None) => {
                        items[idx].desc = desc;
                    }
                    // The existing item was already None (whichever side
                    // supplied it), so it already wins; `.take()` already
                    // left it None.
                    (None, _) => {}
                },
            }
        }
    }
    if let Some(a) = unmodeled_action {
        if wins_reason_slot(a, "vouch stopped on: unmodeled_command", &worst) {
            // Names a FRESH entry could recognise, kept apart from names an
            // entry already covers somewhere else: the two get different
            // advice, and giving the second the first's advice writes a
            // colliding entry that refuses the whole my-knowledge file.
            let mut fresh: Vec<String> = Vec::new();
            let mut seen_canonical: std::collections::HashSet<String> = std::collections::HashSet::new();
            for it in &items {
                if !matches!(it.place, PlaceAnswer::Scoped { .. })
                    && matches!(it.program, ProgramTrustAnswer::NoRelevantRule)
                {
                    let canonical = crate::guards::base_name(&it.shown);
                    if seen_canonical.insert(canonical) {
                        fresh.push(it.shown.clone());
                    }
                }
            }
            let mut seen_line_keys: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
            let mut item_lines: Vec<String> = Vec::new();
            for it in &items {
                if !matches!(it.place, PlaceAnswer::Scoped { .. })
                    && matches!(it.program, ProgramTrustAnswer::NoRelevantRule)
                {
                    let canonical = crate::guards::base_name(&it.shown);
                    if seen_line_keys.insert((canonical, it.lang.clone())) {
                        let where_written = if it.lang == lang {
                            String::new()
                        } else {
                            format!(" (written in {})", it.lang)
                        };
                        item_lines.push(format!("    {} — {}{where_written}", it.shown, it.desc));
                    }
                }
            }
            let lines = item_lines.join("\n");
            let them = if fresh.len() == 1 { "it" } else { "them" };
            // Every language actually holding the prompt open gets named, or a
            // mixed-language line would print one off-switch that turns off
            // half of it.
            let settings = settings_langs
                .iter()
                .map(|l| format!("lang.{l}.constructs.unmodeled_command = \"allow\""))
                .collect::<Vec<_>>()
                .join(" and ");

            let mut parts: Vec<String> = vec!["vouch stopped on: unmodeled_command".to_string()];
            if !fresh.is_empty() {
                parts.push(format!("no description of: {}", fresh.join(", ")));
                parts.push(format!("what that means: vouch has no entry that covers {them}"));
                if !lines.is_empty() {
                    parts.push(format!("the narrowest entries here:\n{lines}"));
                }
            }
            for it in &items {
                if let Some(reason) = program_trust_miss_reason(&it.program) {
                    remember(&mut parts, reason);
                }
            }
            // The entry the operator already has, named — never a suggestion
            // to write a new one (spec prompt table, the proven-outside row,
            // and its three siblings found by review). The occurrence index is
            // what makes the name right: the item's SHOWN name can be
            // `<program> <verb>`, and an entry by that name does not exist.
            for it in &items {
                let PlaceAnswer::Scoped { trees, why } = &it.place else { continue };
                let narrow = &it.narrow;
                let bare = crate::guards::base_name(&all_cmds[it.occurrence].head);
                let (what, remedy) = match why {
                    ScopedMiss::Outside { runs_at, unlocatable } => (
                        format!(
                            "recognises it only under {trees}; this command runs at {runs_at}, \
                             outside them{}",
                            if unlocatable.is_empty() {
                                String::new()
                            } else {
                                format!(
                                    " (and {unlocatable} names no directory on this machine, so \
                                     it covers none)"
                                )
                            }
                        ),
                        "to recognise it there too, add that tree to that entry's `only_under`"
                            .to_string(),
                    ),
                    ScopedMiss::Verb { runs_at, verb } => (
                        format!(
                            "recognises it under {trees}, which covers {runs_at} where this \
                             command runs — it is {} that no entry covers",
                            match verb {
                                Some(v) => format!("the `{v}` operation"),
                                None => "this invocation".to_string(),
                            }
                        ),
                        // A flags-only run (`verb: None`) with a narrow
                        // offer teaches `standalone_flags`, not
                        // `subcommands` — "add it to that entry's
                        // `subcommands`" reads as "name this run as a verb",
                        // which is not what a flags-only shape is. Every
                        // other shape — a genuine unknown verb, or a
                        // flags-only run with nothing listable — keeps the
                        // sentence that has always been here.
                        match (verb, narrow) {
                            (None, Some(l)) => format!(
                                "to recognise this flags-only run, add `standalone_flags = [{}]` \
                                 to that entry{}",
                                l.flags.iter().map(|f| format!("{f:?}")).collect::<Vec<_>>().join(", "),
                                if l.needs_case_key {
                                    ", with `case_sensitive_flags` stated on the entry"
                                } else {
                                    ""
                                }
                            ),
                            _ => "to recognise that operation, add it to that entry's \
                                  `subcommands`"
                                .to_string(),
                        },
                    ),
                    ScopedMiss::Unlocatable => (
                        format!(
                            "recognises it only under {trees}, and that names no directory on \
                             this machine — so the entry applies nowhere, wherever this command \
                             runs"
                        ),
                        "to recognise it, spell that tree so it resolves ($PROJECT_ROOT or $WORKSPACE_ROOT needs a \
                          repository or workspace) in that entry's `only_under`"
                            .to_string(),
                    ),
                    ScopedMiss::Unproven(cause) => (
                        format!(
                            "covers a place this command might run in ({trees}), but vouch \
                             cannot prove it runs there ({cause}) — otherwise it would be \
                             recognised"
                        ),
                        "a wider `only_under` cannot help while the place is unknown: what \
                         recognises it is a command vouch can place"
                            .to_string(),
                    ),
                };
                remember(
                    &mut parts,
                    format!(
                        "your entry for `{bare}` {what}\n  \
                         {remedy} — do not write a second entry for `{bare}`: a scoped name on \
                         more than one entry refuses the whole file"
                    ),
                );
            }
            for it in &items {
                if let PlaceAnswer::Missed { cause } = &it.place {
                    remember(
                        &mut parts,
                        format!(
                            "a trust zone or one of your entries covers a place this command \
                             might run in, but vouch cannot prove it runs there ({cause}) — \
                             otherwise it would be recognised"
                        ),
                    );
                }
                if let PlaceAnswer::MissedEscaping { escaping } = &it.place {
                    remember(
                        &mut parts,
                        format!(
                            "a trust zone covers some of the directories this command could be \
                             running in, but not {escaping} — and a zone recognises a command \
                             only when it covers every one of them, so widening \
                             run.trust_all_under to include it would recognise this"
                        ),
                    );
                }
            }
            let divider_and_remedy = if !fresh.is_empty() {
                format!(
                    "---\n  \
                     to recognise one, use the vouch-trust skill — it proposes the narrowest \
                     entry, shows exactly what that entry would trust, writes it only on your \
                     accept (it drives `vouch trust`, whose usage `vouch trust` alone prints), \
                     and proves it fires\n  \
                     to stop checking for unknown programs entirely, set {settings} — that allows \
                     every program vouch has never heard of, not just this one"
                )
            } else {
                format!(
                    "---\n  \
                     to stop checking for unknown programs entirely, set {settings} — that allows \
                     every program vouch has never heard of, not just this one"
                )
            };
            parts.push(divider_and_remedy);
            worst = Some((a, parts.join("\n  ")));
        }
    }


    let verdict = match worst {
        Some((a, r)) if a != Action::Allow => act(a, r),
        _ => {
            let a = cfg.lang_default(lang);
            let reason = match a {
                // A place is what recognised this line, so the allow says
                // which rule and which tree. `record_from` copies an Allow's
                // reason into the journal exactly as it does an Ask's, so this
                // is what `vouch why` reads back — without it the operator
                // gets "allowed by vouch policy" for a decision their own zone
                // or their own entry made.
                //
                // [review] EVERY decider, not only the place: one line can be
                // half-recognised by a zone and half waved through by another
                // language's `unmodeled_command`, and naming only the zone
                // reads as one rule deciding what two rules decided.
                Action::Allow if !grants.is_empty() => {
                    grants.iter().chain(by_setting.iter()).cloned().collect::<Vec<_>>().join("\n  ")
                }
                Action::Allow => "allowed by vouch policy".to_string(),
                _ => format!(
                    "vouch stopped on: {lang} default\n  \
                     nothing in this command objected, and `lang.{lang}.default` is \"{}\"\n  \
                     to allow commands that raise no objection, set lang.{lang}.default = \"allow\"",
                    match a { Action::Ask => "ask", _ => "deny" }
                ),
            };
            act(a, reason)
        }
    };
    (verdict, fork.points().to_vec())
}

fn compute_command_accounting(
    scan_cmds: &[crate::shell::Cmd],
    owner_map: &[usize],
    all_langs: &[String],
    resolved_hits: &[(usize, crate::guards::Hit, Action, Option<String>)],
    unmodeled_items: &[UnmodeledItem],
    _kb: &crate::guards::Knowledge,
    cfg: &Config,
    outer_lang: &str,
) -> Vec<CommandEvaluation> {
    let mut evals = Vec::new();
    for (i, c) in scan_cmds.iter().enumerate() {
        let clang = occurrence_lang(all_langs, i, outer_lang);
        let head = crate::guards::base(&c.head);
        let summary = format!("{} {}", head, c.args.join(" "))
            .chars()
            .take(80)
            .collect::<String>();

        // 1. Did this command or any expanded child trip a guard?
        let hit = resolved_hits.iter().find(|(idx, _, _, _)| {
            owner_map.get(*idx).copied().unwrap_or(*idx) == i
        });
        if let Some((_, h, a, _)) = hit {
            let mut status = format!("{} on {} (guard", action_word(*a), h.guard);
            if let Some(r) = &h.resolved_target {
                status.push_str(&format!(", resolved: {r}"));
            } else if let Some(u) = &h.unresolvable_target {
                status.push_str(&format!(", {u}"));
            }
            status.push(')');
            evals.push(CommandEvaluation {
                head: head.to_string(),
                summary,
                status,
                action: *a,
            });
            continue;
        }

        // 2. Was it or any expanded child unmodeled?
        let unmod = unmodeled_items.iter().find(|it| {
            owner_map.get(it.occurrence).copied().unwrap_or(it.occurrence) == i
        });
        if let Some(_) = unmod {
            let (a, _) = construct_action_for(cfg, clang, "unmodeled_command");
            evals.push(CommandEvaluation {
                head: head.to_string(),
                summary,
                status: format!("{} on unmodeled_command", action_word(a)),
                action: a,
            });
            continue;
        }

        // 3. Otherwise, recognized and clean
        let prog = crate::guards::base_name(&c.head);
        evals.push(CommandEvaluation {
            head: head.to_string(),
            summary,
            status: format!("allow ({prog})"),
            action: Action::Allow,
        });
    }
    evals
}

/// One line's commands after wrapper expansion, in parallel vectors plus the
/// snippets. Parallel and not a vector of structs because that is how the
/// passes downstream read them: `cd_timeline` takes the slices, and every
/// per-command lookup is by the same index into each of them.
struct Expanded {
    cmds: Vec<crate::shell::Cmd>,
    /// Parallel to `cmds`: the parsed execution scope, the order used for
    /// attribution inside it, and whether that order came from the scanner
    /// for this exact occurrence rather than a synthesising wrapper.
    execution_sites: Vec<ExpandedExecutionSite>,
    /// Where each engine scope 1..N is anchored, after rebasing scanner
    /// scopes and each one-command wrapper expansion into this complete
    /// expanded line. Scope ids are `Vec` position plus one.
    scope_parents: Vec<ScopeParent>,
    /// Scanner scope id -> engine scope id for THIS scan's `scan_scopes`
    /// (index 0 is the top level, mapped to engine scope 0). Read wherever a
    /// scanner-recorded scope id (`cmd_scope`, `redirect_scope`) has to name
    /// an engine scope after expansion inserted its own scopes around them.
    scope_table: Vec<usize>,
    /// The language each expanded command is written in: the host `lang` for a
    /// top-level command or one unwrapped from the SAME syntax (`sudo`, `find
    /// -exec`), or the snippet's own language when the wrap crosses into a
    /// different scanner (`bash -c`, `powershell -Command`). A recognition or
    /// dir-change lookup that used `lang` here instead would be a HOST-language
    /// lookup on a snippet command (spec §2's exact hole).
    langs: Vec<String>,
    /// Whether vouch HOLDS the text of each command's standard input — see
    /// `guards::holds_input`. True only where a here-document the locator
    /// Parallel to `cmds`: how each occurrence's code was obtained —
    /// whether direct, from a located snippet, a consumed here-document,
    /// or unread standard input.
    provenance: Vec<crate::guards::SourceProvenance>,
    /// Whether each command's recorded arguments are a partial record because
    /// a wrapper above it appends more from a channel the line never names
    /// (`xargs`). Read by §1d4, which fails closed for every claim an
    /// appended token could change.
    args_from_input: Vec<bool>,
    /// Whether each command's recorded arguments are a faithful record of
    /// what the shell will pass (`Scan::args_complete`), carried across every
    /// wrapper boundary by the expansion walk rather than being read per
    /// top-level command and dropped. Folded with `args_from_input` above
    /// into the one boolean the standalone arm of recognition needs: a record
    /// is standalone-eligible when it is complete AND nothing off the line
    /// will append to it.
    args_complete: Vec<bool>,
    /// The wrapped snippets themselves — whole scripts vouch has no parser for
    /// at the outer level but can still scan for redirects and protected-path
    /// mentions (§1b in `decide_command_from`).
    snippets: Vec<SnippetSite>,
    /// The language whose wrapper-nesting cap was reached while expanding
    /// THIS line, if any — first hit across every top-level command wins,
    /// since vouch decides once per command (M2.55). `None` means every
    /// layer of every wrapper on this line was scanned.
    wrap_depth_exceeded: Option<String>,
    /// Every `(lang, error)` a wrapped snippet failed to parse with — a
    /// registry scanner exists for `lang`, but the text did not parse
    /// (channel 1). Folded as the `parse_failure` construct under the
    /// SNIPPET's own language, never the host's.
    parse_failures: Vec<(String, String)>,
    /// Every `(key, detail, lang_override)` construct the wrapper-expansion
    /// walk itself raised — distinct from `scan.constructs`/
    /// `snippet_constructs`, which come from scanning a command's or a
    /// snippet's own text. `wrap_unlocated` and the `evaluated_input` a wrap
    /// slot holding an unreadable value raises are attributed to the HOST
    /// language (`lang_override` is `None`): the walk that raises these
    /// operates on the outer text, not on one particular snippet.
    /// `unreadable_language` carries its own snippet's `wrap_lang` as `Some`
    /// instead, matching the `unreadable_language` the tool path already
    /// keys to the snippet's own language (M2.79/M2.73).
    constructs: Vec<(String, String, Option<String>)>,
    /// Parallel to `cmds`: the directory a WRAPPER's own run-dir flag sent
    /// this occurrence to, before its own flags are read.
    inherited_run_dir: Vec<Option<String>>,
    /// Parallel to `cmds`: which top-level command in `scan.commands` produced each occurrence.
    top_level_owner: Vec<usize>,
    /// Parallel to `cmds`: environment variable names assigned in the snippet
    /// or wrapper context that encloses this occurrence.
    assignments: Vec<Vec<String>>,
}

impl Expanded {
    #[allow(dead_code)]
    pub fn required_capabilities(&self, kb: &crate::guards::Knowledge) -> crate::capability::CapabilitySet {
        let mut caps = crate::capability::CapabilitySet::default();
        for (cmd, lang) in self.cmds.iter().zip(self.langs.iter()) {
            let cmd_caps = crate::capability::capabilities_for_cmd(kb, cmd, lang);
            caps.union(cmd_caps);
        }
        caps
    }
}

/// One wrapped snippet, and every position it can be judged at.
///
/// A struct rather than the five-then-six-element tuple this was: two of its
/// fields are `Option<usize>`-shaped and only position told them apart, which
/// is the same reason `Expanded` itself is a struct.
struct SnippetSite {
    lang: String,
    src: String,
    /// The WRAPPER command's own position. The fallback, and the right answer
    /// for a snippet that allocated no scope of its own — see the fold in
    /// `decide_command_from`.
    wrapper_order: crate::syntax::Order,
    wrapper_scope: Option<usize>,
    wrapper_chain: Option<crate::syntax::ChainPos>,
    /// Engine scope ids for this snippet's OWN scanner scopes, indexed the way
    /// the snippet's scan indexes them: 0 is its top level (the body scope the
    /// expansion allocated), `k` the scope allocated for its `scan_scopes[k-1]`.
    /// Empty when the snippet allocated none — it did not parse, or held no
    /// commands (M2.225).
    scopes: Vec<usize>,
    redirect_targets: Vec<String>,
    redirect_env: Vec<std::collections::HashMap<String, Option<String>>>,
    redirect_order: Vec<crate::syntax::Order>,
    redirect_scope: Vec<Option<usize>>,
    redirect_chain: Vec<Option<crate::syntax::ChainPos>>,
    constructs: Vec<String>,
    construct_details: Vec<(String, String)>,
    heredocs: Vec<crate::syntax::Heredoc>,
    commands: Vec<crate::syntax::Cmd>,
    inspected_script: Option<crate::guards::InspectedScriptProvenance>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExpandedExecutionSite {
    scope: usize,
    order: crate::syntax::Order,
    scanner_order: bool,
}

/// Where one engine scope is anchored — what its starting directory derives
/// from (design doc §3.2).
///
/// A wrapped snippet's scope hangs off the COMMAND that ran it: the snippet
/// starts wherever that command runs, run-dir flag included. A scanner scope
/// (a compound body, a pipeline member) hangs off a POSITION in its parent
/// scope: the construct's own order and chain there, whose composed base is
/// the body's starting directory, and whose `kind` says whether the body's
/// own movers can reach back into the parent.
#[derive(Debug, Clone, PartialEq)]
enum ScopeParent {
    /// Anchored at an expanded command index (a wrapped snippet).
    AtCommand(usize),
    /// Anchored at an order within a parent scope (a scanner scope).
    AtOrder {
        parent_scope: usize,
        order: crate::syntax::Order,
        chain: Option<crate::syntax::ChainPos>,
        kind: crate::syntax::ScopeKind,
        /// The §3.3 construct row, deciding how this scope's movers reach
        /// the parent and where its own start comes from.
        class: Option<crate::syntax::ScopeClass>,
    },
}

/// How a mover-tainted same-process body reaches its parent's timeline
/// (design §3.3): a loop's movers carry across iterations no anchor can
/// bound, so they poison from the anchor; every other tainted body
/// contributes its END as a candidate — certifiable through the anchor
/// chain when the construct always runs once reached (a brace group, an
/// if-condition), never certifiable when the body itself may not have run
/// (a branch body, a pipeline's last member, a pre-`&` list member).
#[derive(Debug, Clone, Copy, PartialEq)]
enum BodyTreatment {
    Poison,
    Candidate { certifiable: bool },
}

/// Wrapper expansion, one top-level command at a time: for each
/// `scan.commands[i]`, expand wrappers, rebase child scope ids and parent
/// indices, then retain either the parsed child's local order or the outer
/// occurrence's order for attribution. The `scanner_order` bit keeps inherited
/// positions from becoming effect events. Expanding the whole list and then
/// indexing `scan.order` by result position would read a neighbour's answer.
fn collect_expanded(
    kb: &crate::guards::Knowledge,
    scan: &crate::syntax::Scan,
    lang: &str,
    caps: &dyn Fn(&str) -> u8,
    fork: &mut crate::guards::ForkCursor,
    cwd: Option<&str>,
    max_script_bytes: Option<usize>,
) -> Expanded {
    let mut out = Expanded {
        cmds: Vec::new(),
        execution_sites: Vec::new(),
        scope_parents: Vec::new(),
        langs: Vec::new(),
        provenance: Vec::new(),
        args_from_input: Vec::new(),
        args_complete: Vec::new(),
        snippets: Vec::new(),
        wrap_depth_exceeded: None,
        parse_failures: Vec::new(),
        constructs: Vec::new(),
        inherited_run_dir: Vec::new(),
        scope_table: vec![0],
        top_level_owner: Vec::new(),
        assignments: Vec::new(),
    };
    // Scanner scopes first, parent-before-child (the walk allocates them in
    // that order), so every engine scope a wrapper expansion adds below sits
    // after them and a scanner scope's parent is already in the table when
    // its own entry is built.
    for ss in &scan.scan_scopes {
        let engine_scope = out.scope_parents.len() + 1;
        out.scope_parents.push(ScopeParent::AtOrder {
            parent_scope: out.scope_table.get(ss.parent).copied().unwrap_or(0),
            order: ss.anchor_order.clone(),
            chain: ss.anchor_chain,
            kind: ss.kind,
            class: ss.class,
        });
        out.scope_table.push(engine_scope);
    }
    for (i, c) in scan.commands.iter().enumerate() {
        // The engine scope this command's scanner scope maps to. An absent
        // or unknown channel entry is NOT scope 0 — 0 is a real scope, not a
        // fail-closed default — so it reads as "unplaceable": the command
        // lands in scope 0 with an `Unordered` order, which is exactly what
        // every consumer already treats as an unprovable position.
        let (outer_scope, order) = match scan.cmd_scope.get(i).copied().flatten() {
            Some(ss) => match out.scope_table.get(ss).copied() {
                Some(engine_scope) => (
                    engine_scope,
                    scan.order
                        .get(i)
                        .cloned()
                        .unwrap_or(crate::syntax::Order::Unordered),
                ),
                None => (0, crate::syntax::Order::Unordered),
            },
            None => (0, crate::syntax::Order::Unordered),
        };
        // `expand_wrappers_with_sources` is called with a ONE-command slice
        // (`std::slice::from_ref(c)`), so any heredoc attached to `c` has to
        // have its `cmd_index` remapped from its position in the FULL
        // `scan.commands` (`i`) to 0 — the only position that slice has.
        // `InputSource::Heredoc` names a record by its own stable identity
        // (`HeredocId`), not by a position in whichever list holds it, so
        // filtering `scan.heredocs` down to this command's own records needs
        // no matching re-basing pass to keep the reference in sync — the id
        // read from `scan.input_source` below is passed through unchanged
        // and still finds its record in the filtered slice (M2.127).
        let heredocs: Vec<crate::syntax::Heredoc> = scan
            .heredocs
            .iter()
            .filter(|h| h.cmd_index == i)
            .map(|h| crate::syntax::Heredoc { cmd_index: 0, ..h.clone() })
            .collect();
        let source = scan
            .input_source
            .get(i)
            .cloned()
            .unwrap_or(crate::syntax::InputSource::Unknown);
        let args_complete = scan.args_complete.get(i).copied().unwrap_or(false);
        let top_assigns: Vec<String> = scan.assignments.iter().map(|(n, _)| n.clone()).collect();
        // ONE cursor across every top-level command on the line, so a fork
        // is numbered by its position in the whole line's walk. Numbering per
        // command would make the same choice vector select different readings
        // depending on which command it reached first.
        let ex = crate::guards::expand_wrappers_forking_with_context(
            kb,
            std::slice::from_ref(c),
            &heredocs,
            std::slice::from_ref(&source),
            std::slice::from_ref(&args_complete),
            &top_assigns,
            lang,
            caps,
            fork,
            cwd,
            max_script_bytes,
        );
        let command_offset = out.cmds.len();
        let scope_offset = out.scope_parents.len();
        // The expansion walk numbers its own scopes from 1, relative to this
        // one command's expansion, and says of each what it hangs off. A
        // snippet's body hangs off the command that ran it; a scope INSIDE
        // that body hangs off a position in another expansion scope, and its
        // `parent` rebases past everything already allocated exactly as
        // `site.scope` does below. A `parent` of 0 would name the caller's own
        // scope, which the walk never produces for a snippet scope — every one
        // of them is anchored at or under a body it allocated first — so the
        // arm is written to be correct rather than to be reachable.
        for parent in ex.scope_parents {
            out.scope_parents.push(match parent {
                crate::guards::WrapScope::AtCommand(idx) => {
                    ScopeParent::AtCommand(command_offset + idx)
                }
                crate::guards::WrapScope::AtOrder { parent, order, chain, kind, class } => {
                    ScopeParent::AtOrder {
                        parent_scope: if parent == 0 { outer_scope } else { scope_offset + parent },
                        order,
                        chain,
                        kind,
                        class,
                    }
                }
            });
        }
        for (j, occ) in ex.occurrences.into_iter().enumerate() {
            // The expansion walk's own scope ids are relative to this one
            // command's expansion: its 0 is "wherever the wrapper command
            // itself sits" — the command's scanner scope, mapped above — and
            // its children rebase past every engine scope already allocated.
            let scope = if occ.execution_site.scope == 0 {
                outer_scope
            } else {
                scope_offset + occ.execution_site.scope
            };
            let effective_order = occ
                .execution_site
                .local_order
                .unwrap_or_else(|| order.clone());
            out.cmds.push(occ.cmd);
            out.execution_sites.push(ExpandedExecutionSite {
                scope,
                order: effective_order,
                scanner_order: occ.execution_site.scanner_order || j == 0,
            });
            out.langs.push(occ.lang);
            out.provenance.push(occ.provenance);
            out.inherited_run_dir.push(occ.inherited_run_dir);
            out.args_from_input.push(occ.args_from_input);
            out.args_complete.push(occ.args_complete);
            out.top_level_owner.push(i);
            out.assignments.push(occ.assignments);
        }
        // The wrapper command `c` (index `i`) is the fallback owner for a
        // snippet with no scope of its own — carry ITS `cmd_scope` entry and
        // ITS chain membership alongside its order, so that fold can extend
        // `redirect_scope` and `redirect_chain` in step with
        // `redirect_order`/`redirect_targets` instead of leaving them short
        // (review finding IMPORTANT 2 for the scope channel; the chain
        // channel repeated it, since a channel added later inherits every
        // fold the older ones already had).
        let wrapper_scope = scan.cmd_scope.get(i).copied().flatten();
        let wrapper_chain = c.chain;
        for src in ex.srcs {
            // Each snippet's own scope numbering, rebased into this line the
            // same way `site.scope` was: an expansion-local id counts past
            // every engine scope allocated before this command's expansion.
            // Ids here start at 1 by construction, so no zero arm exists to
            // be silently wrong.
            let scopes = src.scope_table.iter().map(|k| scope_offset + k).collect();
            out.snippets.push(SnippetSite {
                lang: src.lang,
                src: src.src,
                wrapper_order: order.clone(),
                wrapper_scope,
                wrapper_chain,
                scopes,
                redirect_targets: src.redirect_targets,
                redirect_env: src.redirect_env,
                redirect_order: src.redirect_order,
                redirect_scope: src.redirect_scope,
                redirect_chain: src.redirect_chain,
                constructs: src.constructs,
                construct_details: src.construct_details,
                heredocs: src.heredocs,
                commands: src.commands,
                inspected_script: src.inspected_script.map(|mut p| {
                    p.runner_occurrence += command_offset;
                    p
                }),
            });
        }
        out.parse_failures.extend(ex.parse_failures);
        out.constructs.extend(ex.constructs);
        // First hit wins across the whole line (§ struct doc) — a later
        // top-level command reaching its own cap says nothing new once one
        // command already has.
        if out.wrap_depth_exceeded.is_none() {
            out.wrap_depth_exceeded = ex.wrap_depth_exceeded;
        }
    }
    out
}

/// Diagnostic for measurements (spec 2026-08-06 §Measurement plan): how many
/// command positions in this line have an Unknown run place — a directory
/// change the walk cannot order or resolve, or a position where several
/// candidate directories survive (which this scalar boundary classifies
/// Unknown rather than averaging over — design 2026-08-30 §4.3). Structural:
/// no cwd is supplied, so a bare relative line counts 0 (NoDirectory, not
/// Unknown). A genuinely unplaceable change still marks its whole scope, but
/// the or-fallback and body shapes now resolve positionally, so
/// `cd a || cd b; echo x` counts 1 — the echo, whose candidates are plural.
pub fn count_unknown_run_place_commands(lang: &str, src: &str) -> usize {
    let scanner = match crate::syntax::scanner_for(lang) {
        Some(s) => s,
        None => return 0,
    };
    let scan = match scanner.scan(src) {
        Ok(s) => s,
        Err(_) => return 0,
    };
    let kb = crate::guards::in_effect();
    // `snippets` and the depth-cap report go unread here: the diagnostic
    // counts run places over whatever got scanned, using the built-in
    // default depth (this path has no `Config` to read an operator's
    // `wrap_depth` from) — same as `expand_wrappers`'s convenience form.
    let Expanded {
        cmds: all_cmds,
        execution_sites,
        scope_parents,
        langs: all_langs,
        inherited_run_dir,
        ..
    } = collect_expanded(
        kb,
        &scan,
        lang,
        &|_| 4,
        &mut crate::guards::ForkCursor::new(&[]),
        None,
        None,
    );
    // Mirror the engine's resolve enough to be honest: same-command literal
    // assignments resolve (scan.assignments), env lookups stay out — an env
    // dependence would make a "structural" count machine-dependent. A
    // poisoned (`None`) last write stays unresolved here exactly as it does
    // in the real resolver — this closure never consulted the environment as
    // a fallback in the first place, so the two converge on the same answer.
    let assigned: std::collections::HashMap<String, Option<String>> =
        scan.assignments.iter().cloned().collect();
    let resolve = |_c: &crate::shell::Cmd, raw: &str| -> String {
        let mut t = crate::paths::unquote(raw).to_string();
        for _ in 0..4 {
            let next = crate::paths::expand_env_with(&t, &|n| assigned.get(n).cloned().flatten());
            if next == t {
                break;
            }
            t = next;
        }
        crate::paths::unquote(&t).to_string()
    };
    let start = CdState::NoDirectory;
    let timeline = scoped_cd_timelines(
        kb,
        &all_cmds,
        &execution_sites,
        &scope_parents,
        &all_langs,
        &inherited_run_dir,
        &resolve,
        None,
        is_cdpath_bound(&assigned),
        &start,
    );
    (0..all_cmds.len())
        .filter(|i| matches!(timeline.base_at(*i, &all_cmds), CdState::Unknown(_)))
        .count()
}

/// Path-free aggregates for the on-demand program-location census.
///
/// This is deliberately the narrow public surface instead of returning the
/// underlying `ProgramLocation`: a measurement caller can print these counts,
/// but cannot accidentally print a command head, cwd, canonical executable,
/// environment value, or wrapper payload from the engine's retained answer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProgramLocationMeasurement {
    pub rows_total: usize,
    pub rows_scanned: usize,
    pub eligible_path_spelled_occurrences: usize,
    pub proven_existing_files: usize,
    pub matching_both_clauses: usize,
    pub unproven_unresolved_head: usize,
    pub unproven_unknown_run_place: usize,
    pub unproven_no_run_directory: usize,
    pub unproven_missing_file: usize,
    pub unproven_not_regular_file: usize,
    pub unproven_canonicalization_failed: usize,
    pub unresolved_residual: usize,
}

impl ProgramLocationMeasurement {
    /// Fold one row into a corpus total without exposing its source material.
    pub fn add(&mut self, other: Self) {
        self.rows_total += other.rows_total;
        self.rows_scanned += other.rows_scanned;
        self.eligible_path_spelled_occurrences += other.eligible_path_spelled_occurrences;
        self.proven_existing_files += other.proven_existing_files;
        self.matching_both_clauses += other.matching_both_clauses;
        self.unproven_unresolved_head += other.unproven_unresolved_head;
        self.unproven_unknown_run_place += other.unproven_unknown_run_place;
        self.unproven_no_run_directory += other.unproven_no_run_directory;
        self.unproven_missing_file += other.unproven_missing_file;
        self.unproven_not_regular_file += other.unproven_not_regular_file;
        self.unproven_canonicalization_failed += other.unproven_canonicalization_failed;
        self.unresolved_residual += other.unresolved_residual;
    }
}

/// Classify every expanded shell-program occurrence through the real
/// program-location resolver and retained trust-rule answer, returning only
/// counts safe for a transcript.
///
/// `unresolved_residual` counts a source row the scanner could not read plus
/// wrapper parse/depth/ambiguity events whose missing occurrence population
/// cannot honestly be inferred. It is not guessed from source text.
pub fn measure_program_locations(
    cfg: &Config,
    lang: &str,
    src: &str,
    home: &str,
    project_root: Option<&str>,
    cwd: Option<&str>,
) -> ProgramLocationMeasurement {
    let mut measured = ProgramLocationMeasurement {
        rows_total: 1,
        ..Default::default()
    };
    let Some(scanner) = crate::syntax::scanner_for(lang) else {
        measured.unresolved_residual = 1;
        return measured;
    };
    let mut scan = match scanner.scan(src) {
        Ok(scan) => scan,
        Err(_) => {
            measured.unresolved_residual = 1;
            return measured;
        }
    };
    measured.rows_scanned = 1;

    // This is the decision resolver from `judge_once`: last same-line write
    // wins, poisoned writes do not fall through, absent names may use the
    // judging process's environment, and expansion is bounded to four passes.
    let assigned = assignments_in_effect(&scan.assignments);
    let resolve = |c: &crate::shell::Cmd, raw: &str| resolve_with_assignments(raw, &c.env_assigns, cwd);
    for command in &mut scan.commands {
        command.head = resolve(command, &command.head);
    }

    let kb = crate::guards::in_effect();
    let caps = |language: &str| cfg.lang(language).and_then(|c| c.wrap_depth).unwrap_or(4);
    let mut fork = crate::guards::ForkCursor::new(&[]);
    let Expanded {
        cmds,
        execution_sites,
        scope_parents,
        langs,
        inherited_run_dir,
        parse_failures,
        wrap_depth_exceeded,
        ..
    } = collect_expanded(
        kb,
        &scan,
        lang,
        &caps,
        &mut fork,
        cwd,
        Some(cfg.max_script_bytes(lang)),
    );
    measured.unresolved_residual += parse_failures.len();
    measured.unresolved_residual += usize::from(wrap_depth_exceeded.is_some());
    measured.unresolved_residual += fork
        .points()
        .iter()
        .filter(|point| point.factor > 1)
        .count();

    let start = start_state(cwd);
    let timeline = scoped_cd_timelines(
        kb,
        &cmds,
        &execution_sites,
        &scope_parents,
        &langs,
        &inherited_run_dir,
        &resolve,
        Some(home),
        is_cdpath_bound(&assigned),
        &start,
    );
    let trust = ProgramTrustRules::of(cfg, home, project_root);

    for (index, command) in cmds.iter().enumerate() {
        if command.head.is_empty() {
            continue;
        }
        let occurrence_lang = langs.get(index).map(String::as_str).unwrap_or(lang);
        if !matches!(occurrence_lang, "bash" | "powershell") {
            continue;
        }
        let base = timeline.base_at(index, &cmds);
        let (state, _) = run_dir_place(
            kb,
            command,
            occurrence_lang,
            &base,
            inherited_at(&inherited_run_dir, index),
            &|raw| resolve(command, raw),
        );
        let location = program_location_from_state(&command.head, &state, home);
        match &location {
            ProgramLocation::NotPathSpelled { .. } => continue,
            ProgramLocation::Unproven { cause, .. } => {
                measured.eligible_path_spelled_occurrences += 1;
                match cause {
                    ProgramLocationCause::UnresolvedHead => {
                        measured.unproven_unresolved_head += 1
                    }
                    ProgramLocationCause::UnknownRunPlace(_) => {
                        measured.unproven_unknown_run_place += 1
                    }
                    ProgramLocationCause::NoRunDirectory => {
                        measured.unproven_no_run_directory += 1
                    }
                    ProgramLocationCause::MissingFile => measured.unproven_missing_file += 1,
                    ProgramLocationCause::NotRegularFile => {
                        measured.unproven_not_regular_file += 1
                    }
                    ProgramLocationCause::CanonicalizationFailed => {
                        measured.unproven_canonicalization_failed += 1
                    }
                }
            }
            ProgramLocation::Proven { .. } => {
                measured.eligible_path_spelled_occurrences += 1;
                measured.proven_existing_files += 1;
                if matches!(trust.answer(&location), ProgramTrustAnswer::Matched { .. }) {
                    measured.matching_both_clauses += 1;
                }
            }
        }
    }
    measured
}

// --- where a command runs ---------------------------------------------------
//
// A command line is a sequence, and a write lands in whatever directory is in
// effect AT THAT POINT in it. Collecting every `cd` in the line into one base
// answered `echo x > f.txt && cd elsewhere` with the directory the line ENDS
// in, which is not where `f.txt` was written.

/// The plain-language cause a prompt gives when a directory change cannot be
/// placed in the sequence. Its position has to be provable, not merely
/// present: something that may not run, may run concurrently, or may run in a
/// child process leaves every later write unresolvable.
pub const UNPLACEABLE_CD: &str =
    "a directory change vouch cannot order (a mover with no provable position)";

/// The defensive arms' own cause (spec §5's last bucket): an internal
/// record — a site, a timeline, a start — was missing where one belongs.
/// Fail-closed, and named apart from the mover case so neither hides the
/// other.
pub const LOOKUP_GAP_CD: &str =
    "a directory state vouch could not look up (an internal record was missing)";

/// The stack kinds' own cause (spec §5): a bare swap or a rotate names a
/// SLOT in the directory stack, never a path this command line states.
pub const STACK_CD: &str =
    "a directory stack this command line cannot see (a bare swap or rotate names a stack slot, not a path)";

/// A destination that is on the line but not readable: an unresolved token,
/// zero or several candidate operands, an unstated-destination program, or
/// an undeclared option that may consume the next token (spec §5).
pub const UNREAD_DEST_CD: &str = "a directory-change destination vouch cannot read";

/// Iteration carry (spec §5): a loop whose condition or body moves the
/// shell does it again every pass, so no anchor bounds where later
/// positions run.
pub const LOOP_CD: &str =
    "a loop that changes directory (its condition or body moves the shell, and iteration carry has no bound)";

/// The M2.37 half (spec §5): nothing is wrong with any directory change —
/// this command's OWN position in the line is what vouch cannot place.
pub const UNPLACED_POS_CD: &str =
    "a position vouch cannot place in the line's order (a function body that may run at any later point, an or-branch tail it cannot pin, or a record with no position)";

/// The cause when a position's candidate-base set outgrew the bound
/// (design §4.1): a line with that many surviving directory branches is
/// judged exactly where it was before candidate bases existed — as
/// unresolvable.
pub const TOO_MANY_BASES: &str = "more possible directories than vouch tracks";

/// The cause a consumer that needs ONE directory gives when the position
/// has several possible ones — the Task 4 boundary shim's collapse; the
/// set-aware merges (design §4.3) replace it consumer by consumer.
const PLURAL_BASES: &str = "more than one possible directory for this position";

/// The cause when the caller supplied no working directory at all and the
/// destination is the run directory itself, so there is no path to fall back
/// on. The hook always supplies one; `decide_command_in` does not.
const NO_CWD: &str = "vouch was given no working directory to resolve against";

/// Why a drive-relative destination could not be placed: it names the current
/// directory ON a named drive, and vouch either does not know where the line
/// stands or knows it stands on a different drive. The drive ROOT is the one
/// answer it is definitely not (M2.131.2).
const DRIVE_RELATIVE: &str =
    "this names a directory on another drive, and vouch cannot tell which one that shell is in";

/// The directory a command at some position in the sequence runs in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CdState {
    /// Not normalised — `normalize` runs once, on the joined path, exactly
    /// where it always did.
    Known(String),
    /// vouch cannot say. Carries the cause, in the words the prompt uses.
    Unknown(String),
    /// Nothing made this unknowable: the command changes no directory and the
    /// caller gave no working directory. A relative path is then judged as
    /// written, which is what vouch did before working directories were
    /// plumbed through.
    NoDirectory,
}

impl CdState {
    pub fn known_dir(&self) -> Option<&str> {
        match self {
            CdState::Known(d) => Some(d.as_str()),
            _ => None,
        }
    }
}

/// Why a path-spelled command head could not become filesystem evidence for
/// a program-location recognition grant. The head itself stays on
/// `ProgramLocation::Unproven`; these variants classify the cause without
/// copying local paths into measurements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgramLocationCause {
    /// A variable, command substitution, or glob survived head resolution.
    UnresolvedHead,
    /// The head is relative and the command's run place is genuinely unknown.
    UnknownRunPlace(String),
    /// The head is relative and the caller supplied no run directory.
    NoRunDirectory,
    /// The complete resolved file does not exist.
    MissingFile,
    /// The complete resolved path exists but is not a regular file.
    NotRegularFile,
    /// The operating system refused complete-path canonicalization.
    CanonicalizationFailed,
}

/// Existing-only filesystem evidence for one command occurrence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgramLocation {
    /// A bare program name. Location rules never guess PATH, aliases,
    /// functions, builtins, or a shell command cache.
    NotPathSpelled { written_head: String },
    /// A path was written, but one fact needed to prove its file is missing.
    Unproven { written_head: String, cause: ProgramLocationCause },
    /// The complete path exists as a regular file and was canonicalized.
    Proven { written_head: String, canonical_file: String, logical_name: String },
}

/// Why a program-location rule was relevant but could not recognise this
/// occurrence. A name-only miss retains the exact location evidence; a
/// location-only miss retains the conventions it failed to satisfy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgramTrustMiss {
    NameMatched {
        entry: usize,
        name_pattern: String,
        under: Vec<ProgramTrustUnder>,
        location: ProgramLocation,
    },
    LocationMatched {
        entry: usize,
        under: String,
        logical_name: String,
        name_patterns: Vec<String>,
    },
}

/// One written location clause and whether it could be canonicalized for this
/// decision. The error is path-free; diagnostics report the config spelling,
/// never a discovered directory listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramTrustUnder {
    pub written: String,
    pub error: Option<crate::paths::ExistingPathError>,
}

/// The single answer used by recognition and, later, its explanation. A
/// caller never re-walks configuration to reconstruct why a grant happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgramTrustAnswer {
    NoRelevantRule,
    Matched {
        entry: usize,
        under: String,
        name_pattern: String,
        canonical_file: String,
    },
    Missed(ProgramTrustMiss),
}

#[derive(Debug, Clone)]
struct PreparedProgramTrustRule {
    entry: usize,
    under: Vec<(String, Result<crate::paths::CanonicalPattern, crate::paths::ExistingPathError>)>,
    name_patterns: Vec<String>,
}

/// Program-location configuration expanded and canonicalized once for one
/// decision. Missing build trees stay as typed inert entries for doctor and
/// prompt wording; they never broaden into a match.
#[derive(Debug, Clone)]
struct ProgramTrustRules {
    rules: Vec<PreparedProgramTrustRule>,
}

impl ProgramTrustRules {
    fn of(cfg: &Config, home: &str, project_root: Option<&str>) -> Self {
        let rules = cfg
            .run
            .trust_program
            .iter()
            .enumerate()
            .map(|(index, rule)| PreparedProgramTrustRule {
                entry: index + 1,
                under: rule
                    .under
                    .iter()
                    .map(|written| {
                        (
                            written.clone(),
                            crate::paths::canonical_existing_pattern_root(
                                written,
                                home,
                                project_root,
                            ),
                        )
                    })
                    .collect(),
                name_patterns: rule.name_patterns.clone(),
            })
            .collect();
        Self { rules }
    }

    fn answer(&self, location: &ProgramLocation) -> ProgramTrustAnswer {
        let apparent_name = match location {
            ProgramLocation::NotPathSpelled { written_head } => {
                Some(logical_program_name(written_head))
            }
            ProgramLocation::Unproven { written_head, .. } => {
                Some(logical_program_name(written_head))
            }
            ProgramLocation::Proven { logical_name, .. } => Some(logical_name.clone()),
        };
        let mut first_name_miss = None;
        let mut first_location_miss = None;

        for rule in &self.rules {
            let name_match = apparent_name.as_ref().and_then(|name| {
                rule.name_patterns
                    .iter()
                    .find(|pattern| crate::config::program_name_pattern_matches(pattern, name))
            });
            let location_match = match location {
                ProgramLocation::Proven { canonical_file, .. } => rule.under.iter().find(
                    |(_, resolved)| {
                        matches!(resolved, Ok(pattern) if pattern.matches(canonical_file))
                    },
                ),
                ProgramLocation::NotPathSpelled { .. } | ProgramLocation::Unproven { .. } => None,
            };

            if let (Some(name_pattern), Some((under, _))) = (name_match, location_match) {
                let canonical_file = match location {
                    ProgramLocation::Proven { canonical_file, .. } => canonical_file.clone(),
                    _ => unreachable!("a location match requires proven file evidence"),
                };
                return ProgramTrustAnswer::Matched {
                    entry: rule.entry,
                    under: under.clone(),
                    name_pattern: name_pattern.clone(),
                    canonical_file,
                };
            }

            if first_name_miss.is_none() {
                if let Some(name_pattern) = name_match {
                    first_name_miss = Some(ProgramTrustMiss::NameMatched {
                        entry: rule.entry,
                        name_pattern: name_pattern.clone(),
                        under: rule
                            .under
                            .iter()
                            .map(|(written, resolved)| ProgramTrustUnder {
                                written: written.clone(),
                                error: resolved.as_ref().err().copied(),
                            })
                            .collect(),
                        location: location.clone(),
                    });
                }
            }
            if first_location_miss.is_none() {
                if let Some((under, _)) = location_match {
                    let logical_name = match location {
                        ProgramLocation::Proven { logical_name, .. } => logical_name.clone(),
                        _ => unreachable!("a location match requires proven file evidence"),
                    };
                    first_location_miss = Some(ProgramTrustMiss::LocationMatched {
                        entry: rule.entry,
                        under: under.clone(),
                        logical_name,
                        name_patterns: rule.name_patterns.clone(),
                    });
                }
            }
        }

        first_name_miss
            .or(first_location_miss)
            .map(ProgramTrustAnswer::Missed)
            .unwrap_or(ProgramTrustAnswer::NoRelevantRule)
    }
}

fn program_location_cause_words(cause: &ProgramLocationCause) -> String {
    match cause {
        ProgramLocationCause::UnresolvedHead => {
            "the written program path still contains a variable, substitution, or glob"
                .to_string()
        }
        ProgramLocationCause::UnknownRunPlace(cause) => format!(
            "the path is relative and vouch cannot prove its run directory ({cause})"
        ),
        ProgramLocationCause::NoRunDirectory => {
            "the path is relative and the caller supplied no run directory".to_string()
        }
        ProgramLocationCause::MissingFile => {
            "the complete program path does not exist as a file now".to_string()
        }
        ProgramLocationCause::NotRegularFile => {
            "the complete program path is not a regular file".to_string()
        }
        ProgramLocationCause::CanonicalizationFailed => {
            "the operating system could not canonicalize the complete program path".to_string()
        }
    }
}

/// Format only the answer recognition already computed. No path resolution,
/// config walk, or name match is permitted here: explanation must not invent
/// a second answer after the verdict has been chosen.
fn program_trust_miss_reason(answer: &ProgramTrustAnswer) -> Option<String> {
    let ProgramTrustAnswer::Missed(miss) = answer else {
        return None;
    };
    Some(match miss {
        ProgramTrustMiss::NameMatched { entry, name_pattern, under, location } => {
            let unavailable = under
                .iter()
                .filter_map(|clause| clause.error.map(|error| (&clause.written, error)))
                .map(|(written, error)| {
                    let why = error.current_state_words();
                    format!("`under` = {written:?} {why} and is inert now")
                })
                .collect::<Vec<_>>();
            let location_words = if !unavailable.is_empty() {
                unavailable.join("; ")
            } else {
                match location {
                    ProgramLocation::NotPathSpelled { .. } => {
                        "the command head is bare; vouch never searches PATH, aliases, functions, \
                         builtins, or a shell command cache for an `under` grant"
                            .to_string()
                    }
                    ProgramLocation::Unproven { cause, .. } => format!(
                        "its `under` clause cannot prove the program file because {}",
                        program_location_cause_words(cause)
                    ),
                    ProgramLocation::Proven { canonical_file, .. } => format!(
                        "the canonical program file {canonical_file} is outside every written \
                         `under` location"
                    ),
                }
            };
            format!(
                "[[run.trust_program]] #{entry} is relevant because `name_patterns` matched \
                 {name_pattern:?}, but {location_words}\n  \
                 to change this recognition convention, correct that entry's `under` paths or \
                 remove {name_pattern:?} from its `name_patterns`"
            )
        }
        ProgramTrustMiss::LocationMatched {
            entry,
            under,
            logical_name,
            name_patterns,
        } => format!(
            "[[run.trust_program]] #{entry} is relevant because `under` matched {under:?}, but \
             the logical program name {logical_name:?} matches none of its `name_patterns` = \
             {name_patterns:?}\n  \
             to recognise this generated family, add its deliberate convention to that entry's \
             `name_patterns`; do not create a one-off knowledge entry"
        ),
    })
}

/// Whether the shell head itself states a path. A separator is the boundary:
/// bare names remain shell-resolution questions and are never looked up.
pub fn program_head_is_path_spelled(head: &str) -> bool {
    head.contains('/') || head.contains('\\')
}

/// A Windows root-relative spelling (`\tool` or `/tool`) omits the drive.
/// UNC paths and MSYS drive mirrors are complete locations and are excluded.
pub fn program_head_has_unspecified_windows_drive(head: &str) -> bool {
    let head = head.replace('\\', "/");
    if !head.starts_with('/') || head.starts_with("//") {
        return false;
    }
    let bytes = head.as_bytes();
    !(bytes.len() >= 3 && bytes[1].is_ascii_alphabetic() && bytes[2] == b'/')
}

/// The logical filename a program-location convention matches, re-exported
/// with the rest of the public resolver surface.
pub use crate::paths::logical_program_name;

fn program_location_from_state(head: &str, state: &CdState, home: &str) -> ProgramLocation {
    if !program_head_is_path_spelled(head) {
        return ProgramLocation::NotPathSpelled { written_head: head.to_string() };
    }
    if head.contains(['$', '%', '`', '*', '?', '[']) {
        return ProgramLocation::Unproven {
            written_head: head.to_string(),
            cause: ProgramLocationCause::UnresolvedHead,
        };
    }

    if head.starts_with('~')
        && !matches!(head, "~")
        && !head.starts_with("~/")
        && !head.starts_with("~\\")
    {
        return ProgramLocation::Unproven {
            written_head: head.to_string(),
            cause: ProgramLocationCause::UnresolvedHead,
        };
    }

    // On Windows a single-root spelling inherits a drive from shell state.
    // Rust canonicalization would instead inherit the vouch process's drive,
    // which can prove a different file. Refuse rather than guess. `/C/...`
    // MSYS mirrors and `//server/share` UNC paths carry their own root.
    if cfg!(windows) && program_head_has_unspecified_windows_drive(head) {
        return ProgramLocation::Unproven {
            written_head: head.to_string(),
            cause: ProgramLocationCause::CanonicalizationFailed,
        };
    }

    // Preserve relative `.` and `..` segments until AFTER the occurrence's
    // run directory is prepended. Normalizing first can silently bind a head
    // to a different in-tree file than the shell will execute.
    let relative = is_relative(head) || drive_relative(head).is_some();
    let complete = if relative {
        match state {
            CdState::Known(_) => match place(head, state) {
                Placed::At(path) => crate::paths::normalize(&path, home),
                Placed::Nowhere(cause) => {
                    return ProgramLocation::Unproven {
                        written_head: head.to_string(),
                        cause: ProgramLocationCause::UnknownRunPlace(cause),
                    };
                }
            },
            CdState::Unknown(cause) => {
                return ProgramLocation::Unproven {
                    written_head: head.to_string(),
                    cause: ProgramLocationCause::UnknownRunPlace(cause.clone()),
                };
            }
            CdState::NoDirectory => {
                return ProgramLocation::Unproven {
                    written_head: head.to_string(),
                    cause: ProgramLocationCause::NoRunDirectory,
                };
            }
        }
    } else {
        crate::paths::normalize(head, home)
    };

    match crate::paths::canonical_existing_file(&complete) {
        Ok(canonical_file) => ProgramLocation::Proven {
            written_head: head.to_string(),
            logical_name: logical_program_name(&canonical_file),
            canonical_file,
        },
        Err(crate::paths::ExistingPathError::Missing) => ProgramLocation::Unproven {
            written_head: head.to_string(),
            cause: ProgramLocationCause::MissingFile,
        },
        Err(crate::paths::ExistingPathError::NotRegularFile)
        | Err(crate::paths::ExistingPathError::NotDirectory) => ProgramLocation::Unproven {
            written_head: head.to_string(),
            cause: ProgramLocationCause::NotRegularFile,
        },
        Err(crate::paths::ExistingPathError::CannotExpandPattern)
        | Err(crate::paths::ExistingPathError::CannotCanonicalize) => {
            ProgramLocation::Unproven {
                written_head: head.to_string(),
                cause: ProgramLocationCause::CanonicalizationFailed,
            }
        }
    }
}

/// Public existing-only probe for tests and counts-only measurements. A
/// relative head needs `run_dir`; an absolute path does not.
pub fn resolve_program_location(head: &str, run_dir: Option<&str>, home: &str) -> ProgramLocation {
    let state = run_dir
        .filter(|d| !d.is_empty())
        .map(|d| CdState::Known(d.to_string()))
        .unwrap_or(CdState::NoDirectory);
    program_location_from_state(head, &state, home)
}

/// What a PLACE RULE is allowed to know about where one command runs.
///
/// Two answers, not three. `CdState` has to keep `Unknown` and `NoDirectory`
/// apart because they produce different WORDS (`unproven_cause`, below); a
/// place rule may conclude exactly the same thing from both, and collapsing
/// them here is what stops the uncertainty rule being re-derived at every
/// call site: **a place condition that GRANTS applies only when vouch can
/// prove the command runs inside the tree; a place condition that RESTRICTS
/// applies unless vouch can prove it runs outside it** (spec 2026-08-06 §The
/// one rule for uncertainty). Doubt narrows, never widens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// vouch can name the directory this command runs in, normalised.
    Proven(String),
    /// Nothing places it: a directory change vouch cannot order, an
    /// unresolvable destination, or no working directory at all.
    Unproven,
}

/// What the PLACE had to say about one unrecognised occurrence — part of what
/// makes an item in the unknown-program prompt distinct, because the same name
/// at two places is two different things to say (spec §Recognition point 2).
#[derive(Debug, Clone, PartialEq, Eq)]
enum PlaceAnswer {
    /// The place changes nothing about this prompt.
    Plain,
    /// A place-scoped entry for this very name exists and did not reach this
    /// command. `trees` is that entry's `only_under` as written; `why` is
    /// which of the four ways it missed.
    Scoped { trees: String, why: ScopedMiss },
    /// No entry names this program, the place could not be proven, and a trust
    /// zone covers somewhere it might be standing.
    Missed { cause: String },
    /// No entry names this program, every directory it could be running in is
    /// PROVEN, a trust zone covers some of them, and `escaping` lists the ones
    /// it does not — which is why the grant was refused. Distinct from
    /// `Missed` because nothing here was unprovable, and a prompt that said so
    /// would be describing a doubt the line does not contain.
    MissedEscaping { escaping: String },
}

/// Why a place-scoped entry did not recognise a command it names.
///
/// [review] All four print the entry the operator ALREADY has and none of them
/// suggests writing one: `validate_place_scopes` refuses a second entry for a
/// scoped name, so "use the vouch-trust skill" here is advice that appends a
/// line, fails the load, and has to be rolled back. The first shape was fixed
/// when the spec grew its proven-outside row; these are the other three, and
/// the wording has to say which one it is or the prompt names A cause that is
/// not THE cause (the M2.37/M2.48/M2.58 family).
#[derive(Debug, Clone, PartialEq, Eq)]
enum ScopedMiss {
    /// The place is proven, and provably outside every tree the entry locates.
    /// `unlocatable` is any of its patterns that name no directory here — the
    /// command is not "outside" one of those, it is nowhere near a tree that
    /// does not exist, and the prompt has to say so rather than imply the
    /// operator is standing in the wrong place.
    Outside { runs_at: String, unlocatable: String },
    /// The place is proven and INSIDE the trees, so the entry's own
    /// `subcommands` list is what excluded this command. Carries the verb, or
    /// `None` for a run with no subcommand at all.
    Verb { runs_at: String, verb: Option<String> },
    /// The entry's trees name no directory on this machine, so it applies
    /// nowhere at all — never "you are outside them".
    Unlocatable,
    /// Nothing places the command, so nothing can put it inside the trees.
    Unproven(String),
}

/// Push a line unless it is already there. Two occurrences can produce the
/// very same sentence (one zone, one tree, one program, twice), and a prompt
/// that says it twice reads as two findings.
fn remember(lines: &mut Vec<String>, line: String) {
    if !lines.contains(&line) {
        lines.push(line);
    }
}

/// One line of the unmodeled-command prompt, before it is worded: which
/// occurrence it came from, the name to show, what an entry would trust, the
/// language it was read under, what the PLACE answered, and — when this run's
/// tokens could all be `standalone_flags` members — the narrow shape a fresh
/// or widened entry could list.
///
/// `narrow` is the ONE mechanism behind both the mixed-population dedup and
/// the scoped-miss remedy: the other fields are plain strings, and nothing
/// else marks which population a description came from.
///
/// Named fields rather than a tuple because three of them are `String` in a
/// row: a transposed `shown` and `desc` at a new site would compile and print
/// the sentence where the name goes.
struct UnmodeledItem {
    occurrence: usize,
    shown: String,
    desc: String,
    lang: String,
    place: PlaceAnswer,
    /// The exact prepared-rule answer recognition already used. Prompt
    /// formatting reads this value; it never canonicalizes paths again.
    program: ProgramTrustAnswer,
    narrow: Option<crate::guards::ListableStandalone>,
}

/// Whether a flags-only run of occurrence `i` could be a standalone run at
/// all: BOTH halves of spec 2026-08-20 §2's condition 4, folded in one place
/// because both are properties of the occurrence rather than of the entry.
/// The record has to be faithful (nothing the parser dropped) AND closed
/// (nothing a wrapper will append). Either half alone is a hole: completeness
/// alone re-opens the appended-arguments wrapper, and both defaulting to
/// false silently kills the feature for every wrapper-nested spelling.
///
/// Fail-closed on a short array in both directions — absent completeness
/// reads false, absent appended-arguments reads true. Two loops over the same
/// parallel vectors read this, and a fold with a fail-closed default in it is
/// exactly the kind of rule that must not have two spellings.
fn standalone_eligible_at(complete: &[bool], from_input: &[bool], i: usize) -> bool {
    complete.get(i).copied().unwrap_or(false) && !from_input.get(i).copied().unwrap_or(true)
}

/// The occurrence's own scanned language — its position in `all_langs`,
/// falling back to the host command's language when this occurrence's own
/// was never recorded (a short array, the fail-closed direction M2.98 already
/// reads every other per-occurrence vector in). Every §1d loop over
/// `all_cmds` needs exactly this fallback; a site that has something more
/// specific to prefer first (a snippet's own `wrap_lang`) still calls this
/// for the fallback half, so there is one definition of what "this
/// occurrence's language" means rather than one copy per call site.
fn occurrence_lang<'a>(all_langs: &'a [String], i: usize, host: &'a str) -> &'a str {
    all_langs.get(i).map(String::as_str).unwrap_or(host)
}

/// Whether two `standalone_flags` offers name the same SET of flags —
/// order-independent, because two runs that named the same members in a
/// different order are still the equal-sets case (spec 2026-08-20 §6.1),
/// never the union case.
fn same_flag_set(a: &[String], b: &[String]) -> bool {
    let mut sa = a.to_vec();
    let mut sb = b.to_vec();
    sa.sort();
    sb.sort();
    sa == sb
}

/// The narrow-offer sentence for a KEPT item after a mixed-population
/// collision united two DIFFERING `standalone_flags` sets (spec 2026-08-20
/// §6.1): regenerated from the union rather than either run's own text, so
/// the printed shape and the stored marker agree.
///
/// The sentence itself comes from `guards::standalone_offer_text`, the same
/// function the single-run description uses — the union can be kept by either
/// population, and which reading applies is all this decides.
fn narrow_offer_desc(
    kb: &crate::guards::Knowledge,
    c: &crate::shell::Cmd,
    clang: &str,
    l: &crate::guards::ListableStandalone,
) -> String {
    crate::guards::standalone_offer_text(
        &crate::guards::base_name(&c.head),
        l,
        crate::guards::is_modeled(kb, &c.head, clang),
    )
}

/// The place one command runs in, from the state the timeline put it in.
fn place_of(state: &CdState, home: &str) -> Place {
    match state {
        CdState::Known(d) => Place::Proven(normalize(d, home)),
        // Unknown AND NoDirectory: nothing proves a place. Only the cause
        // words differ, and those come from `unproven_cause`.
        _ => Place::Unproven,
    }
}

/// Where ONE command runs: the directory state at its position in the line,
/// moved by that command's own run-dir flag when it has one.
///
/// A run-dir flag says where THIS command runs (`git -C <dir> <verb>`), so it
/// is part of the run PLACE, not a detail of the write pass. It lived only in
/// the write loop, which meant `git -C <tree> <verb>` had its writes judged at
/// the flag's directory while every run-place rule — zones, place-scoped
/// entries, guard overrides — judged it at the shell's: one command, two
/// answers to the same question, and a zone that the operator could step
/// around by spelling the directory as a flag instead of a `cd`.
///
/// Fail-closed on every uncertainty. A flag vouch cannot resolve makes the
/// place `Unknown` WITH its cause — never the shell's directory, which is a
/// place the command provably might not be running in.
///
/// Returns the provenance line too, because a verdict that silently depended
/// on a flag would repeat the defect being fixed: the write pass prints it, and
/// the place passes discard it (their own sentences already name the tree).
fn run_dir_place<F: Fn(&str) -> String + ?Sized>(
    kb: &crate::guards::Knowledge,
    c: &crate::shell::Cmd,
    lang: &str,
    here: &CdState,
    inherited: Option<&str>,
    resolve: &F,
) -> (CdState, Option<String>) {
    // A run-dir flag on the WRAPPER moved this command before its own flags
    // are read: `env -C <dir> tar -xf a.tar` runs `tar` in <dir>, and the
    // inner command carries no `-C` token of its own to say so. Applied
    // first, as the directory everything else composes against — exactly
    // where a `cd` one command earlier would sit — so a run-dir flag on the
    // inner command still resolves relative to it.
    let here = &match inherited {
        Some(dir) => {
            let v = resolve(dir);
            if v.contains('$') || v.contains('%') || v.contains('`') {
                CdState::Unknown(format!("the run-dir value '{v}' does not resolve"))
            } else if is_relative(&v) || drive_relative(&v).is_some() {
                match place(&v, here) {
                    Placed::At(p) => CdState::Known(p),
                    Placed::Nowhere(cause) => CdState::Unknown(cause),
                }
            } else {
                CdState::Known(v)
            }
        }
        None => here.clone(),
    };
    match crate::guards::run_dir_with_flag_in(kb, c, lang) {
        (crate::guards::RunDir::Absent, _) => (here.clone(), None),
        // The causes `run_dir` reports are short internal labels; a prompt has
        // to read as a sentence, so each is given the words the operator sees.
        // The fallback is not dead code — it is what a cause added later reads
        // as until someone words it, which beats a prompt that says nothing.
        (crate::guards::RunDir::Unresolvable(cause), _) => (
            CdState::Unknown(match cause {
                "two run-dir flags" => "the command names two run-dir directories".into(),
                "run-dir flag with no value" => {
                    "the run-dir flag names no directory before the subcommand".into()
                }
                other => other.to_string(),
            }),
            None,
        ),
        (crate::guards::RunDir::Dir(raw), flag) => {
            let v = resolve(&raw);
            let state = if v.contains('$') || v.contains('%') || v.contains('`') {
                CdState::Unknown(format!("the run-dir value '{v}' does not resolve"))
            } else if is_relative(&v) || drive_relative(&v).is_some() {
                // The flag's value is itself relative to wherever the command
                // was already running (§8) — composed by `place`, so a
                // drive-relative value answers the same way it does anywhere
                // else.
                match place(&v, here) {
                    Placed::At(p) => CdState::Known(p),
                    Placed::Nowhere(cause) => CdState::Unknown(cause),
                }
            } else {
                CdState::Known(v)
            };
            let prov = match &state {
                CdState::Known(d) => Some(format!(
                    "resolved against {d} (from {} {} {raw})",
                    c.head,
                    flag.unwrap_or_default()
                )),
                _ => None,
            };
            (state, prov)
        }
    }
}

/// The wrapper-set run directory for one expanded occurrence, read
/// positionally. A short array answers `None` — the same fail-quiet reading
/// every other parallel array here gets, and the honest one: no entry means
/// no wrapper claimed to have moved this command.
fn inherited_at(all: &[Option<String>], i: usize) -> Option<&str> {
    all.get(i).and_then(|o| o.as_deref())
}

/// WHY a place could not be proven, in the words a prompt uses — the M2.58
/// standard: a prompt that says a place is unprovable without saying what made
/// it unprovable leaves the operator no move to make.
fn unproven_cause(state: &CdState) -> &str {
    match state {
        CdState::Unknown(cause) => cause,
        _ => NO_CWD,
    }
}

/// A configured list of place globs, with this machine's directories filled
/// in — and the ones that could not be.
///
/// Both halves are kept because the two DIRECTIONS read a failed expansion
/// opposite ways, and a list that had silently dropped them can only serve one
/// of them:
///
/// - A rule that GRANTS needs a tree it can name. A pattern that expands to
///   nothing names no tree, so it grants nothing — `resolved` is the whole
///   list it may consult.
/// - A rule that RESTRICTS applies unless the command is provably OUTSIDE it,
///   and nothing can be proven outside a tree vouch cannot locate. So
///   `unresolved` is not an empty list to a restriction, it is a reason to
///   apply. [review] `trust_nothing_under = ["$PROJECT_ROOT/**"]` evaluated
///   outside any repository dropped every glob, left the zone looking absent,
///   and allowed silently — the uncertainty rule inverted for the one
///   restrict-shaped rule there is.
struct PlaceTrees {
    /// `(as written, expanded)`. Written, because that is the text the
    /// operator would edit and the prompt has to name it (§5); expanded,
    /// because that is what a directory is compared against.
    resolved: Vec<(String, String)>,
    /// Patterns that name no directory on this machine, as written.
    unresolved: Vec<String>,
}

impl PlaceTrees {
    fn of(globs: Option<&Vec<String>>, home: &str, project_root: Option<&str>) -> PlaceTrees {
        let mut trees = PlaceTrees { resolved: Vec::new(), unresolved: Vec::new() };
        for g in globs.into_iter().flatten() {
            match expand(g, home, project_root) {
                Some(e) => trees.resolved.push((g.clone(), e)),
                None => trees.unresolved.push(g.clone()),
            }
        }
        trees
    }

    /// Nothing was configured at all — as opposed to configured and
    /// unresolvable, which is a rule that is present and cannot be located.
    fn is_empty(&self) -> bool {
        self.resolved.is_empty() && self.unresolved.is_empty()
    }

    /// The first tree that contains `dir`, named as the operator wrote it.
    fn holding(&self, dir: &str) -> Option<&str> {
        self.resolved
            .iter()
            .find(|(_, expanded)| crate::paths::glob_match(expanded, dir))
            .map(|(written, _)| written.as_str())
    }

    /// Every pattern, as written, for a prompt that has to name a whole rule
    /// rather than one matched glob.
    fn written(&self) -> String {
        self.resolved
            .iter()
            .map(|(w, _)| w.as_str())
            .chain(self.unresolved.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// What one guard costs at one place, and the sentence saying so when a
/// `[[run.guards]]` override is what decided it.
///
/// The override selection, written out (not clever): collect every override
/// that names this guard AND matches this place under the uncertainty rule — a
/// LOOSER-than-global action is grant-shaped and matches only `Place::Proven(d)`
/// under its trees; a stricter one is restrict-shaped and matches unless the
/// place proves outside every one of its trees. If any matched, the strictest
/// matched action wins (rank: deny > ask > allow); the sentence names
/// `[[run.guards]]`, the winning `under` glob, and the global action it
/// overrode. If none matched, the global `[guards]` action stands with no
/// sentence.
///
/// An override that sets the guard to the action it ALREADY has still MATCHES.
/// [review] Dropping it from the matching set was wrong in the permissive
/// direction: a broad `C:/workspace/** = ask` under a global `ask`, plus a narrow
/// `C:/workspace/scratch/** = allow`, left the narrow one unopposed and yielded
/// ALLOW — while the identical shape with a broad entry that merely DIFFERED
/// from the global yielded ask. "The strictest matching action wins" cannot
/// depend on whether a matching entry happens to restate the global. What the
/// same action suppresses is only the CLAIM: when the winning action equals the
/// global, nothing was overridden, and the sentence says the entry agrees with
/// the global rather than that it beat it.
///
/// `cause` is the words for why a place could not be proven (`unproven_cause`),
/// carried in so an unproven restriction can say what made it unprovable rather
/// than only that it was — the M2.58 standard. It is the one addition to the
/// signature the task sketched, and it exists because `Place` deliberately
/// collapses the two unprovable states into one and the WORDS still differ.
fn resolve_guard_action(
    cfg: &Config,
    guard: &str,
    place: &Place,
    cause: &str,
    home: &str,
    project_root: Option<&str>,
) -> (Action, Option<String>) {
    let global = cfg.guard_action(guard);
    // (the action it sets, the trees the prompt must name, why it reached
    // here). The reason travels with the match because the three ways an
    // override can reach one command are three different things to tell the
    // operator, and a single sentence for all of them would say "you are
    // standing in this tree" about a tree vouch could not even locate.
    let mut matched: Option<(Action, String, String)> = None;
    for o in &cfg.run.guard_overrides {
        let Some(&want) = o.actions.get(guard) else {
            continue;
        };
        let trees = PlaceTrees::of(Some(&o.under), home, project_root);
        let reached = if rank(want) < rank(global) {
            // Grant-shaped. A tree vouch cannot locate names no directory, so
            // it cannot put this command inside one: `resolved` is the whole
            // list a grant may consult, and an unproven place unlocks nothing.
            match place {
                Place::Proven(d) => trees
                    .holding(d)
                    .map(|g| (g.to_string(), format!("where this command runs: {d}"))),
                Place::Unproven => None,
            }
        } else {
            // Restrict-shaped. It applies until the place proves the command
            // runs OUTSIDE it — and nothing can be proven outside a tree vouch
            // cannot locate, so an unresolvable pattern is a reason to apply
            // rather than a pattern to drop.
            match place {
                Place::Proven(d) => match trees.holding(d) {
                    Some(g) => Some((g.to_string(), format!("where this command runs: {d}"))),
                    None if !trees.unresolved.is_empty() => Some((
                        trees.unresolved.join(", "),
                        format!(
                            "where this command runs: {d}\n  \
                             that is outside every tree vouch could locate, but a pattern that \
                             names no directory on this machine cannot be proven outside, and a \
                             rule that restricts applies until it is"
                        ),
                    )),
                    None => None,
                },
                Place::Unproven => Some((
                    trees.written(),
                    format!(
                        "vouch cannot prove where this command runs: {cause}\n  \
                         a rule that restricts applies unless vouch can prove the command runs \
                         outside it"
                    ),
                )),
            }
        };
        let Some((named, why)) = reached else {
            continue;
        };
        if matched.as_ref().map_or(true, |(w, _, _)| rank(want) > rank(*w)) {
            matched = Some((want, named, why));
        }
    }
    let Some((won, named, why)) = matched else {
        return (global, None);
    };
    // What the entry DID, which is not always "overrode". When the winning
    // action equals the global, the entry agreed with it — and saying so still
    // matters, because `guards.<name>` on its own is then NOT the off-switch:
    // loosening the global would leave this entry standing over it, and a
    // prompt naming only the global would be naming a switch that does not
    // switch (§5).
    let did = if won == global {
        format!(
            "it sets {guard} = \"{}\" here too, the same action the global \
             guards.{guard} already gives — so changing guards.{guard} alone will not \
             change this",
            action_word(won)
        )
    } else {
        format!(
            "it sets {guard} = \"{}\" here, overriding the global guards.{guard} = \"{}\"",
            action_word(won),
            action_word(global)
        )
    };
    // Deliberately written to take a PREFIX, because this one sentence is
    // read in two voices: `setting: …` when the override held the prompt open,
    // and `allowed by …` when it is what let the line through. An override
    // that grants has to name itself in the journal for the same reason a zone
    // does — otherwise `vouch why` answers "allowed by vouch policy" for a
    // decision the operator's own entry made.
    let sentence = format!(
        "the [[run.guards]] entry under = {named}: {did}\n  \
         {why}\n  \
         to change that, take {guard} out of that [[run.guards]] entry, or narrow its under list"
    );
    (won, Some(sentence))
}

/// A bounded, deduplicated set of possible directory states for one
/// position (design §4.1). A singleton behaves exactly as the old scalar
/// did, so the decision diff is only where sets genuinely arise. CAP is 4;
/// exceeding it collapses to one Unknown naming the bound; an Unknown
/// member absorbs the whole set with its own cause — "one of these three,
/// or somewhere I cannot name" is not a set.
#[derive(Debug, Clone, PartialEq)]
pub struct BaseSet {
    pub states: Vec<CdState>,
}

const BASE_SET_CAP: usize = 4;

impl BaseSet {
    pub fn of(state: CdState) -> BaseSet {
        BaseSet { states: vec![state] }
    }

    pub fn from_states(states: Vec<CdState>) -> BaseSet {
        if let Some(u) = states.iter().find(|s| matches!(s, CdState::Unknown(_))) {
            return BaseSet::of(u.clone());
        }
        let mut out: Vec<CdState> = Vec::new();
        for s in states {
            if !out.contains(&s) {
                out.push(s);
            }
        }
        if out.is_empty() {
            return BaseSet::of(CdState::Unknown(LOOKUP_GAP_CD.to_string()));
        }
        if out.len() > BASE_SET_CAP {
            return BaseSet::of(CdState::Unknown(TOO_MANY_BASES.to_string()));
        }
        BaseSet { states: out }
    }

    pub fn union(a: &BaseSet, b: &BaseSet) -> BaseSet {
        BaseSet::from_states(a.states.iter().chain(&b.states).cloned().collect())
    }

    /// The Task 4 boundary shim: a consumer that needs ONE directory gets
    /// the singleton's member, else an Unknown — replaced by the real
    /// per-member merges (design §4.3) consumer by consumer in Task 5.
    pub fn collapse(&self) -> CdState {
        match self.states.as_slice() {
            [one] => one.clone(),
            _ => CdState::Unknown(PLURAL_BASES.to_string()),
        }
    }

    pub fn single_known(&self) -> Option<&str> {
        match self.states.as_slice() {
            [CdState::Known(d)] => Some(d.as_str()),
            _ => None,
        }
    }

    /// Evaluates a candidate base set against a RESTRICTION policy (worst-rank wins).
    /// If ANY candidate triggers an Ask or Deny (or cannot be proven outside a restriction),
    /// the restriction fires.
    pub fn reduce_restriction<F>(places: &[Place], causes: &[String], judge: F) -> Option<(Action, String)>
    where
        F: Fn(&Place, &str) -> Option<(Action, String)>,
    {
        places.iter().zip(causes).find_map(|(place, cause)| judge(place, cause))
    }

    /// Evaluates a candidate base set against a GRANT policy (all-or-none).
    /// A grant is effective ONLY if EVERY candidate provably qualifies.
    /// If any candidate is unproven or fails the predicate, the grant is withheld (`None`).
    pub fn reduce_grant<T, F>(places: &[Place], judge: F) -> Option<Vec<T>>
    where
        F: Fn(&Place) -> Option<T>,
    {
        places.iter().map(|place| judge(place)).collect::<Option<Vec<T>>>()
    }

    /// Folds candidates across ranked actions, keeping the highest-ranked action
    /// and accumulating all explanations at that winning rank.
    pub fn fold_ranked<I, F>(items: I, mut eval: F) -> Option<(Action, Vec<String>)>
    where
        I: IntoIterator,
        F: FnMut(I::Item) -> (Action, Option<String>),
    {
        let mut best: Option<(Action, Vec<String>)> = None;
        for item in items {
            let (action, sentence) = eval(item);
            match best {
                Some((won, ref mut sentences)) if rank(won) == rank(action) => {
                    if let Some(s) = sentence {
                        remember(sentences, s);
                    }
                }
                Some((won, _)) if rank(won) > rank(action) => {}
                _ => {
                    best = Some((action, sentence.into_iter().collect()));
                }
            }
        }
        best
    }
}

/// Does this command's execution prove the mover ran AND SUCCEEDED? Only
/// genuine `&&`-run membership does: same chain, at or after the reader's
/// own certified run start, before the reader. `folds_into`'s
/// unconditional arm (no chain / index zero) certifies RUNNING, which
/// proves nothing about success — composing `cd A; write` at A on that
/// arm was M2.44's wrong-file allow, the exact thing candidate bases
/// close. A negated member's exit status is inverted, so its success is
/// never certifiable (design §3.1).
fn certifies(
    mover: Option<&crate::syntax::ChainPos>,
    cmd: Option<&crate::syntax::ChainPos>,
) -> bool {
    match (mover, cmd) {
        // A nonzero `and_run_from` marks an or-branch entry: the member AT
        // that index ran only if everything before the `||` failed, so the
        // reader's execution proves the GROUP succeeded — satisfiable
        // without that member running at all (`a || b && c`: `c` proves
        // nothing about `b`). Only members STRICTLY after the entry, or any
        // member of an unbroken leading `&&` run, are proven to have run
        // and succeeded (Task 4 review, CRITICAL 2).
        (Some(m), Some(c)) => {
            !m.negated
                && c.id == m.id
                && m.idx < c.idx
                && (c.and_run_from == 0 || m.idx > c.and_run_from)
        }
        _ => false,
    }
}

/// Does this command's execution prove the mover FAILED? True only for the
/// IMMEDIATELY preceding member of the `&&`-run whose failure this
/// or-tail command's execution implies — earlier members of that run
/// contribute {moved, unmoved}, because either of them failing also
/// explains the fall-through (design §4.2). NOT `folds_into` with the
/// answer flipped: its unconditional arm means "always runs", which
/// proves nothing about success or failure. A negated member is neither
/// certified nor refuted.
fn refutes(
    mover: Option<&crate::syntax::ChainPos>,
    cmd: Option<&crate::syntax::ChainPos>,
) -> bool {
    match (mover, cmd) {
        // Only the OR-BRANCH ENTRY member itself (`c.idx == c.and_run_from`)
        // proves the immediately preceding member failed. A reader further
        // down the chain reached through `&&` proves only that the or-group
        // succeeded — satisfiable by the left member succeeding, in which
        // case the "refuted" mover in fact ran and moved (`cd /etc || true
        // && write`; Task 4 review, CRITICAL 1).
        (Some(m), Some(c)) => {
            !m.negated && c.id == m.id && c.idx == c.and_run_from && m.idx + 1 == c.idx
        }
        _ => false,
    }
}

/// What one timeline event knows about its mover's destination — enough to
/// compose against any candidate base at READ time. Stored per event
/// rather than composed at build time because certification is
/// reader-relative: `cd a && cd b && write` composes b against a's
/// singleton for the writer that certifies both, while a reader after a
/// `;` composes the same events as unions.
enum EventDest {
    Real {
        kind: crate::guards::DirChangeKind,
        args: Vec<String>,
        cands: Result<Vec<String>, Option<String>>,
        lang: String,
        head: String,
        /// An unread argument position, or a same-line CDPATH binding over
        /// a relative destination (design §4.2) — the destination is not
        /// derivable whatever the base.
        unreadable: bool,
    },
    /// A mover-tainted same-process body's anchor (design §3.2/§3.3): the
    /// child scope whose end state this event contributes, under its
    /// class's treatment.
    BodyAnchor { scope: usize, treatment: BodyTreatment },
}

struct TimelineEvent {
    n: u32,
    chain: Option<crate::syntax::ChainPos>,
    dest: EventDest,
    /// Whether this mover provably RUNS — it carries no chain, or it is
    /// its chain's first member (folds_into's always-runs notion). A later
    /// `&&` member is sequence-anchored yet runs only if its predecessor
    /// succeeded, and an or-tail member only if the run before it failed —
    /// neither is run-certain. The existing-target refinement (design
    /// §4.4) may discharge FAILURE doubt, never run doubt, so it reads
    /// this bit.
    run_certain: bool,
}

/// The directory changes in one command line, each at its position.
struct CdTimeline {
    /// One event per ordered directory change (and per mover-tainted
    /// same-process child anchor), by sequence position, carrying the
    /// mover's own chain position — what decides whether a later command's
    /// execution certifies or refutes the move (M2.130, design §4.2) — and
    /// its composable destination.
    events: Vec<TimelineEvent>,
    /// A directory change whose position is not provable. One of these makes
    /// every relative destination in the line unresolvable, wherever it sits:
    /// the change may have run before it, after it, or not at all.
    unplaceable: bool,
    /// What a zero-argument bash `cd` falls back to, captured once so
    /// read-time composition needs no extra plumbing.
    home: Option<String>,
    /// Each and-or chain's own STATEMENT position in this scope — the Seq of
    /// its earliest ordered member. What places an or-tail (chain-carrying,
    /// order-unprovable) mover or reader relative to the rest of the scope:
    /// within its chain the predicates decide by index, and against other
    /// statements the chain's own position does (design §4.2).
    chain_first: std::collections::HashMap<u32, u32>,
    /// The scope's FINAL member — the last statement's last chain member,
    /// by (statement position, chain index), tracked over every in-scope
    /// command AND every same-process body anchor, movers or not. A
    /// condition list's exit status is exactly this member's, so success
    /// certifies only what a virtual reader sitting just after it would
    /// certify (Task 6 re-review: the one predicate that replaces the
    /// grown union-trigger whitelist). `None` when any member's position
    /// could not be placed — then success proves nothing placeable and the
    /// success walk unions everything.
    final_member: Option<(u32, Option<crate::syntax::ChainPos>)>,
}

/// One independent directory timeline per parsed execution scope.
///
/// Scope zero is the caller's command line. Each parsed snippet starts in the
/// run place of the command that invoked it, then keeps its own process-local
/// directory changes without leaking them back to its parent or siblings.
struct ScopedCdTimelines {
    timelines: Vec<CdTimeline>,
    starts: Vec<BaseSet>,
    sites: Vec<ExpandedExecutionSite>,
}

impl ScopedCdTimelines {
    /// The Task 4 shim spelling: candidate sets collapse to one state at
    /// this boundary (singleton -> its member, several -> Unknown), so
    /// every consumer not yet set-aware stays fail-closed. Task 5 moves
    /// them to `base_set_at` one by one.
    fn base_at(&self, index: usize, cmds: &[crate::shell::Cmd]) -> CdState {
        self.base_set_at(index, cmds).collapse()
    }

    fn base_set_at(&self, index: usize, cmds: &[crate::shell::Cmd]) -> BaseSet {
        scoped_base_at_parts(index, cmds, &self.sites, &self.starts, &self.timelines)
    }

    /// The base for a position known only by scope and order — a redirect
    /// with no owning execution site. Resolved in ITS OWN scope's timeline,
    /// never scope 0's: an event-free scope answers with its start (no mover
    /// anywhere in the scope means the directory never changed, whatever the
    /// position), and a scope with movers answers Unknown for an unordered
    /// position. Consulting scope 0 here handed a moved child scope the
    /// caller's cwd whenever the child's mover was sealed behind a process
    /// boundary — scope 0 event-free, child moved — which is a wrong base in
    /// the allow direction (Task 3 review, F1).
    /// Two shapes reach it, not one: a redirect whose owner is a compound,
    /// which is not a `Cmd` and so can never own anything; and an ordinary
    /// redirect whose `Order::Unordered` is shared by more than one site in
    /// its scope, leaving the owner lookup unable to pick between them.
    ///
    /// The chain is a parameter rather than `None` because without it the walk
    /// cannot run `certifies()`, and an `&&`-proven mover earlier in the scope
    /// then stays uncertified: the position is judged over {moved, unmoved}
    /// where the shell is provably in one directory. That is the whole reason
    /// `Scan::redirect_chain` exists (M2.226 with M2.229).
    fn scope_base_at(
        &self,
        scope: usize,
        order: &crate::syntax::Order,
        chain: Option<&crate::syntax::ChainPos>,
    ) -> BaseSet {
        match (self.timelines.get(scope), self.starts.get(scope)) {
            (Some(timeline), Some(start)) => {
                timeline.base_at(order, chain, start, &self.timelines)
            }
            _ => BaseSet::of(CdState::Unknown(LOOKUP_GAP_CD.to_string())),
        }
    }
}

fn scoped_base_at_parts(
    index: usize,
    cmds: &[crate::shell::Cmd],
    sites: &[ExpandedExecutionSite],
    starts: &[BaseSet],
    timelines: &[CdTimeline],
) -> BaseSet {
    let Some(site) = sites.get(index) else {
        return BaseSet::of(CdState::Unknown(LOOKUP_GAP_CD.to_string()));
    };
    let Some(timeline) = timelines.get(site.scope) else {
        return BaseSet::of(CdState::Unknown(LOOKUP_GAP_CD.to_string()));
    };
    let Some(start) = starts.get(site.scope) else {
        return BaseSet::of(CdState::Unknown(LOOKUP_GAP_CD.to_string()));
    };
    timeline.base_at(
        &site.order,
        cmds.get(index).and_then(|command| command.chain.as_ref()),
        start,
        timelines,
    )
}

fn scoped_cd_timelines(
    kb: &crate::guards::Knowledge,
    cmds: &[crate::shell::Cmd],
    sites: &[ExpandedExecutionSite],
    scope_parents: &[ScopeParent],
    langs: &[String],
    inherited_run_dir: &[Option<String>],
    resolve: &dyn Fn(&crate::shell::Cmd, &str) -> String,
    home: Option<&str>,
    cdpath_bound: bool,
    start: &CdState,
) -> ScopedCdTimelines {
    let scope_count = scope_parents.len() + 1;

    // Taint pre-pass (design §3.2/§3.3): which scopes contain a directory
    // mover, before any timeline exists — presence is all part one needs,
    // because a same-process body's movers reach the parent only as an
    // Unknown event at the body's anchor, never as a composed end state
    // (that composition is part two's candidate machinery). A subshell's
    // movers die with its process, a same-process body's do not, so taint
    // flows child -> parent across SameProcess edges only. Wrapped snippets
    // (`AtCommand`) run in another process and never taint.
    let mut taint = vec![false; scope_count];
    for (i, c) in cmds.iter().enumerate() {
        let (Some(site), Some(lang)) = (sites.get(i), langs.get(i).map(String::as_str)) else {
            continue;
        };
        if crate::guards::dir_change_entry_for_cmd(kb, c, lang)
            .is_some_and(|(k, _)| k != crate::guards::DirChangeKind::No)
        {
            if let Some(flag) = taint.get_mut(site.scope) {
                *flag = true;
            }
        }
    }
    for scope in (1..scope_count).rev() {
        if let ScopeParent::AtOrder { parent_scope, kind, .. } = &scope_parents[scope - 1] {
            if *kind == crate::syntax::ScopeKind::SameProcess && taint[scope] {
                taint[*parent_scope] = true;
            }
        }
    }

    // What the taint does, positionally, per §3.3's construct row. Every
    // tainted same-process scope with a provable anchor becomes one event
    // at that anchor in its parent: a loop's condition or body POISONS from
    // there (iteration carry has no bound), everything else contributes its
    // composed END as a candidate — certifiable through the anchor chain
    // only when the construct always runs once reached (brace group,
    // if-condition), never when the body itself may not have run (branch
    // body, pipeline tail, pre-`&` member). A certifiable anchor whose own
    // position provably runs needs no reader at all: it composes as an
    // ordinary unconditional mover (§3.3), via the walk's replace arm. A tainted scope with an
    // unprovable anchor has nowhere to poison from, so its parent keeps the
    // whole-scope flag. Loop clusters (scopes sharing one anchor with any
    // loop-classed tainted member) start Unknown — the condition's mover
    // carries into the body across iterations — while a then-body starts at
    // its condition's CERTIFIED end (the branch running proves the
    // condition succeeded) and other branch bodies start at the anchored
    // base unioned with the condition's plain end, the fail-closed
    // approximation of the failure-state set until part two bounds it.
    let mut extra_for: Vec<
        Vec<(u32, Option<crate::syntax::ChainPos>, usize, BodyTreatment)>,
    > = vec![Vec::new(); scope_count];
    // Every child anchor per parent scope — any kind, any taint — for the
    // final-member scan, carrying its own Order rather than a resolved
    // position: an Unordered anchor's true position is its chain's own
    // statement position, which only `chain_first` (scope-local, built
    // inside `cd_timeline`) can look up. The scan places a chained
    // Unordered anchor exactly as the command loop beside it places a
    // chained Unordered command (design §2.5); a chainless one, or a
    // chained one whose chain has no `chain_first` entry, is unplaceable.
    let mut anchors_for: Vec<Vec<(crate::syntax::Order, Option<crate::syntax::ChainPos>)>> =
        vec![Vec::new(); scope_count];
    for sp in scope_parents.iter() {
        if let ScopeParent::AtOrder { parent_scope, order, chain, .. } = sp {
            anchors_for[*parent_scope].push((order.clone(), *chain));
        }
    }
    let mut force_unplaceable = vec![false; scope_count];
    let mut start_poisoned = vec![false; scope_count];
    let mut cond_mate: Vec<Option<usize>> = vec![None; scope_count];
    let mut prior_conds: Vec<Vec<usize>> = vec![Vec::new(); scope_count];
    let mut clusters: std::collections::HashMap<(usize, u32), Vec<usize>> =
        std::collections::HashMap::new();
    let class_of = |scope: usize| match scope_parents.get(scope.wrapping_sub(1)) {
        Some(ScopeParent::AtOrder { class, .. }) => *class,
        _ => None,
    };
    let treatment_of = |class: Option<crate::syntax::ScopeClass>| match class {
        // Certifiable is SAFE for the first condition even though §3.3's
        // after-fi row speaks of unions: a certified reader replaces with
        // the condition's PLAIN end, which itself keeps every uncertified
        // mover's failure branch — there is no shape where the condition
        // provably moved yet the statement exits 0 without that surviving
        // in the composed set (Task 6 review's note).
        Some(
            crate::syntax::ScopeClass::Brace | crate::syntax::ScopeClass::CondList,
        ) => BodyTreatment::Candidate { certifiable: true },
        Some(
            crate::syntax::ScopeClass::ElifCond
            | crate::syntax::ScopeClass::ThenBody
            | crate::syntax::ScopeClass::BranchBody
            | crate::syntax::ScopeClass::PipeTail
            | crate::syntax::ScopeClass::AsyncMember,
        ) => BodyTreatment::Candidate { certifiable: false },
        Some(
            crate::syntax::ScopeClass::LoopCond | crate::syntax::ScopeClass::LoopBody,
        )
        | None => BodyTreatment::Poison,
    };
    for (idx, sp) in scope_parents.iter().enumerate() {
        let scope = idx + 1;
        let ScopeParent::AtOrder { parent_scope, order, chain, kind, class } = sp else {
            continue;
        };
        if *kind != crate::syntax::ScopeKind::SameProcess {
            continue;
        }
        match order {
            crate::syntax::Order::Seq(n) => {
                clusters.entry((*parent_scope, *n)).or_default().push(scope);
                if taint[scope] {
                    extra_for[*parent_scope].push((*n, *chain, scope, treatment_of(*class)));
                }
            }
            crate::syntax::Order::Unordered => {
                if taint[scope] {
                    force_unplaceable[*parent_scope] = true;
                }
            }
        }
    }
    for members in clusters.values() {
        // Bodies pair with their OWN gating condition, by allocation
        // adjacency: the walk allocates cond, then-body, then per elif its
        // condition and body, then the else body — so a body directly
        // following a condition-classed scope is gated by exactly that
        // condition (running proves it succeeded), while a body following
        // another BODY is the else, gated by every condition having failed
        // (Task 6 review, BLOCKER 2: pairing everything with the FIRST
        // condition made an elif's guaranteed mover invisible). An elif
        // condition, and an else-like body, additionally inherit every
        // PRIOR condition's movers as failure-branch candidates.
        let mut last_cond: Option<usize> = None;
        let mut conds_so_far: Vec<usize> = Vec::new();
        for s in members {
            match class_of(*s) {
                Some(
                    crate::syntax::ScopeClass::CondList
                    | crate::syntax::ScopeClass::ElifCond,
                ) => {
                    prior_conds[*s] = conds_so_far.clone();
                    conds_so_far.push(*s);
                    last_cond = Some(*s);
                }
                Some(
                    crate::syntax::ScopeClass::ThenBody
                    | crate::syntax::ScopeClass::BranchBody,
                ) => {
                    cond_mate[*s] = last_cond.take();
                    // The mate is the LAST collected condition and is
                    // consumed as the certified gate, not a prior: a
                    // then-body's base is its own condition's success end,
                    // with only the EARLIER conditions' failure branches
                    // beside it.
                    prior_conds[*s] = match cond_mate[*s] {
                        Some(_) => conds_so_far[..conds_so_far.len() - 1].to_vec(),
                        None => conds_so_far.clone(),
                    };
                }
                _ => {
                    last_cond = None;
                }
            }
        }
        let loop_carry = members
            .iter()
            .any(|s| taint[*s] && matches!(treatment_of(class_of(*s)), BodyTreatment::Poison));
        if loop_carry {
            for s in members {
                start_poisoned[*s] = true;
            }
        }
    }

    let mut timelines: Vec<CdTimeline> = Vec::with_capacity(scope_count);
    let mut starts: Vec<BaseSet> = Vec::with_capacity(scope_count);
    for scope in 0..scope_count {
        let scope_start = if scope == 0 {
            BaseSet::of(start.clone())
        } else if start_poisoned[scope] {
            BaseSet::of(CdState::Unknown(LOOP_CD.to_string()))
        } else {
            match &scope_parents[scope - 1] {
                // A scanner scope starts wherever its parent's composed base
                // says the shell was at the construct's own position,
                // certified through the construct's own chain membership —
                // the same parent-derived start wrapped snippets get. The
                // start is a candidate SET recursively (design §4.1). Two
                // class refinements (§3.3): a THEN body starts at its
                // condition's certified end — the branch running proves the
                // condition list succeeded — and any other branch body
                // starts at the anchored base unioned with the condition's
                // plain end, since which of the two the shell was in is
                // exactly what the failed condition leaves open.
                ScopeParent::AtOrder { parent_scope, order, chain, class, .. } => {
                    let anchored = match (timelines.get(*parent_scope), starts.get(*parent_scope))
                    {
                        (Some(timeline), Some(parent_start)) => {
                            timeline.base_at(order, chain.as_ref(), parent_start, &timelines)
                        }
                        _ => BaseSet::of(CdState::Unknown(LOOKUP_GAP_CD.to_string())),
                    };
                    let with_prior_conds = |base: BaseSet| {
                        let mut set = base;
                        for cond in &prior_conds[scope] {
                            if !taint[*cond] {
                                continue;
                            }
                            if let (Some(t), Some(s)) = (timelines.get(*cond), starts.get(*cond))
                            {
                                set = BaseSet::union(&set, &t.plain_end(s, &timelines));
                            }
                        }
                        set
                    };
                    match class {
                        // A body directly gated by a condition starts at
                        // that condition's CERTIFIED end — the body running
                        // proves its own condition succeeded — plus every
                        // prior condition's failure-branch candidates.
                        Some(
                            crate::syntax::ScopeClass::ThenBody
                            | crate::syntax::ScopeClass::BranchBody,
                        ) => match cond_mate[scope] {
                            Some(cond) if taint[cond] => {
                                let certified =
                                    match (timelines.get(cond), starts.get(cond)) {
                                        (Some(t), Some(s)) => t.success_end(s, &timelines),
                                        _ => anchored.clone(),
                                    };
                                with_prior_conds(certified)
                            }
                            // The else-like body (no adjacent condition):
                            // gated by every condition having failed —
                            // anchored plus each tainted condition's plain
                            // end, the fail-closed failure-state
                            // approximation until part two bounds it.
                            None => with_prior_conds(anchored),
                            _ => with_prior_conds(anchored),
                        },
                        // An elif condition runs only after every earlier
                        // condition ran and failed — those movers are
                        // candidates in its start.
                        Some(crate::syntax::ScopeClass::ElifCond) => {
                            with_prior_conds(anchored)
                        }
                        _ => anchored,
                    }
                }
                // A wrapped snippet starts wherever its wrapper command
                // runs — per CANDIDATE (design §4.3): the wrapper's own
                // run-dir flag composes against every member of its base,
                // so a relative write inside the snippet is judged under
                // each candidate instead of one flattened Unknown. The
                // provenance sentence is a write-pass concern and is
                // discarded here.
                ScopeParent::AtCommand(parent) => {
                    let parent_base =
                        scoped_base_at_parts(*parent, cmds, sites, &starts, &timelines);
                    match (cmds.get(*parent), langs.get(*parent)) {
                        (Some(command), Some(lang)) => BaseSet::from_states(
                            parent_base
                                .states
                                .iter()
                                .map(|member| {
                                    run_dir_place(
                                        kb,
                                        command,
                                        lang,
                                        member,
                                        inherited_at(inherited_run_dir, *parent),
                                        &|arg| resolve(command, arg),
                                    )
                                    .0
                                })
                                .collect(),
                        ),
                        _ => BaseSet::of(CdState::Unknown(LOOKUP_GAP_CD.to_string())),
                    }
                }
            }
        };
        let timeline = cd_timeline(
            kb,
            cmds,
            sites,
            scope,
            langs,
            resolve,
            home,
            cdpath_bound,
            &extra_for[scope],
            &anchors_for[scope],
            force_unplaceable[scope],
        );
        starts.push(scope_start);
        timelines.push(timeline);
    }
    ScopedCdTimelines {
        timelines,
        starts,
        sites: sites.to_vec(),
    }
}

impl CdTimeline {
    /// The candidate directories a command at this position may run in.
    /// `start` is the set the scope began in, and the walk is
    /// READER-relative (design §4.2): an event this command's execution
    /// certifies replaces the running set with the composed destination; an
    /// event it refutes — the immediately preceding member of the failed
    /// run — contributes nothing; every other event unions {moved, unmoved},
    /// because the mover may have run and may have failed. The set is
    /// bounded, deduplicated, and absorbed by any Unknown at every step
    /// (`BaseSet::from_states`), so a pathological line lands exactly where
    /// it did before candidate bases existed. The old scalar fold's
    /// "conditional change poisons until an absolute clears it" behavior is
    /// subsumed: a certified absolute replaces the whole set; an
    /// uncertified one keeps its failure branch, which is M2.44's fix.
    fn base_at(
        &self,
        order: &crate::syntax::Order,
        chain: Option<&crate::syntax::ChainPos>,
        start: &BaseSet,
        all: &[CdTimeline],
    ) -> BaseSet {
        if self.unplaceable {
            return BaseSet::of(CdState::Unknown(UNPLACEABLE_CD.to_string()));
        }
        if self.events.is_empty() {
            return start.clone();
        }
        match order {
            crate::syntax::Order::Seq(n) => self.walk(chain, start, |event| event.n < *n, all),
            // The position is not a sequence number — but an or-tail
            // reader's CHAIN still places it: within its own chain the
            // certify/refute predicates decide per member, and against
            // other statements the chain's own statement position does. A
            // chainless unprovable position stays Unknown.
            crate::syntax::Order::Unordered => {
                let Some(c) = chain else {
                    return BaseSet::of(CdState::Unknown(UNPLACED_POS_CD.to_string()));
                };
                let Some(n0) = self.chain_first.get(&c.id).copied() else {
                    return BaseSet::of(CdState::Unknown(UNPLACED_POS_CD.to_string()));
                };
                self.walk(
                    chain,
                    start,
                    |event| match event.chain.as_ref() {
                        Some(m) if m.id == c.id => m.idx < c.idx,
                        _ => event.n < n0,
                    },
                    all,
                )
            }
        }
    }

    /// This scope's END as a chainless reader would see it — every event
    /// walked, unions everywhere the ordinary predicates give them. What a
    /// tainted body contributes as its candidate outcome.
    fn plain_end(&self, start: &BaseSet, all: &[CdTimeline]) -> BaseSet {
        if self.unplaceable {
            return BaseSet::of(CdState::Unknown(UNPLACEABLE_CD.to_string()));
        }
        self.walk(None, start, |_| true, all)
    }

    /// This scope's end GIVEN THAT IT SUCCEEDED — what a then-branch
    /// running proves about its condition list (design §3.3): every mover
    /// provably ran and succeeded, so its destination replaces, except an
    /// or-branch entry (either alternative may be the one that succeeded —
    /// union) and a nested body outcome, which success of the list does not
    /// disambiguate.
    fn success_end(&self, start: &BaseSet, all: &[CdTimeline]) -> BaseSet {
        if self.unplaceable {
            return BaseSet::of(CdState::Unknown(UNPLACEABLE_CD.to_string()));
        }
        // The list's exit status is its FINAL member's, so success
        // certifies exactly what a virtual reader just after that member
        // would certify: the final statement's completed and-run, nothing
        // negated, no or-entry, no body outcome, and nothing in any earlier
        // statement (whose failure the list's success never excludes). One
        // predicate — the same `certifies` the ordinary walk uses — instead
        // of the union-trigger whitelist three review rounds each found
        // another way past (Task 6 re-review, R1/R2).
        let mut set = start.clone();
        for event in &self.events {
            let moved = self.compose(&event.dest, &set, all);
            let body = matches!(event.dest, EventDest::BodyAnchor { .. });
            let certified = !body
                && match (&self.final_member, event.chain.as_ref()) {
                    (Some((_, Some(fin))), Some(m)) => {
                        let virtual_reader = crate::syntax::ChainPos {
                            id: fin.id,
                            idx: fin.idx + 1,
                            and_run_from: fin.and_run_from,
                            negated: false,
                        };
                        certifies(Some(m), Some(&virtual_reader))
                    }
                    // A chainless final member certifies only itself.
                    (Some((fin_n, None)), None) => event.n == *fin_n,
                    _ => false,
                };
            // The walk's own replace arms, mirrored, so "given the list
            // succeeded" can never compose a BROADER set than the
            // unconditional `plain_end` over the same events: a
            // run-certain, un-negated mover whose composed target provably
            // exists keeps its singleton here exactly as it does there
            // (§4.4), and a run-certain Brace/CondList anchor composes its
            // child's plain end the same way (§3.3). The mirror reaches
            // or-rescued lists too (`if cd /tmp || true; then …`), and it
            // drops the pre-event state on §4.4's existing-target premise,
            // the walk's own accepted residue — not unconditionally.
            let discharged = event.run_certain
                && !event.chain.as_ref().is_some_and(|m| m.negated)
                && (matches!(
                    event.dest,
                    EventDest::BodyAnchor {
                        treatment: BodyTreatment::Candidate { certifiable: true },
                        ..
                    }
                ) || surely_moved(&event.dest, &moved));
            set = if certified || discharged { moved } else { BaseSet::union(&set, &moved) };
        }
        set
    }

    /// The reader-relative composition over every event an inclusion
    /// predicate admits, in position order (design §4.2): refuted events
    /// contribute nothing, certified events replace the running set with
    /// their composed destination, everything else unions {moved, unmoved}.
    fn walk(
        &self,
        chain: Option<&crate::syntax::ChainPos>,
        start: &BaseSet,
        include: impl Fn(&TimelineEvent) -> bool,
        all: &[CdTimeline],
    ) -> BaseSet {
        let mut set = start.clone();
        for event in self.events.iter().filter(|e| include(e)) {
            let mover = event.chain.as_ref();
            // A body anchor is NEVER refutable: an or-tail proves the
            // compound exited nonzero, which says nothing about whether a
            // mover inside it ran first (`{ cd X; false; } || write` runs
            // the write INSIDE X; Task 6 review's refutation row). Only a
            // plain mover's own failure is what refutation establishes.
            let body_event = matches!(event.dest, EventDest::BodyAnchor { .. });
            if !body_event && refutes(mover, chain) {
                continue;
            }
            let moved = self.compose(&event.dest, &set, all);
            // A body that may not have RUN is never certified by the anchor
            // chain: the chain proves the statement ran, not the branch or
            // pipeline member inside it (§3.3).
            if matches!(
                event.dest,
                EventDest::BodyAnchor { treatment: BodyTreatment::Candidate { certifiable: false }, .. }
            ) {
                set = BaseSet::union(&set, &moved);
                continue;
            }
            // A Brace/CondList anchor that provably RUNS composes as an
            // ordinary unconditional mover would (§3.3): its `moved` is the
            // child's plain end, which keeps every inner failure branch
            // §4.4 does not discharge. The PRE-anchor state is dropped on
            // the same existing-target premise `surely_moved` already
            // ships — an or-tail reader after `{ cd /tmp; } && true`
            // inherits that accepted residue exactly as one after the
            // plain `cd /tmp && true` does — so this arm is NOT
            // unconditionally safe: it must never widen to
            // `certifiable: false` anchors or lose the `run_certain`
            // guard. A negated head still unions — certification
            // deliberately refuses inverted status, and a reader chained
            // through one correlates with the compound FAILING.
            let certifiable_anchor = matches!(
                event.dest,
                EventDest::BodyAnchor { treatment: BodyTreatment::Candidate { certifiable: true }, .. }
            );
            set = if certifies(mover, chain) || self.aborting_language(&event.dest) {
                moved
            } else if event.run_certain
                && !mover.is_some_and(|m| m.negated)
                && (certifiable_anchor || surely_moved(&event.dest, &moved))
            {
                // The §4.4 refinement, added on its own decision rule's
                // terms after the replay measured the failure-branch cost
                // (182 of the pool's rows, dominated by literal existing
                // targets): a mover that provably RUNS, is not negated, and
                // names a destination composing to an existing directory
                // under every surviving candidate keeps its singleton —
                // consistent with `paths::resolve_links` deliberately
                // reading the live filesystem. A nonexistent target keeps
                // its failure branch, which is exactly where the wrong-file
                // allow lives; run-doubt (an or-tail member) and inverted
                // status (negation) are never discharged this way.
                moved
            } else {
                BaseSet::union(&set, &moved)
            };
        }
        set
    }

    /// Whether this event's language makes a LATER ordered command's own
    /// execution proof of the mover's success. Bash and PowerShell continue
    /// past a failed mover, so only an `&&` run certifies (design §4.2). A
    /// python statement that raises kills everything after it, and the
    /// scanner's ordered pass only marks provably linear, unguarded calls
    /// sequential (compound, repeated, exceptional and deferred calls stay
    /// unordered) — so a later ordered reader running proves the chdir did
    /// not raise. A language-execution fact, not program knowledge.
    fn aborting_language(&self, dest: &EventDest) -> bool {
        matches!(dest, EventDest::Real { lang, .. } if lang == "python")
    }
}

/// The existing-target test of §4.4's refinement: a stated, readable
/// destination whose composition under EVERY surviving candidate is a Known
/// path naming an existing directory on this machine. Then the mover's
/// failure branch is discharged — `cd` into a directory that exists
/// succeeds — while a target that does not resolve keeps both branches.
/// Two accepted residues, stated rather than hidden: an existing directory
/// without search permission still fails `cd`, and the metadata read sits
/// on the decision path the way `paths::resolve_links`' filesystem reads
/// already do.
fn surely_moved(dest: &EventDest, moved: &BaseSet) -> bool {
    let stated_readable = matches!(
        dest,
        EventDest::Real { kind: crate::guards::DirChangeKind::Stated, unreadable: false, .. }
    );
    stated_readable
        && moved.states.iter().all(|s| match s {
            CdState::Known(p) => std::fs::metadata(p).map(|m| m.is_dir()).unwrap_or(false),
            _ => false,
        })
}

impl CdTimeline {
    /// One event's destination, composed against every member of the
    /// running set. An unreadable or unstated destination is Unknown
    /// whatever the base; the body-anchor pseudo-event likewise (the body
    /// may have moved the shell somewhere this scope's text never states).
    fn compose(&self, dest: &EventDest, set: &BaseSet, all: &[CdTimeline]) -> BaseSet {
        match dest {
            // A loop's movers carry across iterations no anchor can bound.
            EventDest::BodyAnchor { treatment: BodyTreatment::Poison, .. } => {
                BaseSet::of(CdState::Unknown(LOOP_CD.to_string()))
            }
            // Any other tainted body contributes its END, composed from the
            // running set — recursive through the scope tree, and
            // fail-closed Unknown when the child's timeline is not in the
            // table (only reachable while starts are still being derived,
            // where the walk's own position filter already excludes every
            // later-anchored sibling).
            EventDest::BodyAnchor { scope, treatment: BodyTreatment::Candidate { .. } } => {
                match all.get(*scope) {
                    Some(child) => child.plain_end(set, all),
                    None => BaseSet::of(CdState::Unknown(LOOKUP_GAP_CD.to_string())),
                }
            }
            EventDest::Real { unreadable: true, .. } => {
                BaseSet::of(CdState::Unknown(UNREAD_DEST_CD.to_string()))
            }
            EventDest::Real { kind, args, cands, lang, head, .. } => BaseSet::from_states(
                set.states
                    .iter()
                    .map(|member| match kind {
                        crate::guards::DirChangeKind::Unstated => {
                            CdState::Unknown(UNREAD_DEST_CD.to_string())
                        }
                        crate::guards::DirChangeKind::Stack => {
                            stack_destination(args, cands, member, lang, head)
                        }
                        crate::guards::DirChangeKind::Stated => stated_destination(
                            args,
                            cands,
                            member,
                            lang,
                            head,
                            self.home.as_deref(),
                        ),
                        crate::guards::DirChangeKind::No => {
                            unreachable!("dir_change_entry filters this out")
                        }
                    })
                    .collect(),
            ),
        }
    }
}

/// True for a `pushd`/`push-location` stack-rotate argument: `+2`, `-2`.
///
/// These name a SLOT in the directory stack, not a path. `pushd +1` rotates
/// to whatever was pushed earlier — a directory this command line never
/// states — so it can only be an unknown, never a directory called `+1`.
///
/// Scoped to the `Stack` kind on purpose: `cd +1` has no rotate form, so
/// there `+1` really would be a relative directory of that name, and
/// poisoning it would be vouch inventing a hazard rather than reporting one
/// (§4).
fn is_stack_rotate(arg: &str) -> bool {
    match arg.strip_prefix(['+', '-']) {
        Some(n) => !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()),
        None => false,
    }
}

/// The per-language destination-token vocabulary, spec 2026-07-31 §5. What
/// stays in code here is the VOCABULARY, not program names — nothing below
/// names `cd`, `pushd`, `Set-Location`, or any other head.
///
/// 1. Shell languages: a token still holding a variable, backtick, or glob
///    metacharacter is unknown — globs expand before a shell mover runs, so
///    the literal spelling is not the directory. Python scanner values carry
///    readability structurally, and these characters in a readable string
///    literal have no expansion meaning there.
/// 2. bash: any `~`-prefixed token other than plain home (`~` alone, or
///    `~/...`) is unknown — `~-`/`~+`/`~<digit>` walk OLDPWD/PWD/the
///    directory stack, and `~name` names ANOTHER user's home. None of those
///    is derivable from this command line. Plain `~`/`~/x` stay untouched —
///    `paths::normalize` still expands them against `home`. (`-` alone is
///    unreachable here, by `dir_change_candidates`'s own explicit `"-"` rule
///    rather than by accident of a hardcoded `starts_with('-')` — task 7:
///    `flags::flag_shaped` reads a BARE `-` as `NotFlag`, the ordinary
///    "read from stdin" convention everywhere else vouch reads a flag, so
///    the general-purpose primitive cannot be the thing that catches this
///    grammar-specific special case.)
/// 3. PowerShell: `-` and `+` as the WHOLE token are unknown — both walk the
///    location-history stack on 7.x and raise an error on 5.1, so "unknown"
///    is the one answer that covers both. (Bare `-` is likewise unreachable
///    here, for the same `dir_change_candidates` reason as bash above; `+`
///    is not flag-shaped under any prefix this module declares, so it still
///    reaches this function exactly as it always did.)
fn is_unresolvable_token(d: &str, lang: &str) -> bool {
    let shell_expansion = d.contains('$')
        || d.contains('%')
        || d.contains('`')
        || d.contains('*')
        || d.contains('?')
        || d.contains('[');
    match lang {
        "python" => false,
        "bash" => shell_expansion || (d.starts_with('~') && d != "~" && !d.starts_with("~/")),
        "powershell" => shell_expansion || d == "-" || d == "+",
        _ => shell_expansion,
    }
}

/// A directory token, once resolved, classified into a state: a token the
/// language vocabulary above cannot resolve is unknown, a relative path
/// composes against whatever directory was already in effect, and an
/// absolute path stands on its own. Shared by the `Stated` and `Stack`
/// kinds — both took this same destination once the swap/rotate/
/// option-shaped forms above them had already been ruled out.
fn classify_destination(d: &str, state: &CdState, lang: &str) -> CdState {
    if is_unresolvable_token(d, lang) {
        CdState::Unknown(
            "the command changes directory to somewhere vouch cannot resolve".to_string(),
        )
    } else if is_relative(d) || drive_relative(d).is_some() {
        // A relative change composes against where it already was: `cd a &&
        // cd b` is `a/b`, not `b`. Composed by `place`, the same function
        // every written destination goes through, so a drive-relative
        // spelling gets one answer here and there rather than two.
        match place(d, state) {
            Placed::At(p) => CdState::Known(p),
            Placed::Nowhere(cause) => CdState::Unknown(cause),
        }
    } else {
        CdState::Known(d.to_string())
    }
}

/// The grammar walk, spec 2026-07-31 §4 rules 1-4 (rule 1 amended
/// 2026-08-02, commit 5de2603), over one command's already RESOLVED
/// arguments. `prog` is the same entry whose `changes_dir` claim admitted the
/// command to the timeline. An entry that declares no option grammar fails
/// every option-shaped token closed via rule 4.
///
/// Returns the destination CANDIDATES left after every declared flag is
/// consumed. `Err(Some(flag))` means rule 4 fired on that exact token — an
/// option-shaped token this entry never declared — carried out so the
/// caller can name it in the reason (spec 2026-07-31 §9.1: this is the one
/// instrument `vouch doctor` has for PowerShell noise no bash corpus can
/// predict). `Err(None)` covers every other failure: the amended rule 1 (a
/// dest-dir flag's consumed value was itself option-shaped, `-`, or `+` — a
/// binding error, not a directory) and a declared value-option left with no
/// value to consume. All of these are LOAD-BEARING, not a fallback — never
/// soften any of them by guessing what an undeclared flag or a suspicious
/// value means (§0).
///
/// Reads the shared flag primitive (`crate::flags`), not the old
/// exact-string `flag_matches` (task 7 — the same whole-token comparison
/// that made M2.128 a live wrong ALLOW for `written_paths` backed this walk
/// too): `Set-Location -Path:C:/x` (colon-attach) and `Set-Location -pa
/// C:/x` (abbreviated) used to match nothing in EITHER declared list, fall
/// through to rule 4, and ask — safe, but wrong, the same way an operator's
/// valid `Set-Content -pa` spelling was wrong before `written_paths`
/// migrated (M2.128). `classify`/`spells` read the same attached and
/// abbreviated shapes every other derivation consumer does; abbreviation
/// policy is the derivation policy (spec §4.1.7): accepted for a
/// case-insensitive entry (every shipped `dest_dir_flags` entry today, the
/// PowerShell movers), refused — loudly, routed to rule 4 below, never
/// silently matched or silently dropped — for a case-sensitive one.
///
/// `dest_dir_flags` is folded into the SAME value_options list `classify`
/// searches — it has one "consumes a following or attached value" list, not
/// two — and rule 1 vs rule 2 is decided AFTER classification, by checking
/// which of the two DECLARED lists the canonical flag name actually came
/// from.
///
/// One deliberate non-adoption: `--` does NOT end flag classification here
/// the way `ArgWalk` and every other migrated consumer let it. The bash
/// `cd` entry declares no grammar at all (spec §6 table), so `cd -- x`
/// asking is pinned, on purpose (`bash_writes_test.rs`'s
/// `a_bash_end_of_options_marker_is_undeclared_and_asks`) — softening rule 4
/// for `--` would be exactly the softening §0 forbids. `Class::EndOfOptions`
/// is therefore read as rule 4's undeclared-option case, same as
/// `Undescribed`, not as license to trust whatever follows it.
fn dir_change_candidates(
    args: &[String],
    prog: &crate::guards::Program,
) -> Result<Vec<String>, Option<String>> {
    let dest_dir_flags = &prog.dest_dir_flags;
    let value_options = &prog.value_options;
    let no_value_options = &prog.no_value_options;
    let flag_prefix = &prog.flag_prefix;
    let case_sensitive = prog.case_sensitive_flags.unwrap_or(false);
    let colon_attach = prog.languages.iter().any(|lang| lang == "powershell");
    let abbreviation = if case_sensitive {
        crate::flags::Abbrev::Refuse
    } else {
        crate::flags::Abbrev::Accept
    };
    let merged_value_options: Vec<String> =
        dest_dir_flags.iter().cloned().chain(value_options.iter().cloned()).collect();
    let vocab = crate::flags::Vocab {
        value_options: &merged_value_options,
        no_value_options,
        flag_prefix,
        case_sensitive,
        abbreviation,
        colon_attach,
    };
    let mut walk = crate::flags::ArgWalk::new(&vocab);

    let mut candidates = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        // A bare `-` is rule 4's "option-shaped, undeclared" bucket,
        // unconditionally — `flags::flag_shaped` requires more than one
        // character (a lone `-` is the ordinary "read from stdin"
        // convention everywhere else vouch reads a flag), so `classify`
        // would read it as `NotFlag` and let it become a candidate. For a
        // directory-change grammar it never is one: bash's `cd -` and
        // PowerShell's `Set-Location -` both walk history (`$OLDPWD`, the
        // location stack), not a literal directory called `-`
        // (`is_unresolvable_token`'s doc comment explains why the per-
        // language vocabulary does not catch this instead). The
        // pre-primitive code caught this the same way, just as a side
        // effect of its own blanket `starts_with('-')` shape check, which
        // matched a bare `-` too — this keeps that reason text (§9.1's
        // undeclared-option line) unchanged rather than routing it through
        // a different, less specific "unresolved" message.
        if a == "-" {
            return Err(Some(a.clone()));
        }
        match walk.next(a) {
            crate::flags::Class::EndOfOptions => return Err(Some(a.clone())),
            crate::flags::Class::NotFlag => {
                candidates.push(a.clone());
                i += 1;
            }
            crate::flags::Class::Value { flag, attached: Some(v) } => {
                if dest_dir_flags.iter().any(|d| d == flag) {
                    // Rule 1: an attached value is unambiguous — the token's
                    // own attach syntax (`=`, colon, short-joined) already
                    // bound it to this flag, so there is no PowerShell
                    // parameter-binding ambiguity for the amended rule 1
                    // guard below to worry about (a BARE next token can bind
                    // to a later switch instead; an attached one cannot).
                    candidates.push(v.to_string());
                }
                // else: rule 2, consumed as this OTHER flag's value, not a
                // candidate — attached means nothing further to consume.
                i += 1;
            }
            crate::flags::Class::Value { flag, attached: None } => {
                if dest_dir_flags.iter().any(|d| d == flag) {
                    // Rule 1 (AMENDED 2026-08-02, commit 5de2603): the value
                    // IS a destination candidate — UNLESS the value itself
                    // is option-shaped, `-`, or `+`. `Set-Location -Path
                    // -PassThru` does not move: PowerShell throws a binding
                    // error, because `-PassThru` binds as A FLAG, not as
                    // `-Path`'s value. Taking it as a candidate anyway
                    // composed a base named literally `<cwd>/-PassThru` —
                    // rule 5's own rationale (a binding error moves nothing,
                    // so fail closed) applies to the consumed value exactly
                    // as it applies to candidate counting, so this is the
                    // same unresolved unknown as every other rule-4/5 case,
                    // not a directory.
                    let v = args.get(i + 1).ok_or(None)?;
                    if v.starts_with('-') || v == "+" {
                        return Err(None);
                    }
                    candidates.push(v.clone());
                } else {
                    // Rule 2: the value is consumed, and is NOT a candidate.
                    args.get(i + 1).ok_or(None)?;
                }
                i += 2;
            }
            crate::flags::Class::Bool { .. } => {
                // Rule 3: skipped outright — it takes no value at all.
                i += 1;
            }
            crate::flags::Class::Undescribed { token } => {
                // Rule 4: an option-shaped token this entry never declared.
                // Named, not just failed — doctor's third bucket (spec §9.1)
                // aggregates exactly this token out of the reason it ends up
                // in.
                return Err(Some(token.to_string()));
            }
            crate::flags::Class::RefusedAbbrev { token, .. } => {
                // Same rule-4 treatment as `Undescribed`, not a plain
                // non-match: a refused abbreviation is unknowable, never
                // silently matched (that would move the shell somewhere the
                // entry's OWN case-sensitive posture just refused to name)
                // and never silently dropped as if it were merely undeclared
                // (that would lose the fact that it prefixes a real declared
                // flag from the reason vouch gives).
                return Err(Some(token.to_string()));
            }
        }
    }
    Ok(candidates)
}

/// The exact marker line a rule-4 failure appends to `UNPLACEABLE_CD`, in
/// `destination_from_candidates` just below. Kept side by side with
/// `parse_undeclared_option_line`, its inverse, so the two can never drift —
/// `vouch doctor` (`src/main.rs`) scrapes this same line back out of a
/// recorded journal reason for its third bucket (spec 2026-07-31 §9.1): a
/// rule-4 reason is a historical fact rather than something to re-check
/// against current knowledge the way doctor's other two buckets are.
pub fn undeclared_option_line(flag: &str, head: &str) -> String {
    format!("  the option '{flag}' is not described for '{head}'")
}

/// The inverse of `undeclared_option_line`, just above: pulls `(head, flag)`
/// back out of one line of a recorded journal reason. `vouch doctor`
/// (`src/main.rs`) is the only caller.
///
/// Anchored and hardened (M2.49): requires the exact two-space indent, non-empty
/// tokens, valid flag prefix (`-` or `/`), and rejects tokens containing whitespace,
/// quotes, or control characters to prevent adversarial prompt/argument spoofing.
pub fn parse_undeclared_option_line(line: &str) -> Option<(&str, &str)> {
    let rest = line.strip_prefix("  the option '")?;
    let (flag, rest) = rest.split_once("' is not described for '")?;
    let head = rest.strip_suffix('\'')?;
    if flag.is_empty() || head.is_empty() {
        return None;
    }
    if !flag.starts_with('-') && !flag.starts_with('/') {
        return None;
    }
    if flag.contains(['\'', '"', '\n', '\r', '\t', ' '])
        || head.contains(['\'', '"', '\n', '\r', '\t', ' '])
    {
        return None;
    }
    if !flag.chars().all(|c| !c.is_control()) || !head.chars().all(|c| !c.is_control()) {
        return None;
    }
    Some((head, flag))
}

/// Rule 5: exactly one candidate is the destination; zero or several is
/// unknown — `cd a b` and `Set-Location C:\x -StackName demo` both fail
/// closed here rather than composing a base from a command that never moved.
///
/// A rule-4 failure carries the undeclared token, and gets one line appended
/// to the reason vouch already gives — `head` is the matched entry name
/// (already `base_name`'d by the caller), `flag` the resolved token rule 4
/// rejected (§8: resolved, never the raw one — M2.38). This is a
/// REASON-TEXT addition only: the decision, the `unresolved_path` construct
/// name, and the setting line `where_it_lands` prints are all untouched.
/// `vouch doctor` parses this exact line back out of the journal (via
/// `parse_undeclared_option_line`, above) to aggregate PowerShell noise no
/// bash corpus could measure in advance (spec 2026-07-31 §9.1).
fn destination_from_candidates(
    cands: &Result<Vec<String>, Option<String>>,
    state: &CdState,
    lang: &str,
    head: &str,
) -> CdState {
    match cands {
        Ok(c) if c.len() == 1 => classify_destination(&c[0], state, lang),
        Err(Some(flag)) => {
            CdState::Unknown(format!("{UNREAD_DEST_CD}\n{}", undeclared_option_line(&flag, head)))
        }
        _ => CdState::Unknown(UNREAD_DEST_CD.to_string()),
    }
}

/// The `Stated` kind's own walk. Rule 6: bare is zero arguments BEFORE any
/// consumption — a command emptied BY consumption (`Set-Location -StackName
/// demo`) is not bare, it is zero candidates, handled by
/// `destination_from_candidates` like any other zero-or-several case. A
/// truly bare command goes home on a bash line — bash documents and does it
/// — and is unknown on a PowerShell line, where 5.1 is probed to stay put
/// (a no-op) and 7.x is doc-claimed to differ: a base that depends on which
/// PowerShell runs is not one vouch can state.
///
/// `home: None` means the caller has no home directory to offer at all — a
/// bare bash `cd` is then Unknown too, naming the cause, rather than a
/// fabricated `Known("")` that would compose relative writes against an
/// empty base and get them wrong silently.
fn stated_destination(
    args: &[String],
    cands: &Result<Vec<String>, Option<String>>,
    state: &CdState,
    lang: &str,
    head: &str,
    home: Option<&str>,
) -> CdState {
    if args.is_empty() {
        return if lang == "bash" {
            match home {
                Some(h) => CdState::Known(h.to_string()),
                None => CdState::Unknown("the home directory is not known".to_string()),
            }
        } else {
            CdState::Unknown(STACK_CD.to_string())
        };
    }
    destination_from_candidates(cands, state, lang, head)
}

/// The `Stack` kind's own walk. Its bare form is the SWAP — `pushd` with no
/// arguments goes to whatever was pushed earlier, a directory this command
/// line never states — unknown in every language, never home; that is a
/// property of the kind, not of which shell is running it, so it is decided
/// here rather than in `destination_from_candidates`'s zero-candidates case
/// (same verdict, different reason it holds). `is_stack_rotate` stays a
/// separate check: `+2`/`-2` name a STACK SLOT, and only the `-`-prefixed
/// half of that is "option-shaped" in the sense rule 4 means — `+2` needs
/// its own recognition or it would read as a relative directory named `+2`.
fn stack_destination(
    args: &[String],
    cands: &Result<Vec<String>, Option<String>>,
    state: &CdState,
    lang: &str,
    head: &str,
) -> CdState {
    if args.iter().any(|a| is_stack_rotate(a)) {
        return CdState::Unknown(STACK_CD.to_string());
    }
    if args.is_empty() {
        return CdState::Unknown(STACK_CD.to_string());
    }
    destination_from_candidates(cands, state, lang, head)
}

/// Every directory change in the line, composed left to right.
///
/// Membership — whether a command is a mover at all — comes from the
/// knowledge file's `changes_dir` claim (`dir_change_kind`), read under THAT
/// command's own language (`langs`, parallel to `cmds`): a snippet command
/// carries the snippet's language, never the host's (spec 2026-07-31 §2), so
/// `sl` inside a `powershell -Command "…"` snippet on a bash line is still
/// found as PowerShell's mover, not silently missed as bash's non-mover.
fn cd_timeline(
    kb: &crate::guards::Knowledge,
    cmds: &[crate::shell::Cmd],
    sites: &[ExpandedExecutionSite],
    scope: usize,
    langs: &[String],
    resolve: &dyn Fn(&crate::shell::Cmd, &str) -> String,
    home: Option<&str>,
    // Whether this line visibly binds CDPATH (prefix or earlier same-line
    // assignment): a relative, un-dotted destination is then a SEARCH KEY,
    // not a path — the shell may land somewhere the composed base never
    // names (design §4.2, proven live as a wrong-base allow).
    cdpath_bound: bool,
    // Anchors of this scope's mover-tainted same-process children (design
    // §3.2/§3.3): each contributes its child's outcome at its own position
    // under its class's treatment, so positions before it stay resolved.
    extra: &[(u32, Option<crate::syntax::ChainPos>, usize, BodyTreatment)],
    // EVERY child anchor of this scope — any kind, tainted or not. Only the
    // final-member scan reads these: a moverless `{ true; }` or `( true )`
    // rescuing a condition list contributes no event, yet it is exactly
    // what decides the list's status (Task 6 re-review, R1's brace arm). An
    // Unordered anchor is placed by its own chain's statement position —
    // read via `chain_first` below, the same lookup `consider` gives an
    // Unordered command (design §2.5) — and a chainless Unordered anchor,
    // or a chained one whose chain has no `chain_first` entry, leaves the
    // final member unknowable.
    all_anchors: &[(crate::syntax::Order, Option<crate::syntax::ChainPos>)],
    // A tainted same-process child whose anchor is unprovable has nowhere to
    // poison FROM; its parent keeps the whole-scope flag.
    force_unplaceable: bool,
) -> CdTimeline {
    // The Program entry travels alongside the kind, from here on: the kind
    // says WHETHER this command moves the shell, the entry's own
    // `dest_dir_flags`/`value_options`/`no_value_options`/
    // `case_sensitive_flags` say what its ARGUMENTS mean (spec §4).
    // `dir_change_entry` reads both off the SAME `entry_for` scan — it used
    // to be two separate scans of the same `(head, lang)`, one for the kind
    // and one for the entry.
    let mut ordered: Vec<(
        u32,
        &crate::shell::Cmd,
        crate::guards::DirChangeKind,
        &crate::guards::Program,
        &str,
        String,
        bool,
    )> = Vec::new();
    let mut unplaceable = force_unplaceable;
    // Every ordered, chain-carrying command in the scope pins its chain's
    // STATEMENT position — including non-movers, so `cd X; ls || echo > f`
    // can place the or-tail chain even though no mover belongs to it.
    let mut chain_first: std::collections::HashMap<u32, u32> = std::collections::HashMap::new();
    for (i, c) in cmds.iter().enumerate() {
        let (Some(site), Some(ch)) = (sites.get(i), c.chain.as_ref()) else {
            continue;
        };
        if site.scope != scope || !site.scanner_order {
            continue;
        }
        if let crate::syntax::Order::Seq(n) = &site.order {
            chain_first
                .entry(ch.id)
                .and_modify(|m| *m = (*m).min(*n))
                .or_insert(*n);
        }
    }
    // The scope's FINAL member, over every in-scope command and every
    // same-process body anchor — movers or not, since a bare `true` at the
    // end of a condition list is exactly what decides the list's status. A
    // member whose position cannot be placed keeps the whole answer None,
    // which makes the success walk union everything: fail-closed.
    let mut final_member: Option<(u32, Option<crate::syntax::ChainPos>)> = None;
    let mut final_placeable = true;
    {
        let mut consider =
            |n: u32, chain: Option<&crate::syntax::ChainPos>| {
                // Every member of one chain ranks at the CHAIN's own
                // statement position, so the chain index alone orders
                // within it. Ranking an `&&` member at its own later Seq
                // let a member of the FAILED leading run outrank the
                // genuinely-final or-tail — and the virtual reader then
                // certified the mover whose failure is exactly what let
                // the list survive (Task 6 re-review round 3).
                let pos = chain
                    .and_then(|m| chain_first.get(&m.id).copied())
                    .unwrap_or(n);
                let key = (pos, chain.map(|m| m.idx).unwrap_or(0));
                let better = match &final_member {
                    Some((bn, bc)) => key > (*bn, bc.as_ref().map(|m| m.idx).unwrap_or(0)),
                    None => true,
                };
                if better {
                    final_member = Some((pos, chain.copied()));
                }
            };
        // One reader for "where does this order/chain anchor land", so the
        // command loop and the anchor loop below are two CALL SITES of it
        // rather than two hand-kept copies (Task 6 fix round 1: the defect
        // this task fixed was exactly two such copies drifting apart). A
        // `Seq` position places directly; a chained `Unordered` member
        // places at its chain's own statement position via `chain_first`,
        // the same lookup `consider` already does internally; a chainless
        // `Unordered` member, OR a chained one whose chain never got a
        // `chain_first` entry (no `Seq`-positioned member of that chain
        // exists in this scope), cannot be placed at all and unplaces the
        // whole scope's final member.
        let mut place = |order: &crate::syntax::Order, chain: Option<&crate::syntax::ChainPos>| {
            match (order, chain) {
                (crate::syntax::Order::Seq(n), chain) => consider(*n, chain),
                (crate::syntax::Order::Unordered, Some(ch)) => match chain_first.get(&ch.id) {
                    Some(n0) => consider(*n0, Some(ch)),
                    None => final_placeable = false,
                },
                (crate::syntax::Order::Unordered, None) => final_placeable = false,
            }
        };
        for (i, c) in cmds.iter().enumerate() {
            let Some(site) = sites.get(i) else { continue };
            if site.scope != scope {
                continue;
            }
            place(&site.order, c.chain.as_ref());
        }
        for (order, chain) in all_anchors {
            place(order, chain.as_ref());
        }
    }
    let final_member = if final_placeable { final_member } else { None };
    // An or-tail mover (chain-carrying, order-unprovable) is an event at its
    // chain's own statement position rather than whole-scope poison: the
    // walk's predicates decide per reader whether it moved, failed, or both
    // (design §4.2). One with no placeable chain keeps the poison.
    let mut deferred: Vec<(
        &crate::shell::Cmd,
        crate::guards::DirChangeKind,
        &crate::guards::Program,
        &str,
        String,
    )> = Vec::new();
    for (i, c) in cmds.iter().enumerate() {
        let Some(site) = sites.get(i) else {
            unplaceable = true;
            continue;
        };
        if site.scope != scope {
            continue;
        }
        let Some(lang) = langs.get(i).map(String::as_str) else {
            unplaceable = true;
            continue;
        };
        let head = crate::guards::base_name(&c.head);
        let (kind, prog) = match crate::guards::dir_change_entry_for_cmd(kb, c, lang) {
            Some((k, p)) if k != crate::guards::DirChangeKind::No => (k, p),
            _ => continue,
        };
        match (&site.order, site.scanner_order) {
            (crate::syntax::Order::Seq(n), true) => {
                // "Provably runs" is folds_into's always-runs notion — no
                // chain, or the chain's first member. A later `&&` member is
                // sequence-anchored yet runs only if its predecessor
                // succeeded, and the §4.4 refinement must never discharge
                // that RUN doubt (Task 4 review, CRITICAL 3).
                let always_runs = c.chain.as_ref().map_or(true, |ch| ch.idx == 0);
                ordered.push((*n, c, kind, prog, lang, head, always_runs))
            }
            (crate::syntax::Order::Unordered, true)
                if c.chain
                    .as_ref()
                    .is_some_and(|ch| chain_first.contains_key(&ch.id)) =>
            {
                deferred.push((c, kind, prog, lang, head));
            }
            _ => unplaceable = true,
        }
    }
    for (c, kind, prog, lang, head) in deferred {
        let n = c
            .chain
            .as_ref()
            .and_then(|ch| chain_first.get(&ch.id).copied())
            .expect("membership checked above");
        ordered.push((n, c, kind, prog, lang, head, false));
    }
    // Position order first; within one statement, chain order — an or-tail
    // mover shares its chain's statement position with ordered siblings.
    ordered.sort_by_key(|(n, c, ..)| (*n, c.chain.as_ref().map(|ch| ch.idx).unwrap_or(0)));

    // Build stores each mover's COMPOSABLE destination, not a composed
    // state: certification is reader-relative (design §4.2), so the same
    // events answer one reader as a certified singleton chain and another
    // as unions — `base_at` does that walk.
    let mut events: Vec<TimelineEvent> = Vec::new();
    for (n, c, kind, prog, lang, head, run_certain) in ordered {
        // Classify the arguments on their RESOLVED text, never the raw
        // token. The scanner keeps the quotes it found, so `cd "-"` arrives
        // as the three characters `"-"`: it is not equal to `-` and it does
        // not start with `-`, so reading it raw made it a relative DIRECTORY
        // named `-`, and `cd "-" && echo x > f.txt` composed a base that does
        // not exist and ALLOWED, while the shell went to OLDPWD — a place
        // named nowhere in the command. The same raw read made a quoted flag
        // (`cd "-P" <dir>`) the destination and never looked at the real path
        // after it. Resolving first is the §8 chain these tokens were missing.
        let effective = crate::guards::effective_args(prog, c);
        let mut unread_destination = effective
            .unread
            .iter()
            .any(|index| !effective.padding.contains(index));
        let args: Vec<String> = effective
            .values
            .iter()
            .enumerate()
            .filter(|(index, _)| !effective.padding.contains(index))
            .map(|(index, arg)| {
                if lang == "python"
                    && !c.expandable_args.contains(&index)
                    && !crate::guards::is_safe_python_chdir_literal(arg)
                {
                    unread_destination = true;
                    crate::python::MARKER.to_string()
                } else {
                    resolve(c, arg)
                }
            })
            .collect();
        // ONE candidate walk per directory change, stored with the event —
        // it builds a merged option list and classifies every token, so
        // running it per read would be work nobody needs.
        let cands = dir_change_candidates(&args, prog);
        // A visibly-bound CDPATH turns a relative, un-dotted destination
        // into a search key: the shell consults every CDPATH member before
        // the current directory, so the composed base can be a place the
        // shell never went. Dotted and absolute spellings bypass the search
        // and stay composable.
        let cdpath_hit = cdpath_bound
            && kind == crate::guards::DirChangeKind::Stated
            && matches!(
                &cands,
                Ok(list) if list.len() == 1
                    && is_relative(&list[0])
                    && drive_relative(&list[0]).is_none()
                    && !list[0].starts_with('.')
            );
        events.push(TimelineEvent {
            n,
            chain: c.chain.clone(),
            dest: EventDest::Real {
                kind,
                args,
                cands,
                lang: lang.to_string(),
                head,
                unreadable: unread_destination || cdpath_hit,
            },
            run_certain,
        });
    }
    for (pn, pchain, child, treatment) in extra {
        events.push(TimelineEvent {
            n: *pn,
            chain: *pchain,
            dest: EventDest::BodyAnchor { scope: *child, treatment: *treatment },
            // The movers' own always-runs notion, verbatim: no chain, or
            // the chain's first member. An anchor position that provably
            // runs is what lets a Brace/CondList body's end compose as an
            // ordinary unconditional mover's would (§3.3) — the walk's
            // replace arm reads this bit and unions without it.
            run_certain: pchain.as_ref().map_or(true, |ch| ch.idx == 0),
        });
    }
    // `base_at`'s walk composes in vector order, so position order (and
    // chain order within one statement) is the invariant this list carries.
    events.sort_by_key(|e| (e.n, e.chain.as_ref().map(|ch| ch.idx).unwrap_or(0)));
    CdTimeline { events, unplaceable, home: home.map(String::from), chain_first, final_member }
}

/// Does the MOVER's effect fold into this command's base? (M2.130, design
/// §6.3.) The question is not "did the mover come first" — the walk already
/// answered that — but "does THIS command running prove the mover ran and
/// succeeded".
///
/// Two ways it does. An UNCONDITIONAL mover always folds: it has no chain, or
/// it is the first member of one, so nothing had to succeed for it to run
/// (`cd d; echo x > f` keeps today's answer, and so does every ordinary
/// sequence). Otherwise both have to be in the same and-or chain, and the
/// mover has to sit inside the run of members whose success this command's
/// own execution certifies: at or after `and_run_from`, and before this
/// command's own index. `and_run_from` is where a `||` link reset the run, so
/// `ls && cd d || echo x > f` fails this test exactly as it should — the
/// write runs when the `cd` FAILED.
///
/// Everything else is an honest Unknown rather than a guess in either
/// direction: a command after a `;` restart does not imply the conditional
/// mover before it ran, and vouch cannot see which way it went.
/// `pub` so the corpus measurement asks THIS function rather than
/// re-deriving the rule: two copies of a fold rule drifting apart is how a
/// measurement ends up describing a judgement nobody makes.
pub fn folds_into(
    mover: Option<&crate::syntax::ChainPos>,
    cmd: Option<&crate::syntax::ChainPos>,
) -> bool {
    let Some(m) = mover else {
        return true;
    };
    if m.idx == 0 {
        return true;
    }
    match cmd {
        Some(c) => c.id == m.id && m.idx >= c.and_run_from && m.idx < c.idx,
        None => false,
    }
}

/// A destination, once vouch has worked out which directory it lands in.
enum Placed {
    At(String),
    /// vouch cannot say where. Carries the cause, in the prompt's words.
    Nowhere(String),
}

/// Put a destination in the directory it lands in. Absolute destinations do
/// not depend on it and are returned as they are.
fn place(t: &str, base: &CdState) -> Placed {
    // `C:name` is drive-RELATIVE: it names the current directory ON drive C,
    // which is this line's own directory only when the line stands on that
    // drive. Answered HERE rather than at one caller, because every consumer
    // of `is_relative` — a redirect, a directory-change destination, a
    // run-dir flag's value, a program's declared write — asks the same
    // question and a rule living at one of them silently folds the others'
    // drive-relative paths into whatever place they happen to have (found by
    // the task review, measured as four corpus rows moving toward allow).
    if let Some((letter, rest)) = drive_relative(t) {
        return match base {
            CdState::Known(d)
                if d.as_bytes().first().map(|b| (*b as char).to_ascii_uppercase())
                    == Some(letter.to_ascii_uppercase()) =>
            {
                Placed::At(join(d, &rest))
            }
            // A proven place on ANOTHER drive says nothing about where this
            // lands, and neither does no place at all. The drive ROOT is the
            // one answer it is definitely not (M2.131.2).
            _ => Placed::Nowhere(DRIVE_RELATIVE.to_string()),
        };
    }
    if !is_relative(t) {
        return Placed::At(t.to_string());
    }
    match base {
        CdState::Known(d) => Placed::At(join(d, t)),
        CdState::Unknown(cause) => Placed::Nowhere(cause.clone()),
        // No directory to resolve against and nothing that made it
        // unknowable: judge the path as written, as vouch always has.
        CdState::NoDirectory => Placed::At(t.to_string()),
    }
}

fn join(dir: &str, rel: &str) -> String {
    format!("{}/{}", dir.trim_end_matches('/').replace('\\', "/"), rel)
}

/// The program whose declared write a destination is — name, verb, and the
/// verb's second word. `None` for a redirect, which belongs to the shell and
/// is never judged by a write scope.
///
/// One alias, because the placed destinations and the unplaceable ones carry
/// exactly the same triple and are matched against the same `[[write.scope]]`
/// rule: two spellings of it could only drift apart.
type By = Option<(String, crate::guards::VerbWord, crate::guards::SecondWord)>;

struct TargetEntry<'a> {
    target: String,
    provenance: Option<String>,
    by: By,
    clang: &'a str,
    cmd_head: Option<String>,
    prefix_assigns: Option<Vec<String>>,
    env_assigns: Option<std::collections::HashMap<String, Option<String>>>,
}

fn find_unresolved_variables(t: &str) -> Vec<String> {
    let mut vars = Vec::new();
    let chars: Vec<char> = t.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '$' {
            i += 1;
            if i < chars.len() && chars[i] == '{' {
                i += 1;
                let start = i;
                while i < chars.len() && chars[i] != '}' {
                    i += 1;
                }
                let name: String = chars[start..i].iter().collect();
                if !name.is_empty() && !vars.contains(&name) {
                    vars.push(name);
                }
                if i < chars.len() && chars[i] == '}' {
                    i += 1;
                }
            } else {
                let start = i;
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                let name: String = chars[start..i].iter().collect();
                if !name.is_empty() && !vars.contains(&name) {
                    vars.push(name);
                }
            }
        } else if chars[i] == '%' && cfg!(windows) {
            i += 1;
            let start = i;
            while i < chars.len() && chars[i] != '%' {
                i += 1;
            }
            let name: String = chars[start..i].iter().collect();
            if !name.is_empty() && !vars.contains(&name) {
                vars.push(name);
            }
            if i < chars.len() && chars[i] == '%' {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    vars
}

enum ScopeFor<'a> {
    Rule(&'a crate::config::WriteScope),
    Unprovable(&'a crate::config::WriteScope, String),
}

fn scope_for<'a>(scopes: &'a [crate::config::WriteScope], by: &By) -> Option<ScopeFor<'a>> {
    let (head, sub, then) = by.as_ref()?;
    for scope in scopes {
        match scope.match_command(head, sub, then) {
            crate::config::ScopeMatch::Names => return Some(ScopeFor::Rule(scope)),
            // Scope order is decision-bearing: the first entry that could
            // govern this command must stop the walk even when its verb is
            // unreadable. Continuing could hand the command to a later,
            // wider scope and manufacture a grant from uncertainty.
            crate::config::ScopeMatch::Unprovable(cause) => {
                return Some(ScopeFor::Unprovable(scope, cause));
            }
            crate::config::ScopeMatch::DoesNotName => {}
        }
    }
    None
}

/// A destination the walk could not place, with everything a prompt about it
/// needs — not just the prompt.
///
/// The generic `unresolved_path` text is still built where the miss is found,
/// but a `[[write.scope]]` rule words this case its own way (spec prompt
/// table, "write scope, target unprovable") and cannot reuse that text: it
/// names `lang.<lang>.constructs.unresolved_path` as the way to stop
/// asking, and that setting does not turn a scoped program's prompt off —
/// a scope RESTRICTS, so it applies until vouch can prove the write lands
/// inside its trees. A prompt naming an off-switch that does not switch it
/// off is the M2.12 defect class, so the ingredients travel and the scoped
/// sentence is built from them.
struct Unplaced<'a> {
    /// The `unresolved_path` prompt, used when no scope claims this write.
    /// Already built with the OCCURRENCE's own language (the `lang` field
    /// below), not the host's — `where_it_lands`/`which_token` bake the
    /// naming into the text itself, so the value has to be right at the
    /// point this struct is built, not fixed up later.
    generic: String,
    /// Why the walk could not place it, in the words a prompt uses.
    cause: String,
    /// What was being placed, when there is something to name.
    what: Option<String>,
    /// The program whose declared write this is.
    by: By,
    /// The OCCURRENCE that produced this unplaceable write — the same
    /// `all_langs[i]`-else-host resolution `targets`'s fourth member uses,
    /// carried here for the same reason: `construct_setting_for` must read
    /// the setting that decides for the occurrence that actually raised
    /// this, not the whole line's host language (M2.79 review, Important).
    lang: &'a str,
}

/// The prompt for a write a `[[write.scope]]` rule governs and vouch could not
/// resolve. It names the rule — the scope is why an unprovable destination
/// matters here — and keeps the walk's own cause, because saying a place is
/// unprovable without saying what made it unprovable leaves the operator no
/// move to make.
///
/// Both unprovable shapes come here: a destination no directory can be found
/// for, and one that still holds a variable after every expansion. They differ
/// only in the cause.
///
/// `decided_by` is the setting whose action OVERTOOK the scope's own ask —
/// `unresolved_path` set to deny, or `write.default` doing the same in the arm
/// that reads it. When one did, it is the decider and the prompt says so: the
/// scope is still why an unprovable destination matters here, but taking the
/// program out of `[[write.scope]]` would not lift a refusal the scope did not
/// make, and offering that as the remedy is a prompt naming an off-switch that
/// does not switch it off (§5, the M2.12 defect class).
fn scope_unprovable(
    rule: &crate::config::WriteScope,
    cause: &str,
    what: Option<&str>,
    decided_by: Option<(&str, Action)>,
) -> String {
    let mut r = format!(
        "vouch stopped on: write scope\n  \
         [[write.scope]] limits {} to {}, and vouch cannot prove this write lands inside \
         them — {cause}\n",
        rule.programs.join(", "),
        rule.only_under.join(", ")
    );
    if let Some(w) = what {
        r.push_str(&format!("  what vouch was placing: {w}\n"));
    }
    match decided_by {
        Some((setting, a)) => r.push_str(&format!(
            "  what decided this: {setting} is \"{}\", which is stricter than the ask the \
             scope alone would give — taking the program out of [[write.scope]] would not \
             change it\n  \
             to change that, set {setting} to a less strict action, or spell the destination \
             so vouch can place it",
            action_word(a)
        )),
        None => r.push_str(
            "  to change that, run the command where vouch can place its destination, spell \
             that destination in full, or take the program out of [[write.scope]]",
        ),
    }
    r
}

/// The prompt for a write whose DIRECTORY vouch cannot name.
fn where_it_lands(lang: &str, cause: &str, path: Option<&str>) -> String {
    let mut r = format!(
        "vouch stopped on: unresolved_path\n  \
         what that means: vouch cannot tell which directory this command's \
         writes land in — {cause}\n"
    );
    if let Some(p) = path {
        r.push_str(&format!("  the relative path: {p}\n"));
    }
    r.push_str(&format!(
        "  to allow this permanently, set lang.{lang}.constructs.unresolved_path = \"allow\"\n  \
         that setting applies to EVERY command using this, from now on\n  \
         guards still apply — allowing this does not allow what a command does"
    ));
    r
}

/// The prompt for a write whose ARGUMENT vouch cannot pick out: a token the
/// knowledge file does not describe sits where the destination is counted
/// from, so the count and the order after it prove nothing.
fn which_token(lang: &str, flag: &str, sub: &str) -> String {
    format!(
        "vouch stopped on: unresolved_path\n  \
         what that means: vouch cannot tell which argument is the destination — \
         '{flag}' after '{sub}' is not described\n  \
         to allow this permanently, set lang.{lang}.constructs.unresolved_path = \"allow\"\n  \
         that setting applies to EVERY command using this, from now on\n  \
         guards still apply — allowing this does not allow what a command does"
    )
}

/// The file a colon-bearing local destination actually writes: on NTFS
/// `notes.txt:hidden` is an alternate data stream ATTACHED to `notes.txt`, so
/// the file the write rules have to answer about is the part before the colon
/// (M2.131.4). `None` when the path carries no such colon — the drive prefix
/// (`C:/…`) is not one, and neither is a path with no colon at all.
///
/// Applied to the COMPOSED destination, after the run place has been folded
/// in, so the drive prefix is always at the front where this can skip it.
fn stream_base(p: &str) -> Option<String> {
    let q = p.replace('\\', "/");
    let start = if drive_absolute(&q) { 2 } else { 0 };
    q[start..].find(':').map(|i| q[..start + i].to_string())
}

/// True when a path has no root and so depends on the working directory.
fn is_relative(p: &str) -> bool {
    let p = p.replace('\\', "/");
    if p.starts_with('/') || p.starts_with('~') || p.starts_with('$') {
        return false;
    }
    // `C:/…` or a bare `C:` — but NOT `C:name`, which is drive-RELATIVE: it
    // names the current directory ON that drive, which is neither the drive
    // root nor necessarily this line's own directory. Reading it as absolute
    // silently rewrote `C:name` to `C:/name` and judged a write to the root
    // of the drive (M2.131.2).
    !drive_absolute(&p)
}

/// `C:/x`, `C:\x` or a bare `C:`: a path anchored at a named drive.
fn drive_absolute(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() >= 2
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b.len() == 2 || b[2] == b'/' || b[2] == b'\\')
}

/// The drive letter of a DRIVE-RELATIVE spelling (`C:name`) and the rest of
/// it. `None` for anything else, drive-absolute paths included.
fn drive_relative(p: &str) -> Option<(char, String)> {
    let q = p.replace('\\', "/");
    let b = q.as_bytes();
    if b.len() > 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] != b'/' {
        return Some((b[0] as char, q[2..].to_string()));
    }
    None
}

/// True for an scp/rsync destination on another machine: `[user@]host:path`.
///
/// Not a local file, so the local path rules have nothing to say about it.
/// Distinguishing it from `C:/…` matters: a Windows drive is also `letter`
/// followed by a colon, but it is exactly one letter.
fn is_remote_spec(p: &str) -> bool {
    let p = p.replace('\\', "/");
    match p.find(':') {
        // One character before the colon is a drive letter, not a host.
        Some(i) if i > 1 => {
            let host = &p[..i];
            !host.contains('/') && !host.is_empty()
        }
        _ => false,
    }
}

// Both of these moved to `paths` when `only_under` started expanding and
// comparing the same grammar (M2.46) — one expansion and one tree comparison
// for [write], [protected] and a place-scoped entry alike. They stay here as
// the names the file's own path rules already read by, since the two are
// almost always written together (`expand(...).is_some_and(|p| glob_match(…))`).
fn glob_match(pattern: &str, path: &str) -> bool {
    crate::paths::glob_match(pattern, path)
}

fn expand(pattern: &str, home: &str, project_root: Option<&str>) -> Option<String> {
    crate::paths::expand_pattern(pattern, home, project_root)
}

/// A protected path spelled out inside a block of text, or None.
///
/// Compares on the canonical form of the path, so `~/.claude/settings.json`,
/// `$HOME/...`, `C:/Users/...` and backslashes all match the same rule. This is
/// text matching and makes no claim about what the surrounding code does — only
/// that the file vouch protects is named in something vouch cannot read.
fn mentions_protected(
    cfg: &Config,
    home: &str,
    project_root: Option<&str>,
    text: &str,
) -> Option<String> {
    // Normalising the HAYSTACK does not work: `normalize` rewrites a leading
    // `~` or `/c/`, and the path here sits in the middle of a line of code. So
    // the NEEDLE is expanded into the spellings it can appear as, and each is
    // searched for literally.
    let hay = text.to_lowercase();
    let hay_slash = hay.replace('\\', "/");
    for prot in &cfg.protected {
        let Some(p) = expand(prot, home, project_root) else {
            continue;
        };
        let canon = p.to_lowercase();
        let home_l = home.replace('\\', "/").to_lowercase();
        let mut forms = vec![canon.clone()];
        if let Some(rest) = canon.strip_prefix(&home_l) {
            let rest = rest.trim_start_matches('/');
            for prefix in ["~/", "$home/", "${home}/", "$env:userprofile/", "%userprofile%/"] {
                forms.push(format!("{prefix}{rest}"));
            }
        }
        // The MSYS mirror: `C:/x` also appears as `/c/x`.
        if canon.len() > 2 && canon.as_bytes()[1] == b':' {
            forms.push(format!("/{}/{}", &canon[..1], &canon[3..]));
        }
        if forms.iter().any(|f| hay_slash.contains(f)) {
            return Some(p);
        }
    }
    None
}

/// One written path, judged by the write rules.
///
/// The program is unknown here on purpose: a file tool (`Write`, `Edit`) and a
/// shell redirect have no program for a `[[write.scope]]` `programs` list to
/// match, so both go through this and neither meets the scope slot.
pub fn decide_file(cfg: &Config, home: &str, project_root: Option<&str>, target: &str) -> Decision {
    decide_file_for(cfg, home, project_root, target, None)
}

/// The same, told which program produced the write.
///
/// `program` is `(head, subcommand, the subcommand's second word)` —
/// `("git", Some("init"), Absent)`, `("git", Some("worktree"), Word("add"))` —
/// and is `Some` only for a destination the knowledge file says that program
/// writes to. That is the whole of what a `[[write.scope]]` rule governs: the
/// program's DECLARED writes, not every write on the line (spec §Per-program
/// write scope).
pub fn decide_file_for(
    cfg: &Config,
    home: &str,
    project_root: Option<&str>,
    target: &str,
    program: Option<(&str, Option<&str>, &crate::guards::SecondWord)>,
) -> Decision {
    let owned = program.map(|(head, sub, then)| {
        (
            head.to_string(),
            sub.map(|s| crate::guards::VerbWord::Word(s.to_string()))
                .unwrap_or(crate::guards::VerbWord::Absent),
            then.clone(),
        )
    });
    decide_file_for_by(cfg, home, project_root, target, owned.as_ref())
}

fn decide_file_for_by(
    cfg: &Config,
    home: &str,
    project_root: Option<&str>,
    target: &str,
    program: Option<&(String, crate::guards::VerbWord, crate::guards::SecondWord)>,
) -> Decision {
    let textual = normalize(target, home);
    let real = normalize(&resolve_links(&textual), home);

    // THE ONE HARD-CODED RULE. Files that control vouch itself are protected by
    // identity, checked before any allow rule, with no setting that opens them.
    for prot in &cfg.protected {
        if let Some(p) = expand(prot, home, project_root) {
            if crate::paths::paths_eq(&p, &textual) || crate::paths::paths_eq(&p, &real) {
                return Decision::Ask(format!(
                    "{PROTECTED_FILE_LINE}\n  {p}\n  \
                     this file controls vouch itself, so no write.allow_paths entry can \
                     open it — the protected list is checked first and wins\n  \
                     the only way to change that is to take this path out of \
                     [protected] in your own config, deliberately"
                ));
            }
        }
    }

    // The write wall: `deny_paths` and `ask_paths` are checked before any
    // allow rule, deny first so an inner deny inside an outer ask still
    // refuses. Neither offers `write.allow_paths` as a way out — the reason
    // says the only fix is to edit the wall itself.
    for (list, name) in [
        (&cfg.write.deny_paths, "write.deny_paths"),
        (&cfg.write.ask_paths, "write.ask_paths"),
    ] {
        for pat in list.iter() {
            if let Some(p) = expand(pat, home, project_root) {
                if glob_match(&p, &real) || glob_match(&p, &textual) {
                    let reason = format!(
                        "{WRITE_WALL_LINE}\n  {real}\n  \
                         {name} covers this tree ({pat}) — no allow rule is consulted for it\n  \
                         the only way to change that is to remove the entry from {name} in your config"
                    );
                    return if name == "write.deny_paths" {
                        Decision::Deny(reason)
                    } else {
                        Decision::Ask(reason)
                    };
                }
            }
        }
    }

    // A `[[write.scope]]` rule for the program that produced this write. It
    // sits after the wall and before `allow_paths` (spec §Precedence step 4),
    // and it answers ALONE: under its `only_under` trees allow, anywhere else
    // ask, with `write.allow_paths` never consulted for this program. That is
    // what makes a scope a narrowing and never a widening — the global allow
    // list cannot reopen what the scope refused, and the scope cannot borrow
    // the global list to allow something its own trees do not cover.
    //
    // The link-target check below belongs to `allow_paths` (it compares the
    // written form against the resolved one in that list), so it is skipped
    // here for the same reason `allow_paths` itself is: the comparison is
    // against `real`, which is the resolved path, so an alias into the trees
    // is judged by where it lands.
    if let Some(by) = program {
        match scope_for(&cfg.write.scope, &Some(by.clone())) {
            Some(ScopeFor::Rule(rule)) => {
                let head = &by.0;
                for pat in &rule.only_under {
                    if let Some(p) = expand(pat, home, project_root) {
                        if glob_match(&p, &real) {
                            return Decision::Allow(format!(
                                "inside the write.scope trees for {head} ({p})"
                            ));
                        }
                    }
                }
                return Decision::Ask(format!(
                    "vouch stopped on: write scope\n  {real}\n  \
                     [[write.scope]] limits {} to {} — this destination is outside them, and \
                     write.allow_paths is not consulted for a scoped program\n  \
                     to change that, add the tree to that entry's `only_under`, or take the \
                     program out of [[write.scope]]",
                    rule.programs.join(", "),
                    rule.only_under.join(", ")
                ));
            }
            Some(ScopeFor::Unprovable(rule, cause)) => {
                return Decision::Ask(scope_unprovable(rule, &cause, Some(&real), None));
            }
            None => {}
        }
    }

    if real != textual {
        let appeared = cfg
            .write
            .allow_paths
            .iter()
            .any(|pat| expand(pat, home, project_root).is_some_and(|p| glob_match(&p, &textual)));
        let really = cfg
            .write
            .allow_paths
            .iter()
            .any(|pat| expand(pat, home, project_root).is_some_and(|p| glob_match(&p, &real)));
        if appeared && !really {
            let advice = suggest_write_advice(&real);
            return Decision::Ask(format!(
                "vouch stopped on: link target outside allowed area\n  \
                 written as: {textual}\n  actually:   {real}\n  \
                 {advice}"
            ));
        }
    }

    for pat in &cfg.write.allow_paths {
        if let Some(p) = expand(pat, home, project_root) {
            if glob_match(&p, &real) {
                return Decision::Allow(format!("inside allowed area {p}"));
            }
        }
    }

    let advice = suggest_write_advice(&real);
    act(
        cfg.write.default,
        format!(
            "vouch stopped on: path outside every allowed area\n  {real}\n  \
             {advice}"
        ),
    )
}

fn is_root_parent(parent: &str) -> bool {
    let p = parent.trim_end_matches('/');
    if p.is_empty() {
        return true;
    }
    if p.len() == 2 && p.as_bytes()[0].is_ascii_alphabetic() && p.as_bytes()[1] == b':' {
        return true;
    }
    false
}

pub fn suggest_write_advice(real: &str) -> String {
    let parent = real.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    if is_root_parent(parent) {
        format!(
            "to allow this permanently, add to write.allow_paths: \"{real}\"\n  \
             (note: allowing the containing directory would open the entire filesystem or drive to writes)"
        )
    } else {
        format!(
            "to allow this permanently, add to write.allow_paths: \"{real}\"\n  \
             or to allow this directory: \"{parent}/**\""
        )
    }
}

pub fn decide_read(
    cfg: &Config,
    home: &str,
    project_root: Option<&str>,
    target: &str,
) -> Decision {
    let textual = normalize(target, home);
    let real = normalize(&resolve_links(&textual), home);

    // 1. Check read.deny_paths first
    for pat in &cfg.read.deny_paths {
        if let Some(p) = expand(pat, home, project_root) {
            if glob_match(&p, &real) || glob_match(&p, &textual) {
                return Decision::Deny(format!(
                    "vouch stopped on: read of sensitive file\n  \
                     {real}\n  \
                     read.deny_paths covers this tree ({pat}) — reading is refused outright\n  \
                     the only way to change that is to remove the entry from read.deny_paths in your config"
                ));
            }
        }
    }

    // 2. Check read.ask_paths second
    for pat in &cfg.read.ask_paths {
        if let Some(p) = expand(pat, home, project_root) {
            if glob_match(&p, &real) || glob_match(&p, &textual) {
                return Decision::Ask(format!(
                    "vouch stopped on: read of sensitive file\n  \
                     {real}\n  \
                     read.ask_paths covers this tree ({pat}) — reading this file exposes credentials to the transcript\n  \
                     to allow reading this permanently, remove the pattern from read.ask_paths in your config"
                ));
            }
        }
    }

    // 3. Fallback to read.default
    act(
        cfg.read.default,
        format!(
            "vouch stopped on: read not allowed by default\n  \
             {real}\n  \
             read.default is set to '{}' in your config",
            match cfg.read.default {
                Action::Allow => "allow",
                Action::Ask => "ask",
                Action::Deny => "deny",
            }
        ),
    )
}

// --- Back-compat wrappers so existing tests and callers keep working ---------

pub fn decide_bash(cfg: &Config, cmd: &str) -> Decision {
    decide_command(cfg, "bash", cmd)
}

pub fn decide_powershell(cfg: &Config, cmd: &str) -> Decision {
    decide_command(cfg, "powershell", cmd)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `ExpandedWrappers::constructs`/`Expanded::constructs` land empty in
    /// this change — no producer exists yet (T9/T15 add one) — so nothing in
    /// the public `decide_*` surface can drive `fold_expansion_constructs`
    /// today. This pushes a synthetic `(key, detail)` pair through it
    /// directly, proving the routing itself: an unset key asks and names
    /// itself as the setting that would turn the prompt off, carrying the
    /// detail text along.
    #[test]
    fn fold_expansion_constructs_routes_a_synthetic_entry_into_worst() {
        let cfg = crate::config::load("version = 1\n[lang.bash]\ndefault = \"allow\"\n")
            .expect("config parses");
        let mut worst: Option<(Action, String)> = None;
        let mut grants: Vec<String> = Vec::new();
        let constructs =
            vec![("dynamic_command".to_string(), "sample detail text".to_string(), None)];
        fold_expansion_constructs(&cfg, "bash", &constructs, &mut worst, &mut grants);
        let (a, reason) = worst.expect("a construct with no configured action still asks");
        assert_eq!(a, Action::Ask);
        assert!(reason.contains("dynamic_command"), "reason: {reason}");
        assert!(reason.contains("sample detail text"), "reason: {reason}");
        assert!(grants.is_empty(), "an ask must not also record a grant: {grants:?}");
    }

    /// Same routing, with the key configured to allow — the channel must
    /// read the operator's setting rather than hard-coding Ask, and it has
    /// to record WHY in `grants`: `worst` drops an Allow reason on the floor
    /// (see `construct_grant`'s doc), so an allowed construct that never
    /// reaches `grants` would fall back to the generic "allowed by vouch
    /// policy" and the setting that actually decided the line goes unnamed.
    #[test]
    fn fold_expansion_constructs_respects_a_configured_action() {
        let cfg = crate::config::load(
            "version = 1\n[lang.bash]\ndefault = \"allow\"\n\
             [lang.bash.constructs]\ndynamic_command = \"allow\"\n",
        )
        .expect("config parses");
        let mut worst: Option<(Action, String)> = None;
        let mut grants: Vec<String> = Vec::new();
        let constructs =
            vec![("dynamic_command".to_string(), "sample detail text".to_string(), None)];
        fold_expansion_constructs(&cfg, "bash", &constructs, &mut worst, &mut grants);
        let (a, _) = worst.expect("routing still records the outcome");
        assert_eq!(a, Action::Allow);
        assert!(
            grants.iter().any(|g| g.contains("dynamic_command")),
            "an allowed construct must record what allowed it: {grants:?}"
        );
    }

    /// The `Some(lang)` override (`unreadable_language`'s own carried
    /// language) wins over the host `lang` argument, both for which setting
    /// decides and for which setting the reason names (M2.79/M2.73).
    #[test]
    fn fold_expansion_constructs_routes_to_the_carried_language_when_one_is_given() {
        let cfg = crate::config::load(
            "version = 1\n[lang.bash]\ndefault = \"allow\"\n\
             [lang.cmd]\ndefault = \"allow\"\n\
             [lang.cmd.constructs]\nunreadable_language = \"allow\"\n",
        )
        .expect("config parses");
        let mut worst: Option<(Action, String)> = None;
        let mut grants: Vec<String> = Vec::new();
        let constructs = vec![(
            "unreadable_language".to_string(),
            "sample detail text".to_string(),
            Some("cmd".to_string()),
        )];
        fold_expansion_constructs(&cfg, "bash", &constructs, &mut worst, &mut grants);
        let (a, _) = worst.expect("routing still records the outcome");
        assert_eq!(a, Action::Allow, "the carried language's setting did not decide");
        assert!(
            grants.iter().any(|g| g.contains("lang.cmd.constructs.unreadable_language")),
            "the host language was named instead of the carried one: {grants:?}"
        );
    }

    #[test]
    fn wins_reason_slot_prioritizes_higher_rank_then_specificity() {
        // Deny beats Ask regardless of specificity
        assert!(wins_reason_slot(
            Action::Deny,
            "vouch stopped on: unmodeled_command",
            &Some((Action::Ask, "vouch stopped on: /protected (protection)".into()))
        ));
        assert!(!wins_reason_slot(
            Action::Ask,
            "vouch stopped on: /protected (protection)",
            &Some((Action::Deny, "vouch stopped on: unmodeled_command".into()))
        ));

        // Protection ask beats guard ask
        let prot = format!("{PROTECTED_FILE_LINE}\n  /etc/vouch/config.toml");
        let guard = "vouch stopped on: delete_recursive (guard)\n  what that means: rm -r";
        assert!(wins_reason_slot(
            Action::Ask,
            &prot,
            &Some((Action::Ask, guard.into()))
        ));
        assert!(!wins_reason_slot(
            Action::Ask,
            guard,
            &Some((Action::Ask, prot.clone()))
        ));

        // Guard ask beats by-reference diagnostic
        let by_ref = "vouch stopped on: callable_argument\n  by reference: python:os.chdir";
        assert!(wins_reason_slot(
            Action::Ask,
            guard,
            &Some((Action::Ask, by_ref.into()))
        ));
        assert!(!wins_reason_slot(
            Action::Ask,
            by_ref,
            &Some((Action::Ask, guard.into()))
        ));

        // By-reference diagnostic beats generic write policy ask
        let write_ask = "vouch stopped on: path outside every allowed area\n  C:/out.txt\n  to allow this permanently, add to write.allow_paths";
        assert!(wins_reason_slot(
            Action::Ask,
            by_ref,
            &Some((Action::Ask, write_ask.into()))
        ));
        assert!(!wins_reason_slot(
            Action::Ask,
            write_ask,
            &Some((Action::Ask, by_ref.into()))
        ));

        // Policy ask beats construct ask
        let construct_ask = "vouch stopped on: subshell\n  what that means: ...";
        assert!(wins_reason_slot(
            Action::Ask,
            write_ask,
            &Some((Action::Ask, construct_ask.into()))
        ));

        // Equal specificity: held reason stays (first writer wins among equals)
        let construct_2 = "vouch stopped on: redirect\n  what that means: ...";
        assert!(!wins_reason_slot(
            Action::Ask,
            construct_2,
            &Some((Action::Ask, construct_ask.into()))
        ));
    }
}
