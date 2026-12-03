use vouch::python::parse;
use vouch::syntax::{CallArguments, Order, ValueOrigin};

mod common;

#[test]
fn the_registry_knows_python() {
    assert!(vouch::syntax::scanner_for("python").is_some());
}

// The per-command arrays stay parallel to `commands`. This scanner does not
// populate the input source — a python snippet's standard input is whatever
// the enclosing process was handed, so the answer belongs to the shell line
// above, not here — so every value is `Unknown`; the invariant under test is
// the length, not the content.
#[test]
fn the_per_command_arrays_stay_parallel_to_commands() {
    for src in ["print(1)", "import os\nos.remove('f')", "x = open('f'); x.read()"] {
        let p = parse(src).expect("scans");
        assert_eq!(p.input_source.len(), p.commands.len(), "input_source: {src}");
        assert_eq!(p.args_complete.len(), p.commands.len(), "args_complete: {src}");
    }
}

fn order_of(scan: &vouch::syntax::Scan, head: &str) -> Order {
    let index = scan
        .commands
        .iter()
        .position(|command| command.head == head)
        .unwrap_or_else(|| panic!("missing {head}: {:?}", scan.commands));
    scan.order[index].clone()
}

#[test]
fn linear_python_call_order_follows_evaluation_not_emission_traversal() {
    let scan = parse("first(); outer(inner()); last()").unwrap();
    assert_eq!(order_of(&scan, "python:first"), Order::Seq(0));
    assert_eq!(order_of(&scan, "python:inner"), Order::Seq(1));
    assert_eq!(order_of(&scan, "python:outer"), Order::Seq(2));
    assert_eq!(order_of(&scan, "python:last"), Order::Seq(3));
}

#[test]
fn conditional_and_loop_bodies_are_unordered_but_their_entry_expressions_are_linear() {
    let conditional = parse("before()\nif test():\n    branch()\nafter()").unwrap();
    assert_eq!(order_of(&conditional, "python:before"), Order::Seq(0));
    assert_eq!(order_of(&conditional, "python:test"), Order::Seq(1));
    assert_eq!(order_of(&conditional, "python:branch"), Order::Unordered);
    assert_eq!(order_of(&conditional, "python:after"), Order::Seq(2));

    let looped = parse("for item in source():\n    body()\nafter()").unwrap();
    assert_eq!(order_of(&looped, "python:source"), Order::Seq(0));
    assert_eq!(order_of(&looped, "python:body"), Order::Unordered);
    assert_eq!(order_of(&looped, "python:after"), Order::Seq(1));
}

#[test]
fn deferred_exceptional_and_comprehension_calls_are_unordered() {
    for (source, unordered) in [
        ("def later():\n    deferred()\nafter()", "python:deferred"),
        (
            "from __future__ import annotations\nvalue: deferred()\nafter()",
            "python:deferred",
        ),
        ("first() < second() < deferred()\nafter()", "python:deferred"),
        (
            "try:\n    attempted()\nexcept Exception:\n    handled()\nafter()",
            "python:attempted",
        ),
        ("[mapped(item) for item in items]\nafter()", "python:mapped"),
    ] {
        let scan = parse(source).unwrap();
        assert_eq!(order_of(&scan, unordered), Order::Unordered, "{source}");
        assert!(
            matches!(order_of(&scan, "python:after"), Order::Seq(_)),
            "{source}"
        );
    }
}

// --- API names stay in knowledge.toml, never in this scanner's code --------
//
// `src/python.rs`'s own module doc states the rule this test enforces: "NO
// API NAMES IN THIS FILE'S CODE" — what `shutil.rmtree` does is knowledge and
// lives in `knowledge.toml`, and a name embedded in `python.rs`'s SOURCE
// would be a rule that cannot be changed, inspected, or overridden without a
// rebuild. Nothing enforced that before this test. Scoped to `src/python.rs`
// ONLY — `src/guards.rs` legitimately carries the file-mode vocabulary
// ("mode", the mode charsets) as knowledge-DATA handling, and scanning it
// here would be a false positive, not a real leak.
//
// At this task the shipped knowledge has no `python:` match names yet (Task
// 11 ships them), so the loop below runs zero times and the test passes
// trivially — it is ARMED, not yet exercised by real data. The separate test
// below proves the underlying occurrence check actually distinguishes code
// from comments, so the armed-but-untested claim has evidence behind it.

/// Removes `//` line comments and `/* */` block comments from Rust source,
/// respecting string literals (so a `//` or `/*` written INSIDE a string
/// literal is not mistaken for a comment start). Not a full Rust tokenizer —
/// enough for a text scan whose only job is "was this name mentioned in
/// prose, or does it actually appear in executable-position code".
fn strip_rust_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut chars = src.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' {
            // Copy the whole string literal verbatim, including any `//` or
            // `/*` inside it, and honor `\"` so an escaped quote does not end
            // the literal early.
            out.push(c);
            while let Some(c2) = chars.next() {
                out.push(c2);
                if c2 == '\\' {
                    if let Some(escaped) = chars.next() {
                        out.push(escaped);
                    }
                    continue;
                }
                if c2 == '"' {
                    break;
                }
            }
            continue;
        }
        if c == '/' && chars.peek() == Some(&'/') {
            for c2 in chars.by_ref() {
                if c2 == '\n' {
                    out.push('\n');
                    break;
                }
            }
            continue;
        }
        if c == '/' && chars.peek() == Some(&'*') {
            chars.next(); // consume the '*'
            let mut prev = ' ';
            for c2 in chars.by_ref() {
                if prev == '*' && c2 == '/' {
                    break;
                }
                prev = c2;
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// Whether `name` appears anywhere in `src` OUTSIDE a comment, as a whole
/// word rather than a substring of something else.
///
/// A raw `.contains(name)` false-positived once real API names shipped:
/// `"eval"` is a substring of the construct name `"evaluated_input"`
/// (`src/python.rs`'s own `known_constructs` list), which is unrelated code,
/// not a hardcoded API name. Requiring a non-identifier character (or the
/// string edge) on both sides is what tells the two apart.
fn contains_as_literal(src: &str, name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let stripped = strip_rust_comments(src);
    let is_ident = |c: char| c.is_alphanumeric() || c == '_';
    stripped.match_indices(name).any(|(idx, m)| {
        let before_ok = stripped[..idx].chars().next_back().map_or(true, |c| !is_ident(c));
        let after_ok = stripped[idx + m.len()..].chars().next().map_or(true, |c| !is_ident(c));
        before_ok && after_ok
    })
}

/// Collects the CONTENTS of every string literal in `src` (comments already
/// stripped by the caller), dropping everything else — code, identifiers,
/// punctuation. Quote marks are not copied, and each literal's contents are
/// followed by a separator so two adjacent literals never blend into one
/// word (`"foo" "bar"` must not read as containing `foobar`). Escape
/// handling mirrors `strip_rust_comments`: `\"` does not end the literal
/// early, and the character following a backslash is copied as-is.
/// Both normal string literals (`"..."`) and raw string literals (`r"..."`,
/// `r#"..."#`) are recognized.
fn string_literal_contents(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let chars: Vec<char> = src.chars().collect();
    let len = chars.len();
    let mut i = 0;

    while i < len {
        // Raw string literal: r"...", r#"..."#, r##"..."##
        if chars[i] == 'r' && i + 1 < len && (chars[i + 1] == '"' || chars[i + 1] == '#') {
            let mut j = i + 1;
            while j < len && chars[j] == '#' {
                j += 1;
            }
            if j < len && chars[j] == '"' {
                let hashes = j - (i + 1);
                i = j + 1;
                let start = i;
                while i < len {
                    if chars[i] == '"' {
                        let mut match_hashes = 0;
                        while i + 1 + match_hashes < len && chars[i + 1 + match_hashes] == '#' && match_hashes < hashes {
                            match_hashes += 1;
                        }
                        if match_hashes == hashes {
                            for k in start..i {
                                out.push(chars[k]);
                            }
                            out.push('\n');
                            i += 1 + hashes;
                            break;
                        }
                    }
                    i += 1;
                }
                continue;
            }
        }

        // Standard string literal: "..."
        if chars[i] == '"' {
            i += 1;
            while i < len {
                if chars[i] == '\\' {
                    if i + 1 < len {
                        out.push(chars[i + 1]);
                        i += 2;
                        continue;
                    }
                }
                if chars[i] == '"' {
                    i += 1;
                    break;
                }
                out.push(chars[i]);
                i += 1;
            }
            out.push('\n');
            continue;
        }

        i += 1;
    }
    out
}

/// Truncate text at `#[cfg(test)]` outside of any string literals.
fn truncate_before_test_module(src: &str) -> &str {
    let chars: Vec<(usize, char)> = src.char_indices().collect();
    let len = chars.len();
    let mut i = 0;

    while i < len {
        if src[chars[i].0..].starts_with("#[cfg(test)]") {
            return &src[..chars[i].0];
        }

        // Raw string literal: skip over
        if chars[i].1 == 'r' && i + 1 < len && (chars[i + 1].1 == '"' || chars[i + 1].1 == '#') {
            let mut j = i + 1;
            while j < len && chars[j].1 == '#' {
                j += 1;
            }
            if j < len && chars[j].1 == '"' {
                let hashes = j - (i + 1);
                i = j + 1;
                while i < len {
                    if chars[i].1 == '"' {
                        let mut match_hashes = 0;
                        while i + 1 + match_hashes < len && chars[i + 1 + match_hashes].1 == '#' && match_hashes < hashes {
                            match_hashes += 1;
                        }
                        if match_hashes == hashes {
                            i += 1 + hashes;
                            break;
                        }
                    }
                    i += 1;
                }
                continue;
            }
        }

        // Standard string literal: skip over
        if chars[i].1 == '"' {
            i += 1;
            while i < len {
                if chars[i].1 == '\\' {
                    i += 2;
                    continue;
                }
                if chars[i].1 == '"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }

        i += 1;
    }
    src
}

/// Whether `name` appears as a whole word INSIDE A STRING LITERAL in `src`,
/// with the `#[cfg(test)]` module (the file's tail in this codebase)
/// excluded from the scan. Unlike `contains_as_literal`, ordinary Rust code
/// — identifiers, method calls, `&str` types — never matches; only text
/// between quote marks does, which is the shape a knowledge-file name
/// leaking into a hardcoded match-arm string would actually take.
fn contains_as_shipped_name(src: &str, name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let stripped = strip_rust_comments(src);
    let scanned = truncate_before_test_module(&stripped);
    let contents = string_literal_contents(scanned);
    let is_ident = |c: char| c.is_alphanumeric() || c == '_';
    contents.match_indices(name).any(|(idx, m)| {
        let before_ok = contents[..idx].chars().next_back().map_or(true, |c| !is_ident(c));
        let after_ok = contents[idx + m.len()..].chars().next().map_or(true, |c| !is_ident(c));
        before_ok && after_ok
    })
}

#[test]
fn the_literal_occurrence_check_fires_on_code_and_not_on_comments() {
    // Proves the mechanism the api-names test below relies on actually
    // distinguishes "mentioned in code" from "mentioned only in prose",
    // independent of whatever the shipped knowledge currently contains.
    let in_code = "let x = \"shutil.rmtree\";\n";
    assert!(contains_as_literal(in_code, "shutil.rmtree"), "must fire when the name is a real string literal");

    let in_line_comment = "// this module talks about shutil.rmtree in prose\nlet y = 1;\n";
    assert!(
        !contains_as_literal(in_line_comment, "shutil.rmtree"),
        "must NOT fire when the name only appears in a // comment"
    );

    let in_doc_comment = "/// explaining what shutil.rmtree does, in a block comment\nfn f() {}\n";
    assert!(
        !contains_as_literal(in_doc_comment, "shutil.rmtree"),
        "must NOT fire when the name only appears in a /* */ or /// comment"
    );
}

#[test]
fn literal_occurrence_check_recognizes_raw_string_literals() {
    let in_raw = "let x = r\"shutil.rmtree\";\n";
    assert!(contains_as_shipped_name(in_raw, "shutil.rmtree"), "must fire on raw string literal");

    let in_raw_hashes = "let x = r#\"shutil.rmtree\"#;\n";
    assert!(contains_as_shipped_name(in_raw_hashes, "shutil.rmtree"), "must fire on raw string literal with hashes");
}

#[test]
fn test_module_truncation_ignores_embedded_test_marker_in_string_literals() {
    let code_with_embedded_marker = "let marker = \"#[cfg(test)]\";\nlet actual = \"shutil.rmtree\";\n#[cfg(test)]\nlet dead = \"os.remove\";\n";
    assert!(
        contains_as_shipped_name(code_with_embedded_marker, "shutil.rmtree"),
        "must not prematurely truncate on #[cfg(test)] inside string literal"
    );
    assert!(
        !contains_as_shipped_name(code_with_embedded_marker, "os.remove"),
        "must truncate after the real #[cfg(test)] module header"
    );
}

#[test]
fn a_real_comment_only_mention_in_python_rs_does_not_trip_the_check() {
    // Not a synthetic sample: `shutil.rmtree` genuinely appears several times
    // in python.rs's own doc comments (explaining the very "no API names in
    // code" rule this test enforces) and nowhere in its actual code. If
    // comment-stripping were broken, this specific real name is exactly what
    // would false-positive against the real file.
    let src = include_str!("../src/python.rs");
    assert!(
        src.contains("shutil.rmtree"),
        "test premise false: shutil.rmtree no longer appears in python.rs at all"
    );
    assert!(
        !contains_as_literal(src, "shutil.rmtree"),
        "shutil.rmtree only appears in python.rs's comments; the check must not fire on it"
    );
}

#[test]
fn a_name_in_ordinary_rust_code_is_not_a_leak() {
    // .len() is code, not a string literal — the reworked check must not fire.
    assert!(!contains_as_shipped_name("let n = args.len();", "len"));
}

#[test]
fn a_name_inside_a_string_literal_is_a_leak() {
    assert!(contains_as_shipped_name(r#"let s = "shutil.rmtree";"#, "shutil.rmtree"));
}

#[test]
fn the_test_module_is_excluded_from_the_scan() {
    let src = "fn a() {}\n#[cfg(test)]\nmod tests { const S: &str = \"len\"; }";
    assert!(!contains_as_shipped_name(src, "len"));
}

#[test]
fn shipped_python_api_names_never_appear_as_literals_in_the_scanner_source() {
    let kb = common::shipped_kb();
    let api_names: Vec<String> = kb
        .program
        .iter()
        .flat_map(|p| p.match_names.iter())
        .filter_map(|m| m.strip_prefix("python:"))
        .map(|m| m.trim_start_matches('.').to_string())
        .filter(|m| !m.is_empty())
        .collect();

    let src = include_str!("../src/python.rs");
    assert!(
        src.contains("#[cfg(test)]"),
        "test premise false: src/python.rs no longer has a #[cfg(test)] marker, \
         so the scan below cannot truncate before its test module and would \
         silently scan un-truncated"
    );
    let offenders: Vec<&String> = api_names.iter().filter(|name| contains_as_shipped_name(src, name)).collect();

    assert!(
        offenders.is_empty(),
        "these python API names appear inside a string literal in src/python.rs, \
         which turns knowledge-file data into a hardcoded rule: {offenders:?}"
    );
}

#[test]
fn a_plain_call_becomes_a_prefixed_cmd() {
    let s = parse(r#"open("x.txt")"#).unwrap();
    assert_eq!(s.commands.len(), 1);
    assert_eq!(s.commands[0].head, "python:open");
    assert_eq!(s.commands[0].args, vec!["x.txt"]);
}

#[test]
fn a_dotted_module_call_keeps_the_module_path() {
    let s = parse("import os\nos.remove(\"f\")").unwrap();
    assert!(s.commands.iter().any(|c| c.head == "python:os.remove" && c.args == vec!["f"]));
}

#[test]
fn an_unresolvable_argument_occupies_its_position() {
    // os.rename(compute(), "C:/x") — position 1 must still be the destination.
    let s = parse("import os\nos.rename(compute(), \"C:/x\")").unwrap();
    let c = s.commands.iter().find(|c| c.head == "python:os.rename").unwrap();
    assert_eq!(c.args, vec!["$?", "C:/x"]);
}

#[test]
fn keyword_arguments_carry_their_name() {
    let s = parse(r#"open(file="x", mode="w")"#).unwrap();
    let c = s.commands.iter().find(|c| c.head == "python:open").unwrap();
    assert_eq!(c.args, vec!["file=x", "mode=w"]);
    assert_eq!(c.keyword_args, std::collections::HashSet::from([0, 1]));

    let positional = parse(r#"open("file=x")"#).unwrap();
    let c = positional
        .commands
        .iter()
        .find(|c| c.head == "python:open")
        .unwrap();
    assert!(c.keyword_args.is_empty());
}

#[test]
fn a_computed_callee_is_a_dynamic_call_construct() {
    let s = parse("d[\"k\"]()").unwrap();
    assert!(s.constructs.iter().any(|k| k == "dynamic_call"));
}

#[test]
fn a_parse_failure_is_err_never_an_empty_scan() {
    assert!(parse("def broken(:").is_err());
}

#[test]
fn indented_and_crlf_snippets_parse() {
    assert!(parse("    import os\r\n    os.getcwd()").is_ok());
}

#[test]
fn an_implicitly_concatenated_f_string_keeps_its_literal_prefix() {
    // "dir/" f"{d}.txt" is ONE Expr::FString value made of two PARTS: a
    // plain literal part and an f-string part. `FStringValue::elements()`
    // (what the module used before this fix) walks only the f-string
    // part's elements, so the plain "dir/" text is dropped with no marker
    // left behind — a stated value that is a silent truncation of the real
    // one.
    let s = parse(r#"open("dir/" f"{d}.txt")"#).unwrap();
    let c = s.commands.iter().find(|c| c.head == "python:open").unwrap();
    assert_eq!(c.args, vec!["dir/$?.txt"]);
}

#[test]
fn a_nameless_keyword_unpacking_leaves_a_marker() {
    // `**opts` is a `Keyword` node with `arg: None` — there is no name to
    // report a value under, but dropping it silently makes this call
    // indistinguishable from one that passed no keywords at all. Its own
    // sentinel, `"$**"` (task 2b fix round 2, roadmap M2.78) — distinct
    // from the ordinary unresolved-value marker `"$?"` — so a reader that
    // cares about the difference (`guards::callback_argument_used`) can
    // tell an unpack apart from an unresolvable value like `sys.stdin`,
    // which the two shared identically before this fix.
    let s = parse("open(p, **opts)").unwrap();
    let c = s.commands.iter().find(|c| c.head == "python:open").unwrap();
    assert_eq!(c.args, vec!["$?", "$**"]);
}

#[test]
fn a_variable_assigned_a_literal_resolves() {
    let s = parse("p = \"C:/work/x\"\nopen(p, \"w\")").unwrap();
    let c = s.commands.iter().find(|c| c.head == "python:open").unwrap();
    assert_eq!(c.args, vec!["C:/work/x", "w"]);
}

#[test]
fn an_import_alias_resolves_to_the_dotted_name() {
    let s = parse("import shutil as sh\nsh.rmtree(\"d\")").unwrap();
    assert!(s.commands.iter().any(|c| c.head == "python:shutil.rmtree"));
}

#[test]
fn a_from_import_resolves_the_bare_name() {
    let s = parse("from shutil import rmtree\nrmtree(\"d\")").unwrap();
    assert!(s.commands.iter().any(|c| c.head == "python:shutil.rmtree"));
}

#[test]
fn an_fstring_over_knowns_concatenates() {
    let s = parse("d = \"C:/out\"\nopen(f\"{d}/x.json\", \"w\")").unwrap();
    let c = s.commands.iter().find(|c| c.head == "python:open").unwrap();
    assert_eq!(c.args[0], "C:/out/x.json");
}

#[test]
fn plus_concatenation_of_literals_resolves() {
    let s = parse("d = \"C:/out\"\nopen(d + \"/x.json\", \"w\")").unwrap();
    let c = s.commands.iter().find(|c| c.head == "python:open").unwrap();
    assert_eq!(c.args[0], "C:/out/x.json");
}

#[test]
fn a_method_call_carries_its_receiver_as_argument_zero() {
    let s = parse("from pathlib import Path\nPath(\"C:/x\").write_text(\"hi\")").unwrap();
    let c = s.commands.iter().find(|c| c.head == "python:.write_text").unwrap();
    assert_eq!(c.args[0], "C:/x");
}

#[test]
fn an_unresolvable_receiver_is_a_marker_not_a_vanished_position() {
    // The reference branch dropped the receiver here, positions shifted,
    // and a writes="arg_0" entry had nothing to point at — a silent allow.
    let s = parse("p.mkdir()").unwrap();
    let c = s.commands.iter().find(|c| c.head == "python:.mkdir").unwrap();
    assert_eq!(c.args.len(), 1);
    assert!(c.args[0].starts_with('$'), "receiver must be a marker: {:?}", c.args);
}

#[test]
fn a_local_dict_method_is_a_method_not_a_module() {
    // `d.get(...)` with no `import d` must NOT become python:d.get —
    // the corpus has 621 snippets of `d.get` alone (branch census).
    let s = parse("d = {}\nd.get(\"k\")").unwrap();
    assert!(s.commands.iter().any(|c| c.head == "python:.get"));
    assert!(!s.commands.iter().any(|c| c.head == "python:d.get"));
}

#[test]
fn a_chained_method_calls_argument_is_not_mistaken_for_the_receiver() {
    // `p.with_suffix(".bak")` is a METHOD call, not a constructor: its one
    // string argument is a fragment the method transforms the receiver
    // with, not the receiver itself. Reading it as the receiver would
    // report a resolved-looking but wrong value (".bak" instead of the
    // actual, unresolvable, changed-suffix path).
    let s = parse("p.with_suffix(\".bak\").write_text(\"hi\")").unwrap();
    let c = s.commands.iter().find(|c| c.head == "python:.write_text").unwrap();
    assert_ne!(c.args[0], ".bak");
    assert!(c.args[0].starts_with('$'), "receiver must be a marker, not a fragment of the chain: {:?}", c.args);
}

fn producer(head: &str) -> ValueOrigin {
    ValueOrigin::Call {
        head: head.to_string(),
        receiver: None,
        arguments: CallArguments { positional: 1, ..CallArguments::default() },
    }
}

#[test]
fn a_producer_origin_flows_through_assignment_and_subscript() {
    let scan = parse("import json\npayload = json.loads('{}')\nalias = payload\nalias['name'].strip()").unwrap();
    let strip = scan.commands.iter().find(|cmd| cmd.head == "python:.strip").unwrap();

    assert_eq!(strip.receiver_origin, producer("python:json.loads"));
}

#[test]
fn iteration_binds_each_item_to_the_iterables_origin() {
    let scan = parse("import json\npayload = json.loads('[]')\nfor item in payload:\n    item.strip()").unwrap();
    let strip = scan.commands.iter().find(|cmd| cmd.head == "python:.strip").unwrap();

    assert_eq!(strip.receiver_origin, producer("python:json.loads"));
}

#[test]
fn a_pure_method_chain_keeps_the_producer_chain_structural() {
    let scan = parse("import json\njson.loads('{}').get('name').strip()").unwrap();
    let strip = scan.commands.iter().find(|cmd| cmd.head == "python:.strip").unwrap();

    assert_eq!(
        strip.receiver_origin,
        ValueOrigin::Call {
            head: "python:.get".to_string(),
            receiver: Some(Box::new(producer("python:json.loads"))),
            arguments: CallArguments { positional: 1, ..CallArguments::default() },
        }
    );
}

#[test]
fn a_call_origin_records_argument_shape_without_policy_names() {
    let scan = parse("source(*items, hook=callback, **options).get('name')").unwrap();
    let get = scan.commands.iter().find(|cmd| cmd.head == "python:.get").unwrap();

    assert_eq!(
        get.receiver_origin,
        ValueOrigin::Call {
            head: "python:source".to_string(),
            receiver: None,
            arguments: CallArguments {
                positional: 0,
                keywords: vec!["hook".to_string()],
                starred: true,
                keyword_unpack: true,
            },
        }
    );
}

#[test]
fn an_assigned_callable_alias_resolves_before_rebound_refusal() {
    let scan = parse("print = open\nprint('x.txt')").unwrap();

    assert!(scan.commands.iter().any(|cmd| cmd.head == "python:open"));
    assert!(!scan.constructs.iter().any(|construct| construct == "rebound_name"));
}

#[test]
fn an_assigned_bound_method_keeps_its_receiver_origin() {
    let scan = parse("import json\npayload = json.loads('{}')\nlookup = payload.get\nlookup('name')").unwrap();
    let lookup = scan.commands.iter().find(|cmd| cmd.head == "python:.get").unwrap();

    assert_eq!(lookup.receiver_origin, producer("python:json.loads"));
    assert_eq!(lookup.args.first().map(String::as_str), Some("$?"));
    assert!(!scan.constructs.iter().any(|construct| construct == "rebound_name"));
}

#[test]
fn a_literal_collection_is_a_known_aggregate_receiver() {
    let scan = parse("items = {'name': 'value'}\nitems.get('name')").unwrap();
    let get = scan.commands.iter().find(|cmd| cmd.head == "python:.get").unwrap();

    assert!(matches!(get.receiver_origin, ValueOrigin::Aggregate(_)));
}

#[test]
fn a_named_receiver_is_invalidated_after_a_method_may_mutate_it() {
    let scan = parse("import json\npayload = json.loads('{}')\npayload.clear()\npayload.get('name')").unwrap();
    let get = scan.commands.iter().find(|cmd| cmd.head == "python:.get").unwrap();

    assert!(
        matches!(get.receiver_origin, ValueOrigin::AfterMethod(_)),
        "expected AfterMethod wrapper on receiver after method call, got {:?}",
        get.receiver_origin
    );
    let kb = vouch::guards::in_effect();
    assert!(
        !vouch::guards::recognises(kb, get, "python", true),
        "mutable json.loads receiver must still be rejected by guards after method call"
    );
}
