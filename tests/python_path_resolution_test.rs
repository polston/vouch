mod common;

use common::t;
use std::time::Instant;
use vouch::config::Config;
use vouch::engine::{decide_command_at_with_knowledge, decide_command_in_unknown_dir};
use vouch::guards::{in_effect, load, Knowledge};
use vouch::knowledge::merge;
use vouch::protocol::Decision;

const HOME: &str = "C:/Users/dev";

fn work_root() -> String {
    t("/tmp/work")
}

fn w(template: &str) -> String {
    template.replace("$W", &work_root())
}

fn test_config() -> Config {
    let work = work_root();
    vouch::config::load(&format!(
        r#"
version = 1

[write]
default = "ask"
allow_paths = ["{work}/**", "C:/work/**", "C:/tmp/allowed/**"]
deny_paths = ["/etc/shadow", "C:/etc/shadow"]

[protected]
paths = ["/etc/passwd", "C:/etc/passwd", "C:/protected/**"]

[lang.bash]
default = "allow"
[lang.bash.constructs]
unmodeled_command = "ask"
unresolved_path = "ask"
dynamic_command = "ask"
evaluated_input = "ask"

[lang.python]
default = "allow"
[lang.python.constructs]
unmodeled_command = "ask"
unresolved_path = "ask"
dynamic_call = "ask"
rebound_name = "ask"
evaluated_input = "ask"
parse_failure = "ask"
callback_argument = "ask"
callable_argument = "ask"
unmodeled_import = "ask"
"#
    ))
    .expect("test config loads")
}

fn decide_py(src: &str, cwd: Option<&str>) -> Decision {
    decide_py_with(in_effect(), &test_config(), src, cwd)
}

fn decide_py_with(kb: &Knowledge, cfg: &Config, src: &str, cwd: Option<&str>) -> Decision {
    decide_command_at_with_knowledge(cfg, "python", src, Some(HOME), None, cwd, Some(kb))
}

fn decide_bash(cmd: &str, cwd: Option<&str>) -> Decision {
    decide_command_at_with_knowledge(
        &test_config(),
        "bash",
        cmd,
        Some(HOME),
        None,
        cwd,
        Some(in_effect()),
    )
}

fn assert_allow(src: &str, cwd: Option<&str>) {
    match decide_py(src, cwd) {
        Decision::Allow(_) => {}
        other => panic!("expected Allow for:\n{src}\ngot: {other:?}"),
    }
}

fn assert_not_allow(src: &str, cwd: Option<&str>) -> Decision {
    let d = decide_py(src, cwd);
    assert!(
        !matches!(d, Decision::Allow(_)),
        "expected Ask/Deny (NEVER Allow) for:\n{src}\ngot: {d:?}"
    );
    d
}

fn assert_ask_contains(src: &str, cwd: Option<&str>, needle: &str) {
    match decide_py(src, cwd) {
        Decision::Ask(reason) => assert!(
            reason.contains(needle),
            "expected Ask containing {needle:?} for:\n{src}\ngot: {reason}"
        ),
        other => panic!("expected Ask({needle:?}) for:\n{src}\ngot: {other:?}"),
    }
}

#[test]
fn positive_local_bindings_and_path_compositions_allow() {
    let cwd = work_root();
    let cases = [
        // Local vars + write methods
        "from pathlib import Path\np = Path('$W/out.txt')\np.write_text('ok')",
        "from pathlib import Path\np = Path('$W/out.bin')\np.write_bytes(b'ok')",
        "from pathlib import Path\nd = Path('$W/sub')\nd.mkdir(parents=True, exist_ok=True)",
        "from pathlib import Path\np = Path('$W/old.txt')\np.unlink()",
        "from pathlib import Path\np = Path('$W/f.txt')\np.chmod(0o644)",
        "from pathlib import Path\np = Path('$W/f.txt')\np.touch()",
        "from pathlib import Path\nd = Path('$W/empty')\nd.rmdir()",
        // Multi-arg Path, truediv, __rtruediv__, joinpath (standalone & chained)
        "from pathlib import Path\nPath('$W', 'a', 'b.txt').write_text('ok')",
        "from pathlib import Path\nroot = Path('$W')\n(root / 'sub' / 'out.txt').write_text('ok')",
        "from pathlib import Path\n('$W' / Path('out.txt')).write_text('ok')",
        "from pathlib import Path\np = Path('$W').joinpath('a', 'b.txt')\np.write_text('ok')",
        "from pathlib import Path\n(Path('$W') / 'a').joinpath('b.txt').write_text('ok')",
        // os.path.join with open & shutil.copy*
        "import os\np = os.path.join('$W', 'a', 'b.txt')\nopen(p, 'w')",
        "import os, shutil\np = os.path.join('$W', 'a', 'b.txt')\nshutil.copy2(unknown_src, p)",
        "import os, shutil\np = os.path.join('$W', 'a', 'b.txt')\nshutil.copyfile(unknown_src, p)",
        "import os, shutil\np = os.path.join('$W', 'a', 'dst')\nshutil.copytree(unknown_src, p)",
        // str(p) and unformatted f-string
        "from pathlib import Path\ns = str(Path('$W/out.txt'))\nopen(s, 'w')",
        "from pathlib import Path\nroot = Path('$W')\nopen(f'{root}/out.txt', 'w')",
        // Straight-line reassignment & self-reassignment
        "from pathlib import Path\np = Path('$W/a.txt')\np.write_text('1')\np = Path('$W/b.txt')\np.write_text('2')",
        "from pathlib import Path\np = Path('$W')\np = p / 'sub'\np = p / 'out.txt'\np.write_text('ok')",
        // AnnAssign, exact-arity tuple destructuring, local binding inside def
        "from pathlib import Path\np: Path = Path('$W/out.txt')\np.write_text('ok')",
        "from pathlib import Path\na, b = Path('$W/a.txt'), Path('$W/b.txt')\na.write_text('1')\nb.write_text('2')",
        "from pathlib import Path\ndef helper():\n    p = Path('$W/out.txt')\n    p.write_text('ok')",
        // Immutable reuse after method calls (straight-line, if, try/except)
        "from pathlib import Path\np = Path('$W/f.txt')\np.read_text()\np.write_text('ok')",
        "from pathlib import Path\nd = Path('$W/dir')\nd.mkdir(exist_ok=True)\n(d / 'f.txt').write_text('ok')",
        "from pathlib import Path\nd = Path('$W/dir')\nd.mkdir()\nd.joinpath('f.txt').write_text('ok')",
        "from pathlib import Path\nd = Path('$W/dir')\nif cond:\n    d.mkdir()\n(d / 'f.txt').write_text('ok')",
        "from pathlib import Path\nd = Path('$W/dir')\ntry:\n    d.mkdir()\nexcept Exception:\n    pass\n(d / 'f.txt').write_text('ok')",
        // .parent & chained .parent
        "from pathlib import Path\np = Path('$W/sub/out.txt')\np.parent.mkdir(parents=True, exist_ok=True)\np.write_text('ok')",
        "from pathlib import Path\np = Path('$W/a/b/out.txt')\np.parent.parent.mkdir(exist_ok=True)",
        "from pathlib import Path\np = Path('$W/a/out.txt')\np.parent.joinpath('sibling.txt').write_text('ok')",
        // Keyword args & open read mode outside allow_paths
        "from pathlib import Path\np = Path('$W/out.txt')\nopen(file=p, mode='w')",
        "from pathlib import Path\np = Path('/etc/hostname')\nopen(p, mode='r')",
        "import shutil\nfrom pathlib import Path\np = Path('$W/out.txt')\nshutil.copy2(src=unknown_src, dst=p)",
        // os.chdir with composed Path + relative write
        "import os\nfrom pathlib import Path\nd = Path('$W') / 'sub'\nos.chdir(d)\nPath('out.txt').write_text('ok')",
        // Relative write with known cwd under allow_paths
        "from pathlib import Path\n(Path() / 'out.txt').write_text('ok')",
        // Non-path string preservation (must NOT clobber regex/payload strings containing $, %)
        "import re\npat = '^foo$'\nre.search(pat, 'foo')",
        "from pathlib import Path\np = Path('$W/out.txt')\nbody = '$100 %s'\np.write_text(body)",
        // Indirect mutation of derived containers preserves immutable str / Path bindings
        "p = '$W/out.txt'\nlines = open(p).read().split('\\n')\nlines[0] = 'x'\nopen(p, 'w').write('\\n'.join(lines))",
        "import json\nfrom pathlib import Path\nroot = Path('$W')\ndata = json.loads((root / 'a.json').read_text())\ndata['k'] = 'v'\n(root / 'a.json').write_text(json.dumps(data))",
    ];
    for src in cases {
        assert_allow(&w(src), Some(&cwd));
    }

    // snippet_args composition through bash wrapper
    let bash_cmd = w(
        r#"python3 -c 'import sys; from pathlib import Path; (Path(sys.argv[1]) / "out.txt").write_text("ok")' $W"#,
    );
    let d = decide_bash(&bash_cmd, Some(&cwd));
    assert!(
        matches!(d, Decision::Allow(_)),
        "expected Allow for snippet_args path composition, got {d:?}"
    );
}

#[test]
fn security_negative_path_and_flavor_escapes_never_allow() {
    let cwd = work_root();
    // Absolute RHS discards LHS -> resolves to /etc/passwd (protected) or /etc/shadow (deny_paths)
    for src in [
        "from pathlib import Path\n(Path('$W') / '/etc/passwd').write_text('x')",
        "import os\nopen(os.path.join('$W', '/etc/passwd'), 'w')",
        "from pathlib import Path\nPath('$W').joinpath('a', '/etc/passwd').write_text('x')",
        "from pathlib import Path\nPath('$W', '/etc/passwd').write_text('x')",
    ] {
        let src = w(src);
        match decide_py(&src, Some(&cwd)) {
            Decision::Ask(reason) | Decision::Deny(reason) => assert!(
                reason.contains("passwd") && reason.to_lowercase().contains("protected"),
                "expected protected stop naming /etc/passwd for:\n{src}\ngot: {reason}"
            ),
            other => panic!(
                "expected protected Ask/Deny for absolute RHS override:\n{src}\ngot: {other:?}"
            ),
        }
    }
    match decide_py(&w("from pathlib import Path\n(Path('$W') / '/etc/shadow').write_text('x')"), Some(&cwd)) {
        Decision::Deny(reason) => assert!(reason.contains("shadow"), "{reason}"),
        other => panic!("expected Deny for deny_paths absolute RHS override, got: {other:?}"),
    }

    // Windows flavor overrides (D:/evil, /Windows/System32/x, //host/share/x)
    for src in [
        "from pathlib import PureWindowsPath\n(PureWindowsPath('C:/work') / 'D:/evil.txt').write_text('x')",
        "from pathlib import PureWindowsPath\n(PureWindowsPath('C:/work') / '/Windows/System32/x').write_text('x')",
        "from pathlib import PureWindowsPath\n(PureWindowsPath('C:/work') / '//host/share/x').write_text('x')",
        // POSIX flavor MUST NOT discard LHS on 'C:/tmp/allowed/ok' (even though C:/tmp/allowed/** is allowed!)
        "from pathlib import PurePosixPath\n(PurePosixPath('/etc') / 'C:/tmp/allowed/ok').write_text('x')",
        // Mixed flavor fails closed
        "from pathlib import PurePosixPath, PureWindowsPath\n(PurePosixPath('$W') / PureWindowsPath('out.txt')).write_text('x')",
    ] {
        assert_not_allow(&w(src), Some(&cwd));
    }

    // .. traversal, .parent over .., and .resolve()
    for src in [
        "from pathlib import Path\n(Path('$W') / '../outside.txt').write_text('x')",
        "import os\nopen(os.path.join('$W', '..', 'outside.txt'), 'w')",
        "from pathlib import Path\n(Path('$W/a/..').parent).write_text('x')",
        "from pathlib import Path\nPath('$W/f.txt').resolve().write_text('x')",
    ] {
        assert_not_allow(&w(src), Some(&cwd));
    }

    // Real filesystem symlink inside allowed temp dir pointing outside allow_paths
    #[cfg(unix)]
    {
        let dir = std::env::temp_dir().join(format!("vouch_symlink_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let allowed = dir.join("allowed");
        let outside = dir.join("outside");
        std::fs::create_dir_all(&allowed).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let link = allowed.join("escape");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let allowed_str = allowed.to_string_lossy().replace('\\', "/");
        let cfg = vouch::config::load(&format!(
            "version = 1\n[write]\ndefault = \"ask\"\nallow_paths = [\"{allowed_str}/**\"]\n[lang.python]\ndefault = \"allow\"\n[lang.python.constructs]\nunmodeled_command = \"ask\"\nunresolved_path = \"ask\"\n"
        ))
        .unwrap();
        let src = format!(
            "from pathlib import Path\n(Path('{allowed_str}') / 'escape' / 'evil.txt').write_text('x')"
        );
        let d = decide_py_with(in_effect(), &cfg, &src, Some(&allowed_str));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            !matches!(d, Decision::Allow(_)),
            "symlink escape must not allow, got {d:?}"
        );
    }

    // Cross-boundary shell syntax rejection (~, $, %, POSIX \, NUL)
    for src in [
        "from pathlib import Path\nPath('~/allowed/x').write_text('ok')",
        "from pathlib import Path\nPath('$W/$HOME').write_text('ok')",
        "import os\nopen(os.path.join('$W', '$ALLOWED'), 'w')",
        "from pathlib import Path\nPath('$W/%USERPROFILE%').write_text('ok')",
        "from pathlib import Path\nPath('$W/a\\x00b').write_text('ok')",
        "from pathlib import PurePosixPath\n(PurePosixPath('/etc') / '..\\\\tmp\\\\work\\\\x').write_text('ok')",
    ] {
        assert_ask_contains(&w(src), Some(&cwd), "unresolved_path");
    }
}

#[test]
fn security_negative_control_flow_mutation_and_walrus_fail_closed() {
    let cwd = work_root();
    let unresolved_cases = [
        // Divergent and one-sided branches
        "from pathlib import Path\nif cond:\n    p = Path('$W/a')\nelse:\n    p = Path('$W/b')\np.write_text('x')",
        "from pathlib import Path\nif cond:\n    p = Path('$W/a')\np.write_text('x')",
        // Loops (loop target and loop-mutated outer var)
        "from pathlib import Path\nfor p in [Path('$W/a'), Path('$W/b')]:\n    p.write_text('x')",
        "from pathlib import Path\np = Path('$W/a')\nfor i in xs:\n    p.write_text('x')\n    p = other",
        // try/except prefix mutation
        "from pathlib import Path\np = Path('$W/a')\ntry:\n    p = Path('/etc/passwd')\n    risky()\nexcept Exception:\n    p.write_text('x')",
        // with ... as target
        "from pathlib import Path\nwith Path('$W/a') as d:\n    d.write_text('x')",
        // Deferred bodies & function parameters
        "from pathlib import Path\np = Path('$W/a')\ndef f():\n    p.write_text('x')\np = Path('/etc/passwd')",
        "from pathlib import Path\np = Path('$W/a')\nfn = lambda: p.write_text('x')",
        "from pathlib import Path\np = Path('$W/a')\ng = (p.write_text('x') for _ in [1])",
        "def f(p):\n    p.write_text('x')",
        // Hard attribute mutation and AugAssign
        "from pathlib import Path\np = Path('$W/a')\np.attr = '/etc/passwd'\np.write_text('x')",
        "from pathlib import Path\np = Path('$W/a')\np /= 'sub'\np.write_text('x')",
        // Receiver-walrus swap inside call arguments
        "from pathlib import Path\np = Path('/etc/passwd')\np.write_text((p := Path('$W/safe')).read_text())",
        // Short-circuit walrus in BoolOp, Expr::If, and chained Compare
        "from pathlib import Path\np = Path('/etc/passwd')\n_ = cond and (p := Path('$W/safe'))\np.write_text('x')",
        "from pathlib import Path\np = Path('/etc/passwd')\n_ = (p := Path('$W/safe')) if cond else None\np.write_text('x')",
        "from pathlib import Path\np = Path('/etc/passwd')\n_ = 0 < x < (p := Path('$W/safe'))\np.write_text('x')",
    ];
    for src in unresolved_cases {
        assert_not_allow(&w(src), Some(&cwd));
    }

    // Rebound constructor name -> ASK: rebound_name (dynamic rebind) or unmodeled_command (callable alias)
    assert_ask_contains(
        &w("from pathlib import Path\nPath = get_fn()\nPath('$W/a')"),
        Some(&cwd),
        "rebound_name",
    );
    assert_ask_contains(
        &w("from pathlib import Path\nPath = evil\nPath('$W/a')"),
        Some(&cwd),
        "unmodeled_command",
    );
    assert_not_allow(
        &w("from pathlib import Path\nPath = evil\np = Path('$W/a')\np.write_text('x')"),
        Some(&cwd),
    );
}

#[test]
fn security_negative_syntax_receivers_containers_overlays_and_dos() {
    let cwd = work_root();
    // Invalid arity / syntax / operands -> fail closed
    for src in [
        "open(str(), 'w')",
        "open(str(b'$W/a', 'utf-8'), 'w')",
        "from pathlib import Path\nPath(*parts).write_text('x')",
        "import os\nopen(os.path.join(), 'w')",
        "from pathlib import Path\nPath(123).write_text('x')",
        "from pathlib import Path\nopen(Path('$W') + '/a', 'w')",
        "from pathlib import Path\np = Path('$W/a')\nopen(f'{p!r}', 'w')",
        "from pathlib import Path\np = Path('$W/a')\nopen(f'{p:>10}', 'w')",
        "import os\nos.path.basename('$W/x').write_text('hi')",
        "from pathlib import Path\np = Path('/etc/hostname')\nopen(p, dynamic_mode)",
    ] {
        assert_not_allow(&w(src), Some(&cwd));
    }

    // Relative path with unknown cwd -> unresolved_path
    match decide_command_in_unknown_dir(
        &test_config(),
        "python",
        "from pathlib import Path\nPath('out.txt').write_text('ok')",
        Some(HOME),
        None,
        "unknown cwd",
    ) {
        Decision::Ask(reason) => assert!(
            reason.contains("unresolved_path") || reason.contains("unknown cwd"),
            "expected unresolved_path/unknown cwd ask, got: {reason}"
        ),
        other => panic!("expected Ask for relative path under unknown cwd, got {other:?}"),
    }

    // os.rename(outside, allowed) -> must NOT allow (src is outside allow_paths)
    assert_not_allow(
        &w("import os\nfrom pathlib import Path\nos.rename(Path('/etc/hosts'), Path('$W/out.txt'))"),
        Some(&cwd),
    );

    // Unknown receiver for .joinpath -> unmodeled_command (receiver_from = ["path"])
    assert_ask_contains("x.joinpath('a')", Some(&cwd), "unmodeled_command");

    // Mutable container invalidation preserved (json.loads after method call or aliased mutation)
    assert_ask_contains(
        "import json\nvalue = json.loads('{}')\nvalue.get('first')\nprint(value.get('second'))",
        Some(&cwd),
        "unmodeled_command",
    );
    assert_ask_contains(
        "import json\nd = json.loads('{}')\nd2 = d\nd2['k'] = 'v'\nd.get('k')",
        Some(&cwd),
        "unmodeled_command",
    );
    assert_ask_contains(
        "a = [1, 2]\nb = a\nb[0] = 9\na.count(1)",
        Some(&cwd),
        "unmodeled_command",
    );

    // Overlay retraction: value_op = "none", immutable_result = false, value_attrs = {}
    let cfg = test_config();
    let base = in_effect().clone();

    let kb_no_op = merge(
        base.clone(),
        load("[[program]]\nmatch = [\"python:pathlib.Path\"]\nvalue_op = \"none\"\n").unwrap(),
    );
    assert!(
        !matches!(
            decide_py_with(
                &kb_no_op,
                &cfg,
                &w("from pathlib import Path\np = Path('$W/out.txt')\np.write_text('ok')"),
                Some(&cwd),
            ),
            Decision::Allow(_)
        ),
        "retracting value_op = \"none\" must stop Path resolution"
    );

    let kb_mut = merge(
        base.clone(),
        load("[[program]]\nmatch = [\"python:pathlib.Path\"]\nimmutable_result = false\n").unwrap(),
    );
    assert!(
        !matches!(
            decide_py_with(
                &kb_mut,
                &cfg,
                &w("from pathlib import Path\np = Path('$W/out.txt')\np.read_text()\np.write_text('ok')"),
                Some(&cwd),
            ),
            Decision::Allow(_)
        ),
        "retracting immutable_result = false must invalidate Path after method call"
    );

    let kb_no_attrs = merge(
        base,
        load("[[program]]\nmatch = [\"python:pathlib.Path\"]\nvalue_attrs = {}\n").unwrap(),
    );
    assert!(
        !matches!(
            decide_py_with(
                &kb_no_attrs,
                &cfg,
                &w("from pathlib import Path\np = Path('$W/sub/out.txt')\np.parent.mkdir(exist_ok=True)"),
                Some(&cwd),
            ),
            Decision::Allow(_)
        ),
        "retracting value_attrs = {{}} must stop .parent resolution"
    );

    // DoS budget: 40-line `p = p / p` chain finishes quickly and fails closed
    let mut chain = w("from pathlib import Path\np = Path('$W')\n");
    for _ in 0..40 {
        chain.push_str("p = p / p\n");
    }
    chain.push_str("p.write_text('x')\n");
    let started = Instant::now();
    let d = decide_py(&chain, Some(&cwd));
    let elapsed = started.elapsed();
    assert!(
        elapsed.as_millis() < 250,
        "40-line p = p / p took too long: {elapsed:?}"
    );
    match d {
        Decision::Ask(reason) => assert!(reason.contains("unresolved_path"), "{reason}"),
        other => panic!("expected Ask(unresolved_path) for DoS chain, got {other:?}"),
    }
}
