//! Python parsing, for the code interpreters are handed inline.
//!
//! `python -c "…"` was opaque text until 2026-07-25: only the protected paths
//! were searched for inside it, so `python -c "shutil.rmtree('/c/work/x')"` was
//! ALLOW while `rm -rf /c/work/x` hit a declared guard. That was recorded as
//! "vouch has no Python parser", which is a thing not built, not a law.
//!
//! Backed by `ruff_python_parser` 0.0.8, pinned. This module was first
//! written against `rustpython-parser`; it is re-derived here against ruff's
//! AST and visitor shapes, which differ in several places worth naming once:
//! a call's arguments live under `arguments.args`/`arguments.keywords` rather
//! than flat on the call node, literals are their own `Expr` variants
//! (`StringLiteral`, `NumberLiteral`, `BooleanLiteral`, …) rather than one
//! `Constant` wrapper, and the generated `Visitor` trait exposes only
//! `visit_stmt`/`visit_expr` rather than one method per node kind.
//!
//! Rules for this module, the same ones the other scanners follow:
//!
//!   * A parse failure returns `Err`, NEVER an empty `Scan`. "I read this and
//!     found nothing" and "I could not read this" are different answers with
//!     different settings, and collapsing them is how an allow-list quietly
//!     becomes a deny-list.
//!   * NO API NAMES IN THIS FILE'S CODE. What `shutil.rmtree` does is
//!     knowledge and lives in `knowledge.toml` as `[[program]]` data, exactly
//!     like `cp` and `tar`. This module only turns Python syntax into the
//!     head+args shape the guards already match on. Naming one in a COMMENT
//!     to explain a rule is fine — naming one in a `match` arm is the defect,
//!     because a name in code is a rule that cannot be changed, inspected, or
//!     overridden without a rebuild. The only string literals below are
//!     Python SYNTAX or this scanner's own sentinels (the `python:`
//!     prefix; the `$?` unresolved-value marker and the `$**`
//!     nameless-unpack marker it hands downstream; the `?` unnameable-call
//!     and `!` rebound-name sentinels it consumes itself; and the
//!     construct names), never a library or function that vouch has an
//!     opinion on.
//!   * Walking descends by default. `Walk` overrides only `visit_stmt` and
//!     `visit_expr`, and both call the generated `walk_stmt`/`walk_expr`
//!     after recording what they came for — an unconsidered node kind is
//!     still WALKED rather than silently skipped, because the fallthrough is
//!     coverage, not blindness. A hand-written match would have the opposite
//!     default.
//!
//! What comes out: one `Cmd` per call, `head` being `python:` plus the dotted
//! callable name (`python:shutil.rmtree`, `python:open`) and `args` its
//! arguments in order, resolved to literal text where that is possible and
//! left holding the `$?`/`$name` marker where it is not — or `$**` for a
//! nameless `**` unpack, which is a slot with no readable text for a
//! different reason and is deliberately its own token. Non-literal path and
//! call expressions are also recorded structurally on `Cmd::arg_exprs` so
//! `guards` can evaluate knowledge-declared pure operations (`value_op`,
//! `value_attrs`, `immutable_result`) without baking any API names into this
//! scanner. That is deliberately
//! the same shape a shell command produces, so the snippet goes through the
//! existing guards, `written_paths`, and `[write]` rules rather than through
//! a second decision path of its own.

use ruff_python_ast as ast;
use ruff_python_ast::visitor::{self, Visitor};
use std::collections::HashMap;

pub use crate::syntax::{Cmd, Order, Scan};

/// Every construct this scanner can put in front of the user.
///
/// Python constructs are configured the same way bash's and PowerShell's
/// are: `[lang.python]` is a live config section, and each name below is
/// settable at `lang.python.constructs.<name>` — unset defaults to `ask`,
/// same as any other language. `criterion2_test` enumerates this list from
/// the scanner itself and checks every name, rather than trusting it.
pub const KNOWN_CONSTRUCTS: &[&str] = &[
    "parse_failure",
    "unmodeled_command",
    "dynamic_call",
    "unresolved_path",
    "evaluated_input",
    "wrap_depth_exceeded",
    "wrap_unlocated",
    "wrap_ambiguous",
    // `callback_argument` fires because a DESCRIBED function will invoke
    // what it was handed (`callback_argument_used`, declaration-driven).
    // `callable_argument` fires because vouch SAW a callable handed over
    // and could not resolve it or fully judge the entry it names
    // (`by_reference_invocations`'s `rule_unevaluable`, or
    // `unresolved_callback_argument` — observation-driven, M2.89).
    "callback_argument",
    "callable_argument",
    "rebound_name",
    "unreadable_language",
    "unread_verb",
    "unmodeled_import",
];

/// Standard library modules whose top-level import is inert (no external side effects).
pub const KNOWN_INERT_MODULES: &[&str] = &[
    "PIL",
    "__future__",
    "abc",
    "argparse",
    "array",
    "ast",
    "asyncio",
    "base64",
    "binascii",
    "bisect",
    "builtins",
    "bz2",
    "calendar",
    "cmath",
    "codecs",
    "collections",
    "colorsys",
    "concurrent",
    "configparser",
    "contextlib",
    "contextvars",
    "copy",
    "csv",
    "dataclasses",
    "datetime",
    "decimal",
    "difflib",
    "dis",
    "email",
    "enum",
    "errno",
    "exceptions",
    "fileinput",
    "fnmatch",
    "fractions",
    "functools",
    "gc",
    "genericpath",
    "getpass",
    "glob",
    "gzip",
    "hashlib",
    "heapq",
    "hmac",
    "html",
    "http",
    "importlib",
    "inspect",
    "io",
    "ipaddress",
    "itertools",
    "json",
    "linecache",
    "logging",
    "lzma",
    "math",
    "mimetypes",
    "multiprocessing",
    "ntpath",
    "numbers",
    "operator",
    "optparse",
    "os",
    "pathlib",
    "pickle",
    "pkgutil",
    "platform",
    "plistlib",
    "posixpath",
    "pprint",
    "queue",
    "quopri",
    "random",
    "re",
    "reprlib",
    "secrets",
    "select",
    "shlex",
    "shutil",
    "signal",
    "socket",
    "sqlite3",
    "stat",
    "statistics",
    "string",
    "struct",
    "subprocess",
    "sys",
    "tarfile",
    "tempfile",
    "textwrap",
    "threading",
    "time",
    "timeit",
    "token",
    "tokenize",
    "tomllib",
    "trace",
    "traceback",
    "tracemalloc",
    "types",
    "typing",
    "unicodedata",
    "unittest",
    "urllib",
    "uuid",
    "warnings",
    "weakref",
    "xml",
    "yaml",
    "zipfile",
    "zlib",
    "zoneinfo",
];

/// Returns true when `name` is a curated inert standard library module.
pub fn is_known_inert_module(name: &str) -> bool {
    KNOWN_INERT_MODULES.binary_search(&name).is_ok()
}

/// A call whose target vouch cannot name: `f()` where `f` is a parameter, or
/// a call on something built by an expression rather than a plain name.
/// What a Python call target expression resolved to as its invocation head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TargetHead {
    /// A named call head, e.g. "open", "os.mkdir", or ".write_text".
    Named(String),
    /// A dynamic or unnameable call head (e.g. `(f or g)()`, `x[0]()`).
    Unnameable,
    /// A name rebound within the snippet, which can no longer be trusted to
    /// match a knowledge entry.
    Rebound,
}

/// Marks a head as a Python call rather than a program name.
///
/// The knowledge file is not scoped by language — `del` is deliberately both
/// the cmd.exe command and the PowerShell alias. That works for names that
/// mean the same thing, and breaks for names that do not: an entry for
/// `open` would also claim the SHELL program `open` is recognised, which is
/// a false claim of exactly the kind CLAUDE.md §3 forbids, because it
/// launders an unknown into a known. Prefixing removes the possibility
/// rather than relying on nobody running `open` on a Mac.
const PREFIX: &str = "python:";

/// What an argument becomes when vouch cannot resolve it to text.
///
/// `pub(crate)` so `guards::effective_args` and `guards::written_paths` (the
/// python argument model, Task 7) push this exact value rather than a second
/// definition of the same literal — one source of truth for the marker every
/// downstream reader compares against.
pub(crate) const MARKER: &str = "$?";

/// What a nameless `**`-unpacking keyword argument (`f(**opts)`) becomes.
///
/// Distinct from `MARKER` on purpose (roadmap M2.78, task 2b fix round 2):
/// an unresolvable VALUE (an attribute access, a nested call) and a
/// nameless unpack both occupy a slot with no text vouch can read, but only
/// the unpack could be carrying an ARBITRARY set of keywords the call never
/// names — including a declared `callback_args` slot — so a reader that
/// cares about that possibility (`guards::callback_argument_used`) has to
/// tell the two apart. Before this constant existed they shared one marker
/// and could not be told apart at all: `json.load(**opts)` and
/// `json.load(x)` produced the identical single token.
///
/// Deliberately still `$`-prefixed, matching every other unresolved-value
/// spelling (`MARKER` itself, and a named marker like `$varname`) — every
/// site that already recognises "this text is unresolved" by testing for a
/// literal `$` (`src/engine.rs`'s write-target checks) keeps working on this
/// value without being told about it specifically. Sites that compare
/// against `MARKER` by EXACT equality do have to be told: see
/// `guards::effective_args`'s last-unambiguous-positional computation, which
/// would otherwise misclassify an unpack as an ordinary resolved positional
/// and stop folding a real `name=value` token that precedes it.
///
/// `pub(crate)` for the same reason as `MARKER`.
pub(crate) const UNPACK_MARKER: &str = "$**";

/// The dotted name of a callable, or `None` when it is not a plain dotted
/// path. `shutil.rmtree` and `os.path.join` come back whole; `d["k"]()` does
/// not, because there is no name to report.
fn dotted(e: &ast::Expr) -> Option<String> {
    match e {
        ast::Expr::Name(n) => Some(n.id.to_string()),
        ast::Expr::Attribute(a) => Some(format!("{}.{}", dotted(&a.value)?, a.attr)),
        _ => None,
    }
}

/// The plain name whose value a mutation target reaches through.
fn mutation_root(e: &ast::Expr) -> Option<&str> {
    match e {
        ast::Expr::Name(name) => Some(name.id.as_str()),
        ast::Expr::Attribute(attribute) => mutation_root(&attribute.value),
        ast::Expr::Subscript(subscript) => mutation_root(&subscript.value),
        ast::Expr::Starred(starred) => mutation_root(&starred.value),
        _ => None,
    }
}

fn binding_names(e: &ast::Expr, names: &mut std::collections::HashSet<String>) {
    match e {
        ast::Expr::Name(name) => {
            names.insert(name.id.to_string());
        }
        ast::Expr::Tuple(tuple) => tuple.elts.iter().for_each(|item| binding_names(item, names)),
        ast::Expr::List(list) => list.elts.iter().for_each(|item| binding_names(item, names)),
        ast::Expr::Starred(starred) => binding_names(&starred.value, names),
        _ => {}
    }
}

/// Whatever text a Python expression is known to evaluate to.
///
/// Resolution mirrors the shell path deliberately (CLAUDE.md §8: paths and
/// names get the SAME resolution): literals resolve, names assigned a
/// literal earlier in this same snippet resolve, and everything else keeps a
/// marker so it arrives at the engine as an UNRESOLVED value instead of a
/// confident answer. An f-string is the Python spelling of `"$d/x.json"` and
/// is treated as one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ArgumentValue {
    text: String,
    readable: bool,
    indexed: Option<crate::syntax::IndexedValueRef>,
    /// True for mutable container literals (`List`) so a method call on an
    /// alias clears cached container text while preserving immutable scalars.
    mutable: bool,
}

impl ArgumentValue {
    fn readable(text: impl Into<String>) -> Self {
        Self { text: text.into(), readable: true, indexed: None, mutable: false }
    }

    fn readable_mutable(text: impl Into<String>) -> Self {
        Self { text: text.into(), readable: true, indexed: None, mutable: true }
    }

    fn unread(text: impl Into<String>) -> Self {
        Self { text: text.into(), readable: false, indexed: None, mutable: false }
    }

    fn indexed(name: String, index: usize) -> Self {
        Self {
            text: MARKER.to_string(),
            readable: false,
            indexed: Some(crate::syntax::IndexedValueRef { name, index }),
            mutable: false,
        }
    }
}

/// Depth and node-count caps for structural `ValueExpr` trees so chained
/// self-reassignments (`p = p / p`) cannot blow up exponentially.
const MAX_EXPR_DEPTH: usize = 32;
const MAX_EXPR_NODES: usize = 128;

fn value_expr_metrics(expr: &crate::syntax::ValueExpr) -> (usize, usize) {
    use crate::syntax::ValueExpr;
    match expr {
        ValueExpr::Str(_) | ValueExpr::Indexed(_) => (1, 1),
        ValueExpr::StrAdd(l, r) | ValueExpr::TrueDiv(l, r) => {
            let (ld, ln) = value_expr_metrics(l);
            let (rd, rn) = value_expr_metrics(r);
            (1 + ld.max(rd), 1 + ln + rn)
        }
        ValueExpr::FString(parts) => {
            let mut max_d = 0;
            let mut nodes = 1;
            for part in parts {
                let (d, n) = value_expr_metrics(part);
                max_d = max_d.max(d);
                nodes += n;
            }
            (1 + max_d, nodes)
        }
        ValueExpr::Attr { base, .. } | ValueExpr::AfterMethod(base) => {
            let (d, n) = value_expr_metrics(base);
            (1 + d, 1 + n)
        }
        ValueExpr::Call { receiver, args, .. } => {
            let mut max_d = 0;
            let mut nodes = 1;
            if let Some(recv) = receiver {
                let (d, n) = value_expr_metrics(recv);
                max_d = max_d.max(d);
                nodes += n;
            }
            for arg in args {
                let (d, n) = value_expr_metrics(arg);
                max_d = max_d.max(d);
                nodes += n;
            }
            (1 + max_d, nodes)
        }
    }
}

fn within_expr_budget(expr: crate::syntax::ValueExpr) -> Option<crate::syntax::ValueExpr> {
    let (depth, nodes) = value_expr_metrics(&expr);
    if depth <= MAX_EXPR_DEPTH && nodes <= MAX_EXPR_NODES {
        Some(expr)
    } else {
        None
    }
}

fn value_origin_metrics(origin: &crate::syntax::ValueOrigin) -> (usize, usize) {
    use crate::syntax::ValueOrigin;
    match origin {
        ValueOrigin::Unknown | ValueOrigin::Literal => (1, 1),
        ValueOrigin::Aggregate(items) => {
            let mut max_d = 0;
            let mut nodes = 1;
            for item in items {
                let (d, n) = value_origin_metrics(item);
                max_d = max_d.max(d);
                nodes += n;
            }
            (1 + max_d, nodes)
        }
        ValueOrigin::TrueDiv(l, r) => {
            let (ld, ln) = value_origin_metrics(l);
            let (rd, rn) = value_origin_metrics(r);
            (1 + ld.max(rd), 1 + ln + rn)
        }
        ValueOrigin::Attr { base, .. } | ValueOrigin::AfterMethod(base) => {
            let (d, n) = value_origin_metrics(base);
            (1 + d, 1 + n)
        }
        ValueOrigin::Call { receiver, .. } => {
            if let Some(recv) = receiver {
                let (d, n) = value_origin_metrics(recv);
                (1 + d, 1 + n)
            } else {
                (1, 1)
            }
        }
    }
}

fn within_origin_budget(origin: crate::syntax::ValueOrigin) -> crate::syntax::ValueOrigin {
    let (depth, nodes) = value_origin_metrics(&origin);
    if depth <= MAX_EXPR_DEPTH && nodes <= MAX_EXPR_NODES {
        origin
    } else {
        crate::syntax::ValueOrigin::Unknown
    }
}

fn static_nonnegative_index(e: &ast::Expr) -> Option<usize> {
    match e {
        ast::Expr::NumberLiteral(number) => match &number.value {
            ast::Number::Int(value) => value.to_string().parse().ok(),
            _ => None,
        },
        ast::Expr::UnaryOp(unary) if matches!(unary.op, ast::UnaryOp::UAdd) => {
            let ast::Expr::NumberLiteral(number) = unary.operand.as_ref() else {
                return None;
            };
            let ast::Number::Int(value) = &number.value else {
                return None;
            };
            value.to_string().parse().ok()
        }
        _ => None,
    }
}

fn argument_value(
    e: &ast::Expr,
    assigned: &HashMap<String, ArgumentValue>,
) -> ArgumentValue {
    match e {
        ast::Expr::StringLiteral(s) => ArgumentValue::readable(s.value.to_str()),
        ast::Expr::NumberLiteral(n) => match &n.value {
            ast::Number::Int(i) => ArgumentValue::readable(i.to_string()),
            _ => ArgumentValue::unread(MARKER),
        },
        ast::Expr::BooleanLiteral(b) => ArgumentValue::readable(b.value.to_string()),
        ast::Expr::NoneLiteral(_) => ArgumentValue::readable("None"),
        // A name resolves to what it was assigned, or stays a marker.
        // Keeping the marker is the point: `open(p, "w")` where `p` came
        // from argv is a write to a path vouch cannot name, and saying so is
        // the honest answer.
        ast::Expr::Name(n) => assigned
            .get(n.id.as_str())
            .cloned()
            .unwrap_or_else(|| ArgumentValue::unread(MARKER)),
        ast::Expr::Subscript(subscript) => {
            match (dotted(&subscript.value), static_nonnegative_index(&subscript.slice)) {
                (Some(name), Some(index)) => ArgumentValue::indexed(name, index),
                _ => ArgumentValue::unread(MARKER),
            }
        }
        // f"{d}/x.json" — literal segments keep their text, the
        // interpolated ones become markers. An adjacent plain literal —
        // "dir/" f"{d}.txt" is ONE value made of two PARTS — has to be
        // walked at the part level: `FStringValue::elements()` iterates
        // only the f-string parts and silently drops a plain-literal part,
        // which would turn "dir/$d.txt" into "$d.txt" with no marker
        // showing the loss.
        ast::Expr::FString(f) => {
            let mut out = String::new();
            let mut readable = true;
            for part in f.value.iter() {
                match part {
                    ast::FStringPart::Literal(lit) => out.push_str(&lit.value),
                    ast::FStringPart::FString(fstring) => {
                        for el in &fstring.elements {
                            match el {
                                ast::InterpolatedStringElement::Literal(lit) => out.push_str(&lit.value),
                                ast::InterpolatedStringElement::Interpolation(interp) => {
                                    if interp.format_spec.is_some()
                                        || !matches!(interp.conversion, ast::ConversionFlag::None)
                                    {
                                        out.push_str(MARKER);
                                        readable = false;
                                    } else {
                                        let v = argument_value(&interp.expression, assigned);
                                        out.push_str(&v.text);
                                        readable &= v.readable;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            ArgumentValue { text: out, readable, indexed: None, mutable: false }
        }
        // `d + "/x.json"`. Only concatenation; any other operator is
        // arithmetic on something that is not a path.
        ast::Expr::BinOp(b) if matches!(b.op, ast::Operator::Add) => {
            let l = argument_value(&b.left, assigned);
            let r = argument_value(&b.right, assigned);
            ArgumentValue {
                text: format!("{}{}", l.text, r.text),
                readable: l.readable && r.readable,
                indexed: None,
                mutable: false,
            }
        }
        ast::Expr::List(list) => {
            let mut elements = Vec::new();
            let mut readable = true;
            for elt in &list.elts {
                let v = argument_value(elt, assigned);
                if !v.readable {
                    readable = false;
                    break;
                }
                elements.push(v.text);
            }
            if readable {
                match serde_json::to_string(&elements) {
                    Ok(json) => ArgumentValue::readable_mutable(json),
                    Err(_) => ArgumentValue::unread(MARKER),
                }
            } else {
                ArgumentValue::unread(MARKER)
            }
        }
        ast::Expr::Tuple(tuple) => {
            let mut elements = Vec::new();
            let mut readable = true;
            for elt in &tuple.elts {
                let v = argument_value(elt, assigned);
                if !v.readable {
                    readable = false;
                    break;
                }
                elements.push(v.text);
            }
            if readable {
                match serde_json::to_string(&elements) {
                    Ok(json) => ArgumentValue::readable(json),
                    Err(_) => ArgumentValue::unread(MARKER),
                }
            } else {
                ArgumentValue::unread(MARKER)
            }
        }
        _ => ArgumentValue::unread(MARKER),
    }
}

type CallKey = (u32, u32);

fn call_key(call: &ast::ExprCall) -> CallKey {
    (call.range.start().to_u32(), call.range.end().to_u32())
}

fn call_arguments(call: &ast::ExprCall) -> crate::syntax::CallArguments {
    let mut arguments = crate::syntax::CallArguments::default();
    for argument in &call.arguments.args {
        if matches!(argument, ast::Expr::Starred(_)) {
            arguments.starred = true;
        } else {
            arguments.positional += 1;
        }
    }
    for keyword in &call.arguments.keywords {
        match &keyword.arg {
            Some(name) => arguments.keywords.push(name.to_string()),
            None => arguments.keyword_unpack = true,
        }
    }
    arguments
}

/// The flow-sensitive facts the emitter cannot derive from one call node.
///
/// This pass knows only Python syntax: names, assignments, imports, calls,
/// collections, branches, and iteration. It never decides which callable is
/// pure or what an origin means; those claims remain in `knowledge.toml`.
#[derive(Debug, Default, Clone)]
struct FlowEnv {
    values: HashMap<String, crate::syntax::ValueOrigin>,
    exprs: HashMap<String, crate::syntax::ValueExpr>,
    assigned: HashMap<String, ArgumentValue>,
    imported: HashMap<String, String>,
    callable_aliases: HashMap<String, CallableRef>,
    /// Symmetric may-alias edges between local names. Branch joins union
    /// these edges because an alias on either path must invalidate both.
    aliases: HashMap<String, std::collections::HashSet<String>>,
}

#[derive(Debug, Clone, PartialEq)]
struct CallableRef {
    head: String,
    receiver: Option<crate::syntax::ValueOrigin>,
}

/// Flow-sensitive argument values captured at one call site in execution order.
#[derive(Default, Clone)]
struct ArgValues {
    receiver: Option<ArgumentValue>,
    positional: Vec<ArgumentValue>,
    keyword: HashMap<String, ArgumentValue>,
}

/// Flow-sensitive structural `ValueExpr` entries captured at one call site.
#[derive(Default, Clone)]
struct ArgExprs {
    receiver: Option<crate::syntax::ValueExpr>,
    positional: HashMap<usize, crate::syntax::ValueExpr>,
    keyword: HashMap<String, crate::syntax::ValueExpr>,
}

#[derive(Default)]
struct Flow {
    env: FlowEnv,
    poisoned: std::collections::HashSet<String>,
    receiver_origins: HashMap<CallKey, crate::syntax::ValueOrigin>,
    call_heads: HashMap<CallKey, CallableRef>,
    /// Per-call argument callables, keyed by the call's stable source range
    /// so traversal order cannot pair facts incorrectly. Positional entries
    /// are indexed into `node.arguments.args`; keyword entries are keyed by
    /// name. `Walk::call` maps both into its own argument index space rather
    /// than this pass duplicating that computation — one place decides what
    /// index an argument has.
    call_arg_callables: HashMap<CallKey, ArgCallables>,
    call_arg_values: HashMap<CallKey, ArgValues>,
    call_arg_exprs: HashMap<CallKey, ArgExprs>,
    call_results: HashMap<CallKey, crate::syntax::ValueOrigin>,
    call_value_exprs: HashMap<CallKey, crate::syntax::ValueExpr>,
}

/// Argument callables observed on one call, indexed the way the AST
/// presents them rather than the way `Walk` will later number them.
#[derive(Default, Clone)]
struct ArgCallables {
    positional: HashMap<usize, crate::syntax::CallableArg>,
    keyword: HashMap<String, crate::syntax::CallableArg>,
}

/// Execution order facts for effects whose meaning lives in knowledge.
///
/// This pass knows only syntax and call identity. A linear module-level call
/// gets its real Python evaluation position; a call below a conditional,
/// repeated, exceptional, or deferred boundary is deliberately unordered.
/// The engine decides later whether any call is a directory mover.
#[derive(Default)]
struct ExecutionOrder {
    calls: HashMap<CallKey, Order>,
    next: u32,
    unordered_depth: usize,
}

impl ExecutionOrder {
    fn unordered(&mut self, f: impl FnOnce(&mut Self)) {
        self.unordered_depth += 1;
        f(self);
        self.unordered_depth -= 1;
    }

    fn record(&mut self, call: &ast::ExprCall) {
        let order = if self.unordered_depth == 0 {
            let order = Order::Seq(self.next);
            self.next += 1;
            order
        } else {
            Order::Unordered
        };
        self.calls.insert(call_key(call), order);
    }
}

impl<'a> Visitor<'a> for ExecutionOrder {
    fn visit_stmt(&mut self, stmt: &'a ast::Stmt) {
        if self.unordered_depth > 0 {
            visitor::walk_stmt(self, stmt);
            return;
        }
        match stmt {
            ast::Stmt::If(statement) => {
                // The primary test runs exactly once when this statement is
                // reached. Every selected body and later clause is
                // conditional, so none receives a linear claim.
                self.visit_expr(&statement.test);
                self.unordered(|order| {
                    for body_stmt in &statement.body {
                        order.visit_stmt(body_stmt);
                    }
                    for clause in &statement.elif_else_clauses {
                        if let Some(test) = &clause.test {
                            order.visit_expr(test);
                        }
                        for body_stmt in &clause.body {
                            order.visit_stmt(body_stmt);
                        }
                    }
                });
            }
            ast::Stmt::For(statement) => {
                // The iterable expression is evaluated once before iteration;
                // body and else execution depend on iteration/control flow.
                self.visit_expr(&statement.iter);
                self.unordered(|order| {
                    for body_stmt in statement.body.iter().chain(&statement.orelse) {
                        order.visit_stmt(body_stmt);
                    }
                });
            }
            ast::Stmt::While(_)
            | ast::Stmt::Try(_)
            | ast::Stmt::With(_)
            | ast::Stmt::FunctionDef(_)
            | ast::Stmt::ClassDef(_)
            | ast::Stmt::TypeAlias(_)
            | ast::Stmt::AnnAssign(_)
            | ast::Stmt::Match(_) => {
                self.unordered(|order| visitor::walk_stmt(order, stmt));
            }
            _ => visitor::walk_stmt(self, stmt),
        }
    }

    fn visit_expr(&mut self, expr: &'a ast::Expr) {
        if let ast::Expr::Call(call) = expr {
            // Callable, receiver, and arguments are evaluated before the
            // invocation itself. Recording after descent gives nested calls
            // the positions Python actually executes first.
            visitor::walk_expr(self, expr);
            self.record(call);
            return;
        }
        match expr {
            ast::Expr::Lambda(_)
            | ast::Expr::ListComp(_)
            | ast::Expr::SetComp(_)
            | ast::Expr::DictComp(_)
            | ast::Expr::Generator(_)
            | ast::Expr::If(_)
            | ast::Expr::BoolOp(_)
            | ast::Expr::Compare(_)
            | ast::Expr::Await(_)
            | ast::Expr::Yield(_)
            | ast::Expr::YieldFrom(_) => {
                self.unordered(|order| visitor::walk_expr(order, expr));
            }
            _ => visitor::walk_expr(self, expr),
        }
    }
}

/// Names whose flow facts may change before an exception leaves a suite.
///
/// Split into hard mutations (imports, attribute/subscript writes, `AugAssign`,
/// `Delete` — which erase all bindings on the alias component) and method-call
/// receivers (which wrap origins/expressions in `AfterMethod` so `guards` can
/// preserve immutable `Path` values while still invalidating mutable containers).
#[derive(Default)]
struct ExceptionalHazards {
    hard_mutations: std::collections::HashSet<String>,
    method_receivers: std::collections::HashSet<String>,
}

#[derive(Default)]
struct ReferencedNames {
    names: std::collections::HashSet<String>,
}

impl<'a> Visitor<'a> for ReferencedNames {
    fn visit_expr(&mut self, expr: &'a ast::Expr) {
        if let ast::Expr::Name(name) = expr {
            self.names.insert(name.id.to_string());
        }
        visitor::walk_expr(self, expr);
    }
}

impl<'a> Visitor<'a> for ExceptionalHazards {
    fn visit_stmt(&mut self, stmt: &'a ast::Stmt) {
        match stmt {
            ast::Stmt::Import(import) => {
                for alias in &import.names {
                    let bound = alias.asname.as_ref().unwrap_or(&alias.name);
                    self.hard_mutations.insert(bound.to_string());
                }
            }
            ast::Stmt::ImportFrom(import) => {
                for alias in &import.names {
                    let bound = alias.asname.as_ref().unwrap_or(&alias.name);
                    self.hard_mutations.insert(bound.to_string());
                }
            }
            ast::Stmt::Assign(assign) => {
                for target in &assign.targets {
                    if matches!(target, ast::Expr::Attribute(_) | ast::Expr::Subscript(_)) {
                        if let Some(root) = mutation_root(target) {
                            self.hard_mutations.insert(root.to_string());
                        }
                    }
                }
            }
            ast::Stmt::AnnAssign(assign)
                if matches!(assign.target.as_ref(), ast::Expr::Attribute(_) | ast::Expr::Subscript(_)) =>
            {
                if let Some(root) = mutation_root(&assign.target) {
                    self.hard_mutations.insert(root.to_string());
                }
            }
            ast::Stmt::AugAssign(assign) => {
                if let Some(root) = mutation_root(&assign.target) {
                    self.hard_mutations.insert(root.to_string());
                }
            }
            ast::Stmt::Delete(statement) => {
                for target in &statement.targets {
                    if let Some(root) = mutation_root(target) {
                        self.hard_mutations.insert(root.to_string());
                    }
                }
            }
            _ => {}
        }
        visitor::walk_stmt(self, stmt);
    }

    fn visit_expr(&mut self, expr: &'a ast::Expr) {
        if let ast::Expr::Call(call) = expr {
            if let ast::Expr::Attribute(attribute) = call.func.as_ref() {
                if let Some(root) = mutation_root(&attribute.value) {
                    self.method_receivers.insert(root.to_string());
                }
            }
        }
        visitor::walk_expr(self, expr);
    }
}

impl Flow {
    fn alias_component(&self, name: &str) -> std::collections::HashSet<String> {
        let mut found = std::collections::HashSet::from([name.to_string()]);
        let mut pending = vec![name.to_string()];
        while let Some(current) = pending.pop() {
            for neighbor in self.env.aliases.get(&current).into_iter().flatten() {
                if found.insert(neighbor.clone()) {
                    pending.push(neighbor.clone());
                }
            }
        }
        found
    }

    fn detach_alias(&mut self, name: &str) {
        if let Some(neighbors) = self.env.aliases.remove(name) {
            for neighbor in neighbors {
                if let Some(edges) = self.env.aliases.get_mut(&neighbor) {
                    edges.remove(name);
                }
            }
        }
    }

    fn link_aliases(&mut self, names: &std::collections::HashSet<String>) {
        for name in names {
            let edges = self.env.aliases.entry(name.clone()).or_default();
            edges.extend(names.iter().filter(|other| *other != name).cloned());
        }
    }

    fn clear_name(&mut self, name: &str) {
        self.detach_alias(name);
        self.env.values.remove(name);
        self.env.exprs.remove(name);
        self.env.assigned.remove(name);
        self.env.imported.remove(name);
        self.env.callable_aliases.remove(name);
    }

    fn is_immutable_scalar_binding(&self, name: &str) -> bool {
        matches!(
            self.env.values.get(name),
            Some(crate::syntax::ValueOrigin::Literal)
        ) && self.env.assigned.get(name).is_some_and(|v| !v.mutable && v.readable)
    }

    fn invalidate_alias_component(&mut self, name: &str) {
        for alias in self.alias_component(name) {
            if alias == name {
                self.env.values.remove(&alias);
                self.env.exprs.remove(&alias);
                self.env.assigned.remove(&alias);
                self.env.imported.remove(&alias);
                self.env.callable_aliases.remove(&alias);
            } else {
                // Indirect mutation through an alias cannot rebind `alias` and
                // cannot mutate an immutable object (`Path`, `str`, etc.).
                // Demoting via `AfterMethod` keeps mutable objects (`dict`,
                // `list`, `json.loads(...)`) fail-closed in `guards` while
                // preserving provably immutable values.
                if let Some(origin) = self.env.values.get_mut(&alias) {
                    let wrapped = std::mem::take(origin).after_method();
                    *origin = wrapped;
                }
                if let Some(expr) = self.env.exprs.remove(&alias) {
                    self.env.exprs.insert(alias.clone(), expr.after_method());
                }
                self.env.imported.remove(&alias);
                self.env.callable_aliases.remove(&alias);
                if self.env.assigned.get(&alias).is_some_and(|v| v.mutable) {
                    self.env.assigned.remove(&alias);
                }
            }
        }
    }

    fn mark_after_method_component(&mut self, name: &str) {
        for alias in self.alias_component(name) {
            if let Some(origin) = self.env.values.get_mut(&alias) {
                let wrapped = std::mem::take(origin).after_method();
                *origin = wrapped;
            }
            if let Some(expr) = self.env.exprs.remove(&alias) {
                self.env.exprs.insert(alias.clone(), expr.after_method());
            }
            self.env.callable_aliases.remove(&alias);
            if self.env.assigned.get(&alias).is_some_and(|v| v.mutable) {
                self.env.assigned.remove(&alias);
            }
        }
    }

    fn assignment_aliases(&self, targets: &[ast::Expr], value: &ast::Expr) -> std::collections::HashSet<String> {
        let mut all_targets = std::collections::HashSet::new();
        for target in targets {
            binding_names(target, &mut all_targets);
        }
        // Separate direct targets are chained assignment (`a = b = value`)
        // and receive the same object. Names inside one tuple/list target are
        // destructured members and do not alias each other merely by sharing
        // that target shape.
        let mut aliases: std::collections::HashSet<String> = targets
            .iter()
            .filter_map(|target| match target {
                ast::Expr::Name(name) => Some(name.id.to_string()),
                _ => None,
            })
            .collect();
        let mut referenced = ReferencedNames::default();
        referenced.visit_expr(value);
        let mut sources = std::collections::HashSet::new();
        for source in referenced.names {
            if self.is_immutable_scalar_binding(&source) {
                continue;
            }
            if self.env.values.contains_key(&source) || self.env.aliases.contains_key(&source) {
                sources.extend(self.alias_component(&source));
            }
        }
        if !sources.is_empty() {
            aliases.extend(all_targets);
            aliases.extend(sources);
        }
        aliases
    }

    fn callable_ref(&self, expr: &ast::Expr) -> Option<CallableRef> {
        match expr {
            ast::Expr::Name(name) => {
                let id = name.id.as_str();
                if self.poisoned.contains(id) && self.env.imported.contains_key(id) {
                    return None;
                }
                if let Some(alias) = self.env.callable_aliases.get(id) {
                    return Some(alias.clone());
                }
                if let Some(imported) = self.env.imported.get(id) {
                    return Some(CallableRef { head: imported.clone(), receiver: None });
                }
                if self.poisoned.contains(id) {
                    return None;
                }
                Some(CallableRef { head: name.id.to_string(), receiver: None })
            }
            ast::Expr::Attribute(_) => {
                let path = dotted(expr)?;
                if let Some((resolved, root)) = self.resolve_imported_dotted(&path) {
                    if self.poisoned.contains(root) {
                        return None;
                    }
                    return Some(CallableRef { head: resolved, receiver: None });
                }
                let ast::Expr::Attribute(attribute) = expr else {
                    return None;
                };
                Some(CallableRef {
                    head: format!(".{}", attribute.attr),
                    receiver: Some(self.origin(&attribute.value)),
                })
            }
            _ => None,
        }
    }

    /// Resolves an attribute path whose root component is an imported module name,
    /// returning the fully qualified name and the root component name.
    fn resolve_imported_dotted<'a>(&'a self, path: &'a str) -> Option<(String, &'a str)> {
        let (root, rest) = path.split_once('.')?;
        let module = self.env.imported.get(root)?;
        Some((format!("{module}.{rest}"), root))
    }

    /// The structural answer for one argument expression (spec §3.3).
    /// `None` means "a value computed here", which is every literal, call
    /// result, subscript, f-string and arithmetic form.
    ///
    /// A bare name or attribute reference is `Named` only when
    /// `callable_ref` genuinely resolves it (an alias, an import, or an
    /// unpoisoned bare name whose binding is unambiguous). Anything
    /// `callable_ref` could not resolve — including a name this snippet
    /// binds to a `def` or a lambda somewhere else, which poisons it exactly
    /// the same way a reassignment would — falls through to `Unresolved`.
    /// vouch has neither scanned nor resolved what will actually be called
    /// through such a reference, so it must keep asking rather than treat
    /// the def/lambda body as already accounted for; only a literal lambda
    /// written at the call site (`Expr::Lambda`) is scanned in place and
    /// earns `Inline`.
    fn argument_callable(&self, e: &ast::Expr) -> Option<crate::syntax::CallableArg> {
        use crate::syntax::CallableArg;
        match e {
            ast::Expr::Lambda(_) => Some(CallableArg::Inline),
            ast::Expr::Name(_) | ast::Expr::Attribute(_) => {
                if let Some(r) = self.callable_ref(e) {
                    return Some(CallableArg::Named {
                        head: r.head,
                        receiver: r.receiver.unwrap_or_default(),
                    });
                }
                Some(CallableArg::Unresolved)
            }
            ast::Expr::Subscript(_) | ast::Expr::Call(_) => Some(CallableArg::Unresolved),
            _ => None,
        }
    }

    fn target_origin(&self, func: &ast::Expr) -> (TargetHead, Option<crate::syntax::ValueOrigin>, Option<String>) {
        if let ast::Expr::Name(name) = func {
            let id = name.id.as_str();
            if self.poisoned.contains(id) && self.env.imported.contains_key(id) {
                return (TargetHead::Rebound, None, None);
            }
            if let Some(alias) = self.env.callable_aliases.get(id) {
                let receiver_name = alias.receiver.as_ref().map(|_| name.id.to_string());
                return (TargetHead::Named(alias.head.clone()), alias.receiver.clone(), receiver_name);
            }
            if self.poisoned.contains(id) {
                return (TargetHead::Rebound, None, None);
            }
            let resolved = self.env.imported.get(id).cloned().unwrap_or_else(|| name.id.to_string());
            return (TargetHead::Named(resolved), None, None);
        }
        if let Some(path) = dotted(func) {
            if let Some((resolved, root)) = self.resolve_imported_dotted(&path) {
                if self.poisoned.contains(root) {
                    return (TargetHead::Rebound, None, None);
                }
                return (TargetHead::Named(resolved), None, None);
            }
        }
        if let ast::Expr::Attribute(attribute) = func {
            let direct_name = mutation_root(&attribute.value).map(str::to_string);
            return (TargetHead::Named(format!(".{}", attribute.attr)), Some(self.origin(&attribute.value)), direct_name);
        }
        (TargetHead::Unnameable, None, None)
    }

    fn value_expr(&self, expr: &ast::Expr) -> Option<crate::syntax::ValueExpr> {
        use crate::syntax::ValueExpr;
        let built = match expr {
            ast::Expr::StringLiteral(s) => ValueExpr::Str(s.value.to_str().to_string()),
            ast::Expr::Name(name) => self.env.exprs.get(name.id.as_str()).cloned()?,
            ast::Expr::Subscript(subscript) => {
                let (Some(name), Some(index)) =
                    (dotted(&subscript.value), static_nonnegative_index(&subscript.slice))
                else {
                    return None;
                };
                ValueExpr::Indexed(crate::syntax::IndexedValueRef { name, index })
            }
            ast::Expr::FString(f) => {
                let mut parts = Vec::new();
                for part in f.value.iter() {
                    match part {
                        ast::FStringPart::Literal(lit) => {
                            if !lit.value.is_empty() {
                                parts.push(ValueExpr::Str(lit.value.to_string()));
                            }
                        }
                        ast::FStringPart::FString(fstring) => {
                            for el in &fstring.elements {
                                match el {
                                    ast::InterpolatedStringElement::Literal(lit) => {
                                        if !lit.value.is_empty() {
                                            parts.push(ValueExpr::Str(lit.value.to_string()));
                                        }
                                    }
                                    ast::InterpolatedStringElement::Interpolation(interp) => {
                                        if interp.format_spec.is_some()
                                            || !matches!(interp.conversion, ast::ConversionFlag::None)
                                        {
                                            return None;
                                        }
                                        parts.push(self.value_expr(&interp.expression)?);
                                    }
                                }
                            }
                        }
                    }
                }
                ValueExpr::FString(parts)
            }
            ast::Expr::BinOp(bin) if matches!(bin.op, ast::Operator::Add) => {
                let left = self.value_expr(&bin.left)?;
                let right = self.value_expr(&bin.right)?;
                ValueExpr::StrAdd(Box::new(left), Box::new(right))
            }
            ast::Expr::BinOp(bin) if matches!(bin.op, ast::Operator::Div) => {
                let left = self.value_expr(&bin.left)?;
                let right = self.value_expr(&bin.right)?;
                ValueExpr::TrueDiv(Box::new(left), Box::new(right))
            }
            ast::Expr::Attribute(attr) => {
                let base = self.value_expr(&attr.value)?;
                ValueExpr::Attr { base: Box::new(base), attr: attr.attr.to_string() }
            }
            ast::Expr::Named(named) => self.value_expr(&named.value)?,
            ast::Expr::Call(call) => self.call_value_exprs.get(&call_key(call)).cloned()?,
            _ => return None,
        };
        within_expr_budget(built)
    }

    fn receiver_arg_value(&self, e: &ast::Expr) -> Option<ArgumentValue> {
        let direct = argument_value(e, &self.env.assigned);
        if direct.readable || matches!(e, ast::Expr::Name(_)) {
            return Some(direct);
        }
        match e {
            ast::Expr::Call(c)
                if c.arguments.args.len() == 1
                    && c.arguments.keywords.is_empty()
                    && !matches!(c.arguments.args[0], ast::Expr::Starred(_))
                    && self.call_value_exprs.contains_key(&call_key(c)) =>
            {
                match self.target_origin(&c.func) {
                    (TargetHead::Named(_), None, _) => Some(argument_value(&c.arguments.args[0], &self.env.assigned)),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn origin(&self, expr: &ast::Expr) -> crate::syntax::ValueOrigin {
        use crate::syntax::ValueOrigin;
        match expr {
            ast::Expr::StringLiteral(_)
            | ast::Expr::BytesLiteral(_)
            | ast::Expr::NumberLiteral(_)
            | ast::Expr::BooleanLiteral(_)
            | ast::Expr::NoneLiteral(_)
            | ast::Expr::EllipsisLiteral(_)
            | ast::Expr::FString(_) => ValueOrigin::Literal,
            ast::Expr::Name(name) => self.env.values.get(name.id.as_str()).cloned().unwrap_or(ValueOrigin::Unknown),
            ast::Expr::List(list) if list.elts.is_empty() => ValueOrigin::Literal,
            ast::Expr::List(list) => within_origin_budget(ValueOrigin::Aggregate(
                list.elts.iter().map(|item| self.origin(item)).collect(),
            )),
            ast::Expr::Tuple(tuple) if tuple.elts.is_empty() => ValueOrigin::Literal,
            ast::Expr::Tuple(tuple) => within_origin_budget(ValueOrigin::Aggregate(
                tuple.elts.iter().map(|item| self.origin(item)).collect(),
            )),
            ast::Expr::Set(set) if set.elts.is_empty() => ValueOrigin::Literal,
            ast::Expr::Set(set) => within_origin_budget(ValueOrigin::Aggregate(
                set.elts.iter().map(|item| self.origin(item)).collect(),
            )),
            ast::Expr::Dict(dict) if dict.items.is_empty() => ValueOrigin::Literal,
            ast::Expr::Dict(dict) => within_origin_budget(ValueOrigin::Aggregate(
                dict.items
                    .iter()
                    .flat_map(|item| item.key.iter().chain(std::iter::once(&item.value)))
                    .map(|item| self.origin(item))
                    .collect(),
            )),
            ast::Expr::Subscript(subscript) => self.origin(&subscript.value),
            ast::Expr::Named(named) => self.origin(&named.value),
            ast::Expr::Attribute(attr) => {
                let base = self.origin(&attr.value);
                if base == ValueOrigin::Unknown {
                    ValueOrigin::Unknown
                } else {
                    within_origin_budget(ValueOrigin::Attr {
                        base: Box::new(base),
                        attr: attr.attr.to_string(),
                    })
                }
            }
            ast::Expr::BinOp(bin) if matches!(bin.op, ast::Operator::Div) => {
                let left = self.origin(&bin.left);
                let right = self.origin(&bin.right);
                if left == ValueOrigin::Unknown || right == ValueOrigin::Unknown {
                    ValueOrigin::Unknown
                } else {
                    within_origin_budget(ValueOrigin::TrueDiv(Box::new(left), Box::new(right)))
                }
            }
            ast::Expr::BinOp(bin) => {
                let left = self.origin(&bin.left);
                let right = self.origin(&bin.right);
                if left == ValueOrigin::Unknown || right == ValueOrigin::Unknown {
                    ValueOrigin::Unknown
                } else {
                    within_origin_budget(ValueOrigin::Aggregate(vec![left, right]))
                }
            }
            ast::Expr::Call(call) => self.call_results.get(&call_key(call)).cloned().unwrap_or_else(|| {
                let (head, receiver, _) = self.target_origin(&call.func);
                match head {
                    TargetHead::Unnameable | TargetHead::Rebound => ValueOrigin::Unknown,
                    TargetHead::Named(head) => ValueOrigin::Call {
                        head: format!("{PREFIX}{head}"),
                        receiver: receiver.map(Box::new),
                        arguments: call_arguments(call),
                    },
                }
            }),
            _ => ValueOrigin::Unknown,
        }
    }

    fn bind_name_value_and_assigned(
        &mut self,
        name: &str,
        expr: Option<crate::syntax::ValueExpr>,
        val: ArgumentValue,
    ) {
        match expr {
            Some(e) => {
                self.env.exprs.insert(name.to_string(), e);
            }
            None => {
                self.env.exprs.remove(name);
            }
        }
        if (val.readable && !val.text.contains('$')) || val.indexed.is_some() {
            self.env.assigned.insert(name.to_string(), val);
        } else {
            self.env.assigned.remove(name);
        }
    }

    fn clear_target_values_and_assigned(&mut self, target: &ast::Expr) {
        let mut names = std::collections::HashSet::new();
        binding_names(target, &mut names);
        for name in names {
            self.env.exprs.remove(&name);
            self.env.assigned.remove(&name);
        }
    }

    fn bind_values_and_assigned(
        &mut self,
        target: &ast::Expr,
        rhs_expr: Option<crate::syntax::ValueExpr>,
        rhs_val: ArgumentValue,
        rhs_ast: &ast::Expr,
    ) {
        match target {
            ast::Expr::Name(name) => {
                self.bind_name_value_and_assigned(name.id.as_str(), rhs_expr, rhs_val);
            }
            ast::Expr::Tuple(tuple) => {
                self.bind_sequence_values(&tuple.elts, rhs_ast);
            }
            ast::Expr::List(list) => {
                self.bind_sequence_values(&list.elts, rhs_ast);
            }
            ast::Expr::Attribute(_) | ast::Expr::Subscript(_) => {
                self.invalidate_mutation(target);
            }
            _ => {
                self.clear_target_values_and_assigned(target);
            }
        }
    }

    fn bind_sequence_values(&mut self, targets: &[ast::Expr], rhs_ast: &ast::Expr) {
        let rhs_elts: Option<&[ast::Expr]> = match rhs_ast {
            ast::Expr::Tuple(t) => Some(&t.elts),
            ast::Expr::List(l) => Some(&l.elts),
            _ => None,
        };
        let exact = rhs_elts.filter(|elts| {
            elts.len() == targets.len()
                && !targets.iter().any(|t| matches!(t, ast::Expr::Starred(_)))
                && !elts.iter().any(|e| matches!(e, ast::Expr::Starred(_)))
        });
        let Some(elts) = exact else {
            for t in targets {
                self.clear_target_values_and_assigned(t);
            }
            return;
        };
        let evaluated: Vec<_> = elts
            .iter()
            .map(|e| (self.value_expr(e), argument_value(e, &self.env.assigned), e))
            .collect();
        for (target, (expr, val, ast_elt)) in targets.iter().zip(evaluated) {
            self.bind_values_and_assigned(target, expr, val, ast_elt);
        }
    }

    fn bind_origin(&mut self, target: &ast::Expr, origin: crate::syntax::ValueOrigin) {
        use crate::syntax::ValueOrigin;
        match target {
            ast::Expr::Name(name) => {
                self.detach_alias(name.id.as_str());
                if origin == ValueOrigin::Unknown {
                    self.env.values.remove(name.id.as_str());
                } else {
                    self.env.values.insert(name.id.to_string(), origin);
                }
            }
            ast::Expr::Tuple(tuple) => self.bind_sequence(&tuple.elts, origin),
            ast::Expr::List(list) => self.bind_sequence(&list.elts, origin),
            ast::Expr::Starred(starred) => self.bind_origin(&starred.value, origin),
            ast::Expr::Attribute(_) | ast::Expr::Subscript(_) => self.invalidate_mutation(target),
            _ => {}
        }
    }

    fn invalidate_mutation(&mut self, target: &ast::Expr) {
        let Some(root) = mutation_root(target) else {
            return;
        };
        self.invalidate_alias_component(root);
    }

    fn bind_sequence(&mut self, targets: &[ast::Expr], origin: crate::syntax::ValueOrigin) {
        let members = match origin {
            crate::syntax::ValueOrigin::Aggregate(members) if members.len() == targets.len() => members,
            _ => vec![crate::syntax::ValueOrigin::Unknown; targets.len()],
        };
        for (target, member) in targets.iter().zip(members) {
            self.bind_origin(target, member);
        }
    }

    fn bind_callable(&mut self, target: &ast::Expr, value: &ast::Expr) {
        let ast::Expr::Name(name) = target else {
            return;
        };
        match self.callable_ref(value) {
            Some(callable) => {
                self.env.callable_aliases.insert(name.id.to_string(), callable);
            }
            None => {
                self.env.callable_aliases.remove(name.id.as_str());
            }
        }
    }

    fn iteration_origin(&self, iterable: &ast::Expr) -> crate::syntax::ValueOrigin {
        match self.origin(iterable) {
            crate::syntax::ValueOrigin::Aggregate(members) => {
                let Some(first) = members.first() else {
                    return crate::syntax::ValueOrigin::Literal;
                };
                if members.iter().all(|member| member == first) {
                    first.clone()
                } else {
                    crate::syntax::ValueOrigin::Unknown
                }
            }
            origin => origin,
        }
    }

    fn analyze_suite(&mut self, suite: &[ast::Stmt]) {
        for statement in suite {
            self.visit_stmt(statement);
        }
    }

    fn remove_parameter_bindings(&mut self, parameters: &ast::Parameters) {
        for parameter in parameters.iter() {
            self.clear_name(parameter.name().as_str());
        }
    }

    /// Facts safe to carry into code whose execution happens later.
    ///
    /// A function, lambda, or generator can run after any outer value binding
    /// has changed, so assignment-derived origins and aliases cannot cross
    /// that boundary. An imported name that the whole-snippet binder never
    /// sees rebound remains usable; local statements rebuild their own facts
    /// in execution order from this conservative entry.
    fn deferred_entry(&self) -> FlowEnv {
        FlowEnv {
            imported: self
                .env
                .imported
                .iter()
                .filter(|(name, _)| !self.poisoned.contains(name.as_str()))
                .map(|(name, target)| (name.clone(), target.clone()))
                .collect(),
            ..FlowEnv::default()
        }
    }

    fn analyze_branch(&mut self, start: &FlowEnv, suite: &[ast::Stmt]) -> FlowEnv {
        self.env = start.clone();
        self.analyze_suite(suite);
        self.env.clone()
    }

    fn prefix_stable_entry(&self, start: &FlowEnv, suite: &[ast::Stmt]) -> FlowEnv {
        let mut bindings = Binder::default();
        let mut hazards = ExceptionalHazards::default();
        for statement in suite {
            bindings.visit_stmt(statement);
            hazards.visit_stmt(statement);
        }
        let mut conservative = Flow { env: start.clone(), poisoned: self.poisoned.clone(), ..Flow::default() };
        for name in &hazards.hard_mutations {
            conservative.invalidate_alias_component(name);
        }
        for name in &hazards.method_receivers {
            conservative.mark_after_method_component(name);
        }
        for name in &bindings.bound {
            conservative.clear_name(name);
        }
        conservative.env
    }

    fn remove_names<'a>(&mut self, names: impl IntoIterator<Item = &'a String>) {
        for name in names {
            self.clear_name(name);
        }
    }

    fn analyze_comprehension<'a>(
        &mut self,
        generators: &'a [ast::Comprehension],
        outputs: impl IntoIterator<Item = &'a ast::Expr>,
    ) {
        let outputs: Vec<&ast::Expr> = outputs.into_iter().collect();
        let outer = self.env.clone();
        let mut bindings = Binder::default();
        let mut hazards = ExceptionalHazards::default();
        for generator in generators {
            bindings.visit_expr(&generator.iter);
            hazards.visit_expr(&generator.iter);
            for condition in &generator.ifs {
                bindings.visit_expr(condition);
                hazards.visit_expr(condition);
            }
        }
        for output in &outputs {
            bindings.visit_expr(output);
            hazards.visit_expr(output);
        }
        for name in &hazards.hard_mutations {
            self.invalidate_alias_component(name);
        }
        for name in &hazards.method_receivers {
            self.mark_after_method_component(name);
        }
        self.remove_names(&bindings.bound);
        for generator in generators {
            self.visit_expr(&generator.iter);
            let origin = self.iteration_origin(&generator.iter);
            let aliases = self.assignment_aliases(std::slice::from_ref(&generator.target), &generator.iter);
            self.bind_origin(&generator.target, origin);
            self.clear_target_values_and_assigned(&generator.target);
            self.link_aliases(&aliases);
            for condition in &generator.ifs {
                self.visit_expr(condition);
            }
        }
        for output in outputs {
            self.visit_expr(output);
        }
        self.env = outer;
        for name in &hazards.hard_mutations {
            self.invalidate_alias_component(name);
        }
        for name in &hazards.method_receivers {
            self.mark_after_method_component(name);
        }
        self.remove_names(&bindings.bound);
    }

    fn merge_branches(branches: &[FlowEnv]) -> FlowEnv {
        use crate::syntax::{ValueExpr, ValueOrigin};
        fn common<T: Clone + PartialEq>(
            branches: &[FlowEnv],
            get: impl Fn(&FlowEnv) -> &HashMap<String, T>,
        ) -> HashMap<String, T> {
            let Some(first) = branches.first() else {
                return HashMap::new();
            };
            get(first)
                .iter()
                .filter(|(name, value)| branches.iter().skip(1).all(|branch| get(branch).get(*name) == Some(*value)))
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect()
        }
        fn strip_origin(o: &ValueOrigin) -> (&ValueOrigin, bool) {
            match o {
                ValueOrigin::AfterMethod(inner) => (inner.as_ref(), true),
                other => (other, false),
            }
        }
        fn strip_expr(e: &ValueExpr) -> (&ValueExpr, bool) {
            match e {
                ValueExpr::AfterMethod(inner) => (inner.as_ref(), true),
                other => (other, false),
            }
        }
        let values = match branches.first() {
            None => HashMap::new(),
            Some(first) => first
                .values
                .iter()
                .filter_map(|(name, val)| {
                    let (base, mut saw_after) = strip_origin(val);
                    for branch in branches.iter().skip(1) {
                        let other = branch.values.get(name)?;
                        let (other_base, other_after) = strip_origin(other);
                        if other_base != base {
                            return None;
                        }
                        saw_after |= other_after;
                    }
                    let joined = if saw_after {
                        base.clone().after_method()
                    } else {
                        base.clone()
                    };
                    Some((name.clone(), joined))
                })
                .collect(),
        };
        let exprs = match branches.first() {
            None => HashMap::new(),
            Some(first) => first
                .exprs
                .iter()
                .filter_map(|(name, expr)| {
                    let (base, mut saw_after) = strip_expr(expr);
                    for branch in branches.iter().skip(1) {
                        let other = branch.exprs.get(name)?;
                        let (other_base, other_after) = strip_expr(other);
                        if other_base != base {
                            return None;
                        }
                        saw_after |= other_after;
                    }
                    let joined = if saw_after {
                        base.clone().after_method()
                    } else {
                        base.clone()
                    };
                    Some((name.clone(), joined))
                })
                .collect(),
        };
        FlowEnv {
            values,
            exprs,
            assigned: common(branches, |branch| &branch.assigned),
            imported: common(branches, |branch| &branch.imported),
            callable_aliases: common(branches, |branch| &branch.callable_aliases),
            aliases: {
                let mut aliases: HashMap<String, std::collections::HashSet<String>> = HashMap::new();
                for branch in branches {
                    for (name, neighbors) in &branch.aliases {
                        aliases.entry(name.clone()).or_default().extend(neighbors.iter().cloned());
                    }
                }
                aliases
            },
        }
    }
}

impl<'a> Visitor<'a> for Flow {
    fn visit_stmt(&mut self, stmt: &'a ast::Stmt) {
        match stmt {
            ast::Stmt::Assign(assign) => {
                self.visit_expr(&assign.value);
                let origin = self.origin(&assign.value);
                let rhs_expr = self.value_expr(&assign.value);
                let rhs_val = argument_value(&assign.value, &self.env.assigned);
                let aliases = self.assignment_aliases(&assign.targets, &assign.value);
                for target in &assign.targets {
                    self.bind_origin(target, origin.clone());
                    self.bind_values_and_assigned(target, rhs_expr.clone(), rhs_val.clone(), &assign.value);
                    self.bind_callable(target, &assign.value);
                }
                self.link_aliases(&aliases);
            }
            ast::Stmt::AnnAssign(assign) => {
                if let Some(value) = &assign.value {
                    self.visit_expr(value);
                    let origin = self.origin(value);
                    let rhs_expr = self.value_expr(value);
                    let rhs_val = argument_value(value, &self.env.assigned);
                    let aliases = self.assignment_aliases(std::slice::from_ref(assign.target.as_ref()), value);
                    self.bind_origin(&assign.target, origin);
                    self.bind_values_and_assigned(&assign.target, rhs_expr, rhs_val, value);
                    self.bind_callable(&assign.target, value);
                    self.link_aliases(&aliases);
                } else {
                    self.bind_origin(&assign.target, crate::syntax::ValueOrigin::Unknown);
                    self.clear_target_values_and_assigned(&assign.target);
                }
            }
            ast::Stmt::AugAssign(assign) => {
                self.visit_expr(&assign.target);
                self.visit_expr(&assign.value);
                self.invalidate_mutation(&assign.target);
                self.bind_origin(&assign.target, crate::syntax::ValueOrigin::Unknown);
                self.clear_target_values_and_assigned(&assign.target);
                if let ast::Expr::Name(name) = assign.target.as_ref() {
                    self.env.callable_aliases.remove(name.id.as_str());
                }
            }
            ast::Stmt::Delete(statement) => {
                for target in &statement.targets {
                    self.visit_expr(target);
                    match target {
                        ast::Expr::Name(name) => self.clear_name(name.id.as_str()),
                        _ => self.invalidate_mutation(target),
                    }
                }
            }
            ast::Stmt::Import(import) => {
                for alias in &import.names {
                    let bound = alias.asname.as_ref().unwrap_or(&alias.name);
                    self.clear_name(bound.as_str());
                    self.env.imported.insert(bound.to_string(), alias.name.to_string());
                }
            }
            ast::Stmt::ImportFrom(import) => {
                if let Some(module) = &import.module {
                    for alias in &import.names {
                        let bound = alias.asname.as_ref().unwrap_or(&alias.name);
                        self.clear_name(bound.as_str());
                        self.env.imported.insert(bound.to_string(), format!("{module}.{}", alias.name));
                    }
                }
            }
            ast::Stmt::For(statement) => {
                self.visit_expr(&statement.iter);
                let item_origin = self.iteration_origin(&statement.iter);
                let start = self.env.clone();
                let aliases =
                    self.assignment_aliases(std::slice::from_ref(statement.target.as_ref()), &statement.iter);
                self.env = self.prefix_stable_entry(&start, &statement.body);
                self.bind_origin(&statement.target, item_origin);
                self.clear_target_values_and_assigned(&statement.target);
                self.link_aliases(&aliases);
                self.analyze_suite(&statement.body);
                let body = self.env.clone();
                let post_loop = Self::merge_branches(&[start.clone(), body.clone()]);
                let otherwise = self.analyze_branch(&post_loop, &statement.orelse);
                self.env = Self::merge_branches(&[start, body, otherwise]);
            }
            ast::Stmt::While(statement) => {
                self.visit_expr(&statement.test);
                let start = self.env.clone();
                let body_entry = self.prefix_stable_entry(&start, &statement.body);
                let body = self.analyze_branch(&body_entry, &statement.body);
                let post_loop = Self::merge_branches(&[start.clone(), body.clone()]);
                let otherwise = self.analyze_branch(&post_loop, &statement.orelse);
                self.env = Self::merge_branches(&[start, body, otherwise]);
            }
            ast::Stmt::If(statement) => {
                self.visit_expr(&statement.test);
                let start = self.env.clone();
                let mut branches = vec![self.analyze_branch(&start, &statement.body)];
                let mut has_else = false;
                for clause in &statement.elif_else_clauses {
                    self.env = start.clone();
                    if let Some(test) = &clause.test {
                        self.visit_expr(test);
                    } else {
                        has_else = true;
                    }
                    self.analyze_suite(&clause.body);
                    branches.push(self.env.clone());
                }
                if !has_else {
                    branches.push(start);
                }
                self.env = Self::merge_branches(&branches);
            }
            ast::Stmt::Match(statement) => {
                self.visit_expr(&statement.subject);
                let start = self.env.clone();
                // Keep the unmatched path even when a pattern appears
                // irrefutable. That is deliberately conservative: proving
                // exhaustiveness is not this syntax-only pass's job.
                let mut branches = vec![start.clone()];
                for case in &statement.cases {
                    self.env = start.clone();
                    let mut captures = Binder::default();
                    captures.visit_pattern(&case.pattern);
                    self.remove_names(&captures.bound);
                    if let Some(guard) = &case.guard {
                        self.visit_expr(guard);
                    }
                    self.analyze_suite(&case.body);
                    branches.push(self.env.clone());
                }
                self.env = Self::merge_branches(&branches);
            }
            ast::Stmt::Try(statement) => {
                let start = self.env.clone();
                let body_exception = self.prefix_stable_entry(&start, &statement.body);
                self.env = start.clone();
                self.analyze_suite(&statement.body);
                let body = self.env.clone();
                let else_exception = self.prefix_stable_entry(&body, &statement.orelse);
                self.analyze_suite(&statement.orelse);
                let mut branches = vec![self.env.clone()];
                let mut final_inputs = vec![body_exception.clone(), else_exception];
                for handler in &statement.handlers {
                    self.env = body_exception.clone();
                    let ast::ExceptHandler::ExceptHandler(handler) = handler;
                    if let Some(kind) = &handler.type_ {
                        self.visit_expr(kind);
                    }
                    if let Some(name) = &handler.name {
                        let name = name.to_string();
                        self.remove_names(std::iter::once(&name));
                    }
                    final_inputs.push(self.prefix_stable_entry(&self.env, &handler.body));
                    self.analyze_suite(&handler.body);
                    branches.push(self.env.clone());
                }
                let continuing = Self::merge_branches(&branches);
                final_inputs.push(continuing.clone());
                self.env = Self::merge_branches(&final_inputs);
                self.analyze_suite(&statement.finalbody);

                // Calls in `finally` must use the conservative state above,
                // because the suite also runs while an exception propagates.
                // Only continuing paths reach statements after the `try`, so
                // compute that outgoing state separately without replacing
                // the conservative call facts already recorded.
                let mut outgoing = Flow { env: continuing, poisoned: self.poisoned.clone(), ..Flow::default() };
                outgoing.analyze_suite(&statement.finalbody);
                self.env = outgoing.env;
            }
            ast::Stmt::With(statement) => {
                let mut bound = Vec::new();
                for item in &statement.items {
                    self.visit_expr(&item.context_expr);
                    if let Some(target) = &item.optional_vars {
                        let origin = self.origin(&item.context_expr);
                        let aliases =
                            self.assignment_aliases(std::slice::from_ref(target.as_ref()), &item.context_expr);
                        self.bind_origin(target, origin);
                        self.clear_target_values_and_assigned(target);
                        self.link_aliases(&aliases);
                        let mut names = std::collections::HashSet::new();
                        binding_names(target, &mut names);
                        bound.extend(names);
                    }
                }
                let start = self.env.clone();
                let conservative = self.prefix_stable_entry(&start, &statement.body);
                self.analyze_suite(&statement.body);
                let after_body = self.env.clone();
                self.env = Self::merge_branches(&[conservative, after_body]);
                for name in bound {
                    self.clear_name(&name);
                }
            }
            ast::Stmt::FunctionDef(function) => {
                let outer = self.env.clone();
                self.env = self.deferred_entry();
                self.remove_parameter_bindings(&function.parameters);
                self.analyze_suite(&function.body);
                self.env = outer;
                self.clear_name(function.name.as_str());
            }
            ast::Stmt::ClassDef(class) => {
                let outer = self.env.clone();
                self.analyze_suite(&class.body);
                self.env = outer;
                self.clear_name(class.name.as_str());
            }
            _ => visitor::walk_stmt(self, stmt),
        }
    }

    fn visit_expr(&mut self, expr: &'a ast::Expr) {
        if let ast::Expr::Call(call) = expr {
            let key = call_key(call);
            // Python evaluates the callable expression (including any method
            // receiver) BEFORE evaluating its arguments.
            self.visit_expr(&call.func);
            let (head, mut receiver, direct_receiver) = self.target_origin(&call.func);
            let alias = match call.func.as_ref() {
                ast::Expr::Name(name) => self.env.callable_aliases.get(name.id.as_str()).cloned(),
                _ => None,
            };
            let is_direct_method = matches!(call.func.as_ref(), ast::Expr::Attribute(_))
                && receiver.is_some()
                && alias.is_none();
            let mut receiver_val = if is_direct_method {
                if let ast::Expr::Attribute(attribute) = call.func.as_ref() {
                    Some(
                        self.receiver_arg_value(&attribute.value)
                            .unwrap_or_else(|| ArgumentValue::unread(MARKER)),
                    )
                } else {
                    None
                }
            } else {
                None
            };
            let mut receiver_expr = if is_direct_method {
                if let ast::Expr::Attribute(attribute) = call.func.as_ref() {
                    self.value_expr(&attribute.value)
                } else {
                    None
                }
            } else {
                None
            };
            let receiver_is_plain_literal = matches!(
                call.func.as_ref(),
                ast::Expr::Attribute(attribute)
                    if matches!(
                        attribute.value.as_ref(),
                        ast::Expr::StringLiteral(_)
                            | ast::Expr::NumberLiteral(_)
                            | ast::Expr::BooleanLiteral(_)
                            | ast::Expr::NoneLiteral(_)
                    )
            );
            let direct_receiver_component = direct_receiver.as_deref().map(|r| self.alias_component(r));

            // Inspect arguments for rebinding/mutation/method hazards against
            // the snapshotted receiver before and while evaluating args left-to-right.
            let mut arg_bindings = Binder::default();
            let mut arg_hazards = ExceptionalHazards::default();
            let mut found = ArgCallables::default();
            let mut arg_values = ArgValues::default();
            let mut arg_exprs = ArgExprs::default();
            let mut call_pos_exprs: Option<Vec<crate::syntax::ValueExpr>> =
                if call.arguments.keywords.is_empty()
                    && !call.arguments.args.iter().any(|a| matches!(a, ast::Expr::Starred(_)))
                {
                    Some(Vec::with_capacity(call.arguments.args.len()))
                } else {
                    None
                };

            for (i, a) in call.arguments.args.iter().enumerate() {
                arg_bindings.visit_expr(a);
                arg_hazards.visit_expr(a);
                self.visit_expr(a);
                let val = argument_value(a, &self.env.assigned);
                arg_values.positional.push(val);
                let expr_opt = self.value_expr(a);
                let is_plain_literal = matches!(
                    a,
                    ast::Expr::StringLiteral(_)
                        | ast::Expr::NumberLiteral(_)
                        | ast::Expr::BooleanLiteral(_)
                        | ast::Expr::NoneLiteral(_)
                );
                if !is_plain_literal {
                    if let Some(e) = expr_opt.clone() {
                        arg_exprs.positional.insert(i, e);
                    }
                }
                if let Some(vec) = call_pos_exprs.as_mut() {
                    if let Some(e) = expr_opt {
                        vec.push(e);
                    } else {
                        call_pos_exprs = None;
                    }
                }
                if let Some(c) = self.argument_callable(a) {
                    found.positional.insert(i, c);
                }
            }
            for k in call.arguments.keywords.iter() {
                arg_bindings.visit_expr(&k.value);
                arg_hazards.visit_expr(&k.value);
                self.visit_expr(&k.value);
                if let Some(name) = &k.arg {
                    let val = argument_value(&k.value, &self.env.assigned);
                    arg_values.keyword.insert(name.to_string(), val);
                    let is_plain_literal = matches!(
                        k.value,
                        ast::Expr::StringLiteral(_)
                            | ast::Expr::NumberLiteral(_)
                            | ast::Expr::BooleanLiteral(_)
                            | ast::Expr::NoneLiteral(_)
                    );
                    if !is_plain_literal {
                        if let Some(e) = self.value_expr(&k.value) {
                            arg_exprs.keyword.insert(name.to_string(), e);
                        }
                    }
                    if let Some(c) = self.argument_callable(&k.value) {
                        found.keyword.insert(name.to_string(), c);
                    }
                }
            }

            // Arguments run before invocation: if an argument rebound or
            // hard-mutated the snapshotted receiver (e.g. walrus swap
            // `p.write_text((p := Path('/tmp/safe')).read_text())`), fail the
            // receiver closed. If an argument called a method on the receiver,
            // wrap the receiver in `AfterMethod` so mutable containers stay
            // invalidated while immutable paths survive.
            if let Some(component) = direct_receiver_component.as_ref() {
                let rebound_or_hard_mutated = component
                    .iter()
                    .any(|n| arg_bindings.bound.contains(n) || arg_hazards.hard_mutations.contains(n));
                let method_called = component
                    .iter()
                    .any(|n| arg_hazards.method_receivers.contains(n));
                if rebound_or_hard_mutated {
                    receiver = Some(crate::syntax::ValueOrigin::Unknown);
                    receiver_expr = None;
                    if receiver_val.is_some() {
                        receiver_val = Some(ArgumentValue::unread(MARKER));
                    }
                } else if method_called {
                    receiver = receiver.map(crate::syntax::ValueOrigin::after_method);
                    receiver_expr = receiver_expr.map(crate::syntax::ValueExpr::after_method);
                    if receiver_val.as_ref().is_some_and(|v| v.mutable) {
                        receiver_val = Some(ArgumentValue::unread(MARKER));
                    }
                }
            }

            arg_values.receiver = receiver_val;
            if !receiver_is_plain_literal {
                arg_exprs.receiver = receiver_expr.clone();
            }
            if let Some(receiver) = receiver.clone() {
                self.receiver_origins.insert(key, receiver);
            }
            if let Some(alias) = alias {
                self.call_heads.insert(key, alias);
            }
            if !found.positional.is_empty() || !found.keyword.is_empty() {
                self.call_arg_callables.insert(key, found);
            }
            self.call_arg_values.insert(key, arg_values);
            if arg_exprs.receiver.is_some()
                || !arg_exprs.positional.is_empty()
                || !arg_exprs.keyword.is_empty()
            {
                self.call_arg_exprs.insert(key, arg_exprs);
            }
            if let (TargetHead::Named(h), Some(args)) = (&head, call_pos_exprs) {
                let recv_for_call = if receiver.is_some() {
                    receiver_expr.map(Box::new)
                } else {
                    None
                };
                if receiver.is_none() || recv_for_call.is_some() {
                    let expr_node = crate::syntax::ValueExpr::Call {
                        head: format!("{PREFIX}{h}"),
                        receiver: recv_for_call,
                        args,
                    };
                    if let Some(bounded) = within_expr_budget(expr_node) {
                        self.call_value_exprs.insert(key, bounded);
                    }
                }
            }
            let result = match head {
                TargetHead::Unnameable | TargetHead::Rebound => crate::syntax::ValueOrigin::Unknown,
                TargetHead::Named(head) => crate::syntax::ValueOrigin::Call {
                    head: format!("{PREFIX}{head}"),
                    receiver: receiver.map(Box::new),
                    arguments: call_arguments(call),
                },
            };
            self.call_results.insert(key, result);
            if let Some(name) = direct_receiver {
                self.mark_after_method_component(&name);
            }
            return;
        }
        if let ast::Expr::Named(named) = expr {
            self.visit_expr(&named.value);
            let origin = self.origin(&named.value);
            let rhs_expr = self.value_expr(&named.value);
            let rhs_val = argument_value(&named.value, &self.env.assigned);
            let aliases = self.assignment_aliases(std::slice::from_ref(named.target.as_ref()), &named.value);
            self.bind_origin(&named.target, origin);
            self.bind_values_and_assigned(&named.target, rhs_expr, rhs_val, &named.value);
            self.bind_callable(&named.target, &named.value);
            self.link_aliases(&aliases);
            return;
        }
        if let ast::Expr::If(if_expr) = expr {
            self.visit_expr(&if_expr.test);
            let start = self.env.clone();
            self.visit_expr(&if_expr.body);
            let body_env = self.env.clone();
            self.env = start;
            self.visit_expr(&if_expr.orelse);
            let orelse_env = self.env.clone();
            self.env = Self::merge_branches(&[body_env, orelse_env]);
            return;
        }
        if let ast::Expr::BoolOp(bool_op) = expr {
            for (i, val) in bool_op.values.iter().enumerate() {
                if i == 0 {
                    self.visit_expr(val);
                } else {
                    let prev = self.env.clone();
                    self.visit_expr(val);
                    let next = self.env.clone();
                    self.env = Self::merge_branches(&[prev, next]);
                }
            }
            return;
        }
        if let ast::Expr::Compare(cmp) = expr {
            self.visit_expr(&cmp.left);
            for (i, comp) in cmp.comparators.iter().enumerate() {
                if i == 0 {
                    self.visit_expr(comp);
                } else {
                    let prev = self.env.clone();
                    self.visit_expr(comp);
                    let next = self.env.clone();
                    self.env = Self::merge_branches(&[prev, next]);
                }
            }
            return;
        }
        if let ast::Expr::Lambda(lambda) = expr {
            let outer = self.env.clone();
            self.env = self.deferred_entry();
            if let Some(parameters) = &lambda.parameters {
                self.remove_parameter_bindings(parameters);
            }
            self.visit_expr(&lambda.body);
            self.env = outer;
            return;
        }
        match expr {
            ast::Expr::ListComp(comprehension) => {
                self.analyze_comprehension(&comprehension.generators, std::iter::once(comprehension.elt.as_ref()));
                return;
            }
            ast::Expr::SetComp(comprehension) => {
                self.analyze_comprehension(&comprehension.generators, std::iter::once(comprehension.elt.as_ref()));
                return;
            }
            ast::Expr::DictComp(comprehension) => {
                self.analyze_comprehension(
                    &comprehension.generators,
                    comprehension.key.iter().map(Box::as_ref).chain(std::iter::once(comprehension.value.as_ref())),
                );
                return;
            }
            ast::Expr::Generator(generator) => {
                let outer = self.env.clone();
                self.env = self.deferred_entry();
                self.analyze_comprehension(&generator.generators, std::iter::once(generator.elt.as_ref()));
                self.env = outer;
                return;
            }
            _ => {}
        }
        visitor::walk_expr(self, expr);
    }
}

/// Collects calls, in the order they appear.
#[derive(Default)]
struct Walk {
    out: Scan,
    /// `from shutil import rmtree` makes the bare name `rmtree` mean
    /// `shutil.rmtree`. Without this, an entry written against the dotted
    /// name silently fails to match the imported spelling, which is the
    /// deny-list error mode: no signal at all.
    imported: HashMap<String, String>,
    /// Names this snippet binds by a non-import form (`Binder`'s output),
    /// collected in a pass over the whole module BEFORE this walk runs, so a
    /// call textually before its rebinding is refused just like one after it
    /// — coarse and order-blind on purpose (CLAUDE.md §0.0 `rebound_name`).
    poisoned: std::collections::HashSet<String>,
    /// Flow facts computed independently of emission, keyed by the call's
    /// stable source range so traversal order cannot pair facts incorrectly.
    receiver_origins: HashMap<CallKey, crate::syntax::ValueOrigin>,
    /// Assigned callable aliases whose true heads override rebound-name
    /// refusal for exactly the call nodes proven to use them.
    call_heads: HashMap<CallKey, CallableRef>,
    /// Per-call argument callables computed by `Flow`, keyed the same way as
    /// `call_heads`. `Walk::call` maps these into its own argument index
    /// space — the position `args.len()` is at when each is pushed.
    call_arg_callables: HashMap<CallKey, ArgCallables>,
    /// Flow-sensitive argument values computed by `Flow`, keyed by call range.
    call_arg_values: HashMap<CallKey, ArgValues>,
    /// Flow-sensitive structural `ValueExpr` entries computed by `Flow`.
    call_arg_exprs: HashMap<CallKey, ArgExprs>,
    /// Syntax-only execution order, computed independently and keyed by the
    /// call's stable source range. Missing means unordered, never sequential.
    call_orders: HashMap<CallKey, Order>,
    /// How many function definitions enclose the statement being visited.
    /// Top-level imports execute at import time and are checked against
    /// KNOWN_INERT_MODULES (M2.93).
    scope_depth: usize,
}

impl Walk {
    /// The name to report for a call target, and any receiver value it
    /// carries.
    ///
    /// A dotted path is a module call only when its first segment was
    /// actually imported (`os.remove`, or `sh.rmtree` from `import shutil as
    /// sh`) — without that check every `d.get(…)` on a local dict would be
    /// reported as the module `d`, which is a name no entry could honestly
    /// be written against. Everything else that is an attribute access is a
    /// method call on something vouch could not name as a module
    /// (`Path(p).unlink()`, `d.get(…)`), reported as `.name` with the
    /// receiver carried alongside it — the receiver often IS the path.
    fn target(&self, func: &ast::Expr) -> (TargetHead, Option<ArgumentValue>) {
        if let Some(d) = dotted(func) {
            // Computed once and reused below: `split_once` is pure, so the
            // root/rebound check and the module-resolution match are
            // reading the identical result of splitting `d` on its first
            // `.`, not three independent derivations of it.
            let split = d.split_once('.');
            let root = split.map(|(f, _)| f).unwrap_or(&d);
            // A name this snippet rebound no longer means what the
            // knowledge describes; refuse to read it as the original. A
            // bare poisoned name always refuses. A poisoned DOTTED root
            // only refuses when it would otherwise be read as a module
            // (i.e. it was also imported) — a poisoned root that was never
            // a module falls through to the method-call arm below. The flow
            // pass supplies that method's receiver origin separately, so a
            // poisoned local variable's method occurrence is still emitted
            // and its knowledge gate decides whether any claim applies.
            if self.poisoned.contains(root) && (split.is_none() || self.imported.contains_key(root)) {
                return (TargetHead::Rebound, None);
            }
            match split {
                // A bare name: `open(…)`, or a function pulled in by
                // `from shutil import rmtree`, which resolves to the dotted
                // name an entry is written against.
                None => return (TargetHead::Named(self.imported.get(&d).cloned().unwrap_or(d)), None),
                Some((first, rest)) => {
                    if let Some(module) = self.imported.get(first) {
                        return (TargetHead::Named(format!("{module}.{rest}")), None);
                    }
                }
            }
        }
        // The trailing attribute of a call target, for a method on something
        // vouch could not name as a module: `Path(p).write_text(…)` yields
        // `.write_text`, reported with the leading dot so a knowledge entry
        // for it is visibly a method-on-anything claim rather than a claim
        // about a particular module. One match on `func`, not two: the
        // receiver comes from the same `Attribute` node the method name did,
        // so testing the shape a second time would only re-derive it.
        if let ast::Expr::Attribute(a) = func {
            return (TargetHead::Named(format!(".{}", a.attr)), Some(ArgumentValue::unread(MARKER)));
        }
        (TargetHead::Unnameable, None)
    }

    fn is_rebound_import(&self, expr: &ast::Expr) -> bool {
        if let Some(d) = dotted(expr) {
            let split = d.split_once('.');
            let root = split.map(|(f, _)| f).unwrap_or(&d);
            self.poisoned.contains(root) && self.imported.contains_key(root)
        } else {
            false
        }
    }

    fn call(&mut self, node: &ast::ExprCall) {
        let (head, receiver) = match self.call_heads.get(&call_key(node)) {
            Some(alias) => (TargetHead::Named(alias.head.clone()), alias.receiver.as_ref().map(|_| ArgumentValue::unread(MARKER))),
            None => self.target(&node.func),
        };
        let head = match head {
            TargetHead::Unnameable => {
                self.out.note("dynamic_call");
                return;
            }
            TargetHead::Rebound => {
                self.out.note("rebound_name");
                return;
            }
            TargetHead::Named(h) => h,
        };
        for a in &node.arguments.args {
            if self.is_rebound_import(a) {
                self.out.note("rebound_name");
            }
        }
        for k in &node.arguments.keywords {
            if self.is_rebound_import(&k.value) {
                self.out.note("rebound_name");
            }
        }
        let mut args: Vec<String> = Vec::new();
        let mut unread_args = std::collections::HashSet::new();
        let mut keyword_args = std::collections::HashSet::new();
        let mut indexed_values = std::collections::HashMap::new();
        let key = call_key(node);
        let found = self.call_arg_callables.get(&key).cloned().unwrap_or_default();
        let flow_values = self.call_arg_values.get(&key);
        let flow_exprs = self.call_arg_exprs.get(&key);
        let mut callable_args = std::collections::HashMap::new();
        let mut arg_exprs = std::collections::HashMap::new();
        if let Some(r) = receiver {
            let r = flow_values.and_then(|v| v.receiver.clone()).unwrap_or(r);
            if !r.readable {
                unread_args.insert(args.len());
            }
            if let Some(reference) = r.indexed {
                indexed_values.insert(args.len(), reference);
            }
            if let Some(expr) = flow_exprs.and_then(|e| e.receiver.clone()) {
                arg_exprs.insert(args.len(), expr);
            }
            args.push(r.text);
        }
        for (i, _a) in node.arguments.args.iter().enumerate() {
            // An argument vouch cannot resolve still has to OCCUPY its
            // position, or `os.rename(compute(), "C:/x")` shifts and the
            // destination is read as the source.
            let value = flow_values
                .and_then(|v| v.positional.get(i).cloned())
                .unwrap_or_else(|| ArgumentValue::unread(MARKER));
            if !value.readable {
                unread_args.insert(args.len());
            }
            if let Some(reference) = value.indexed {
                indexed_values.insert(args.len(), reference);
            }
            if let Some(expr) = flow_exprs.and_then(|e| e.positional.get(&i).cloned()) {
                arg_exprs.insert(args.len(), expr);
            }
            if let Some(c) = found.positional.get(&i) {
                callable_args.insert(args.len(), c.clone());
            }
            args.push(value.text);
        }
        // Keyword arguments carry their name, since position says nothing
        // about them: `open(file="x", mode="w")`.
        for k in node.arguments.keywords.iter() {
            match &k.arg {
                Some(name) => {
                    let value = flow_values
                        .and_then(|v| v.keyword.get(name.as_str()).cloned())
                        .unwrap_or_else(|| ArgumentValue::unread(MARKER));
                    if !value.readable {
                        unread_args.insert(args.len());
                    }
                    if let Some(reference) = value.indexed {
                        indexed_values.insert(args.len(), reference);
                    }
                    if let Some(expr) = flow_exprs.and_then(|e| e.keyword.get(name.as_str()).cloned()) {
                        arg_exprs.insert(args.len(), expr);
                    }
                    keyword_args.insert(args.len());
                    if let Some(c) = found.keyword.get(name.as_str()) {
                        callable_args.insert(args.len(), c.clone());
                    }
                    args.push(format!("{name}={}", value.text));
                }
                // `**opts` — a nameless keyword-unpacking argument. There is
                // no name to attach a value to, but dropping it silently
                // makes this call indistinguishable from one that passed no
                // keywords at all — unread material presenting as nothing to
                // read, the direction CLAUDE.md §0/§1 forbid. `UNPACK_MARKER`
                // occupies the slot without inventing a name for it, and
                // without claiming to be an ordinary unresolved value either
                // (see its own doc comment for why the distinction matters).
                None => {
                    unread_args.insert(args.len());
                    args.push(UNPACK_MARKER.to_string());
                }
            }
        }
        let order = self
            .call_orders
            .get(&key)
            .cloned()
            .unwrap_or(Order::Unordered);
        // The input source is not POPULATED for python, and the reason is
        // structural rather than effort: a python snippet's standard input is
        // whatever the enclosing process was handed, so the answer belongs to
        // the layer above — the shell line that started the interpreter — not
        // to this scanner. Python has no syntax of its own for redirecting it.
        // Chain identity and prefix assignments are shell/and-or-list
        // concepts with no python analogue — every call lands with
        // `chain: None, prefix_assigns: vec![]`.
        self.out.push_cmd(
            format!("{PREFIX}{head}"),
            args,
            order,
            crate::syntax::InputSource::Unknown,
            true,
            None,
            vec![],
            Some(0),
            Default::default(),
            false,
        );
        if let Some(cmd) = self.out.commands.last_mut() {
            cmd.unread_args = unread_args;
            cmd.keyword_args = keyword_args;
            cmd.callable_args = callable_args;
            cmd.arg_exprs = arg_exprs;
            cmd.receiver_origin =
                self.receiver_origins.get(&key).cloned().unwrap_or(crate::syntax::ValueOrigin::Unknown);
        }
        if let Some(references) = self.out.indexed_values.last_mut() {
            *references = indexed_values;
        }
        self.check_dynamic_import_call(&head, node);
    }

    fn extract_call_arg(
        &self,
        node: &ast::ExprCall,
        pos: usize,
        kw_name: &str,
    ) -> Option<ArgumentValue> {
        let values = self.call_arg_values.get(&call_key(node))?;
        if let Some(arg) = values.positional.get(pos) {
            return Some(arg.clone());
        }
        values.keyword.get(kw_name).cloned()
    }

    fn check_dynamic_import_call(&mut self, head: &str, node: &ast::ExprCall) {
        match head {
            "importlib.import_module" | "__import__" | "builtins.__import__" => {
                let Some(val) = self.extract_call_arg(node, 0, "name") else {
                    self.out.note_with_detail("unmodeled_import", head);
                    return;
                };
                if !val.readable || val.text.contains('$') || val.text.is_empty() {
                    self.out.note_with_detail("unmodeled_import", head);
                    return;
                }
                if val.text.starts_with('.') {
                    let dots = val.text.chars().take_while(|&c| c == '.').count();
                    if head == "importlib.import_module" {
                        if let Some(pkg_val) = self.extract_call_arg(node, 1, "package") {
                            if !pkg_val.readable || pkg_val.text.contains('$') || pkg_val.text.is_empty() {
                                self.out.note_with_detail("unmodeled_import", head);
                                return;
                            }
                            let segs: Vec<&str> =
                                pkg_val.text.split('.').filter(|s| !s.is_empty()).collect();
                            if segs.len() >= dots {
                                let base_root = segs[0];
                                if self.scope_depth == 0 && !is_known_inert_module(base_root) {
                                    self.out.note_with_detail("unmodeled_import", base_root);
                                }
                            } else if self.scope_depth == 0 {
                                self.out.note_with_detail("unmodeled_import", "relative_import");
                            }
                        } else if self.scope_depth == 0 {
                            self.out.note_with_detail("unmodeled_import", "relative_import");
                        }
                    } else if self.scope_depth == 0 {
                        self.out.note_with_detail("unmodeled_import", "relative_import");
                    }
                    return;
                }
                if head.ends_with("__import__") {
                    if let Some(lvl_val) = self.extract_call_arg(node, 4, "level") {
                        if !lvl_val.readable || lvl_val.text.contains('$') {
                            self.out.note_with_detail("unmodeled_import", head);
                            return;
                        }
                        if lvl_val.text != "0" {
                            if self.scope_depth == 0 {
                                self.out.note_with_detail("unmodeled_import", "relative_import");
                            }
                            return;
                        }
                    }
                }
                if self.scope_depth == 0 {
                    let root = val.text.split('.').next().unwrap_or(&val.text);
                    if !is_known_inert_module(root) {
                        self.out.note_with_detail("unmodeled_import", root);
                    }
                }
            }
            "runpy.run_module" => {
                let Some(val) = self.extract_call_arg(node, 0, "mod_name") else {
                    self.out.note_with_detail("unmodeled_import", head);
                    return;
                };
                if !val.readable || val.text.contains('$') || val.text.is_empty() {
                    self.out.note_with_detail("unmodeled_import", head);
                    return;
                }
                if val.text.starts_with('.') {
                    if self.scope_depth == 0 {
                        self.out.note_with_detail("unmodeled_import", "relative_import");
                    }
                } else if self.scope_depth == 0 {
                    let root = val.text.split('.').next().unwrap_or(&val.text);
                    if !is_known_inert_module(root) {
                        self.out.note_with_detail("unmodeled_import", root);
                    }
                }
            }
            "runpy.run_path" => {
                let Some(val) = self.extract_call_arg(node, 0, "path_name") else {
                    self.out.note_with_detail("unmodeled_import", head);
                    return;
                };
                if !val.readable || val.text.contains('$') || val.text.is_empty() {
                    self.out.note_with_detail("unmodeled_import", head);
                } else if self.scope_depth == 0 {
                    self.out.note_with_detail("unmodeled_import", &val.text);
                }
            }
            "ctypes.CDLL"
            | "ctypes.PyDLL"
            | "ctypes.WinDLL"
            | "ctypes.OleDLL"
            | "_ctypes.CDLL"
            | "_ctypes.PyDLL"
            | "_ctypes.WinDLL"
            | "_ctypes.OleDLL"
            | "ctypes.cdll.LoadLibrary"
            | "ctypes.pydll.LoadLibrary"
            | "ctypes.windll.LoadLibrary"
            | "ctypes.oledll.LoadLibrary"
            | "ctypes.LibraryLoader.LoadLibrary" => {
                if let Some(val) = self.extract_call_arg(node, 0, "name") {
                    if !val.readable || val.text.contains('$') || val.text.is_empty() {
                        self.out.note_with_detail("unmodeled_import", head);
                    }
                }
            }
            _ => {}
        }
    }
}

impl<'a> Visitor<'a> for Walk {
    fn visit_stmt(&mut self, stmt: &'a ast::Stmt) {
        match stmt {
            ast::Stmt::FunctionDef(_) => {
                self.scope_depth += 1;
                visitor::walk_stmt(self, stmt);
                self.scope_depth -= 1;
                return;
            }
            // Plain `import os` binds `os` to itself. Recording it is what
            // separates a MODULE path from a method on a local variable, so
            // a no-op-looking entry is doing the work.
            //
            // An import statement runs the imported module's own top-level
            // code. Top-level imports outside the curated known-inert standard
            // library set emit construct `unmodeled_import` with the module
            // name as detail (ROADMAP M2.93).
            ast::Stmt::Import(import) => {
                for a in &import.names {
                    let bound = a.asname.as_ref().unwrap_or(&a.name);
                    self.imported.insert(bound.to_string(), a.name.to_string());
                    if self.scope_depth == 0 {
                        let root = a.name.split('.').next().unwrap_or(&a.name);
                        if !is_known_inert_module(root) {
                            self.out.note_with_detail("unmodeled_import", root);
                        }
                    }
                }
            }
            ast::Stmt::ImportFrom(import_from) => {
                if import_from.level > 0 {
                    if self.scope_depth == 0 {
                        self.out.note_with_detail("unmodeled_import", "relative_import");
                    }
                } else if let Some(module) = &import_from.module {
                    for a in &import_from.names {
                        let bound = a.asname.as_ref().unwrap_or(&a.name);
                        self.imported.insert(bound.to_string(), format!("{module}.{}", a.name));
                    }
                    if self.scope_depth == 0 {
                        let root = module.split('.').next().unwrap_or(module);
                        if !is_known_inert_module(root) {
                            self.out.note_with_detail("unmodeled_import", root);
                        }
                    }
                } else if self.scope_depth == 0 {
                    self.out.note_with_detail("unmodeled_import", "relative_import");
                }
            }
            _ => {}
        }
        visitor::walk_stmt(self, stmt);
    }

    fn visit_expr(&mut self, expr: &'a ast::Expr) {
        if let ast::Expr::Call(call) = expr {
            self.call(call);
        }
        visitor::walk_expr(self, expr);
    }
}

/// Collects every name the snippet binds or mutates by a non-import form, in a pass
/// over the whole module BEFORE `Walk` judges any call. Coarse and
/// order-blind on purpose: a poisoned name refuses entry-matching
/// everywhere in the snippet, which can only cost an unnecessary ask, never
/// a missed read (spec 2026-08-09, rebound-name rules). Import bindings are
/// deliberately absent here — `Walk`'s `imported` map already resolves them
/// to their true dotted names, and poisoning them would replace a truthful
/// judgment with a refusal.
#[derive(Default)]
struct Binder {
    bound: std::collections::HashSet<String>,
}

impl Binder {
    /// Names inside an assignment-target shape, including the root reached
    /// through an attribute or subscript mutation.
    fn bind_target(&mut self, e: &ast::Expr) {
        match e {
            ast::Expr::Name(n) => {
                self.bound.insert(n.id.to_string());
            }
            ast::Expr::Tuple(t) => t.elts.iter().for_each(|e| self.bind_target(e)),
            ast::Expr::List(l) => l.elts.iter().for_each(|e| self.bind_target(e)),
            ast::Expr::Starred(s) => self.bind_target(&s.value),
            ast::Expr::Attribute(_) | ast::Expr::Subscript(_) => {
                if let Some(root) = mutation_root(e) {
                    self.bound.insert(root.to_string());
                }
            }
            _ => {}
        }
    }

    fn bind_params(&mut self, params: &ast::Parameters) {
        for p in params.iter() {
            self.bound.insert(p.name().to_string());
        }
    }

    /// A comprehension/generator's own `for` targets — the shared body
    /// behind list/set/dict-comprehension and generator-expression binding,
    /// which differ only in which AST node carries the `generators` field.
    fn bind_generators(&mut self, generators: &[ast::Comprehension]) {
        generators.iter().for_each(|g| self.bind_target(&g.target));
    }

    /// An optional captured name — the shared body behind `match`/`case`'s
    /// `MatchAs`/`MatchStar` `.name` and `MatchMapping`'s `.rest`, which
    /// differ only in which field carries the optional identifier.
    fn bind_opt_name(&mut self, name: &Option<ast::Identifier>) {
        if let Some(n) = name {
            self.bound.insert(n.to_string());
        }
    }
}

impl<'a> Visitor<'a> for Binder {
    fn visit_stmt(&mut self, stmt: &'a ast::Stmt) {
        match stmt {
            ast::Stmt::Assign(a) => a.targets.iter().for_each(|t| self.bind_target(t)),
            ast::Stmt::AugAssign(a) => self.bind_target(&a.target),
            ast::Stmt::AnnAssign(a) => self.bind_target(&a.target),
            ast::Stmt::Delete(d) => d.targets.iter().for_each(|t| self.bind_target(t)),
            ast::Stmt::For(f) => self.bind_target(&f.target),
            ast::Stmt::FunctionDef(f) => {
                self.bound.insert(f.name.to_string());
                self.bind_params(&f.parameters);
            }
            ast::Stmt::ClassDef(c) => {
                self.bound.insert(c.name.to_string());
            }
            ast::Stmt::With(w) => {
                for item in &w.items {
                    if let Some(v) = &item.optional_vars {
                        self.bind_target(v);
                    }
                }
            }
            ast::Stmt::Try(t) => {
                for h in &t.handlers {
                    let ast::ExceptHandler::ExceptHandler(h) = h;
                    if let Some(n) = &h.name {
                        self.bound.insert(n.to_string());
                    }
                }
            }
            _ => {}
        }
        visitor::walk_stmt(self, stmt);
    }

    fn visit_expr(&mut self, expr: &'a ast::Expr) {
        match expr {
            ast::Expr::Named(n) => self.bind_target(&n.target),
            ast::Expr::Lambda(l) => {
                if let Some(p) = &l.parameters {
                    self.bind_params(p);
                }
            }
            ast::Expr::ListComp(c) => self.bind_generators(&c.generators),
            ast::Expr::SetComp(c) => self.bind_generators(&c.generators),
            ast::Expr::DictComp(c) => self.bind_generators(&c.generators),
            ast::Expr::Generator(g) => self.bind_generators(&g.generators),
            _ => {}
        }
        visitor::walk_expr(self, expr);
    }

    /// `match`/`case` capture names. Patterns are not `Stmt`/`Expr` nodes —
    /// `walk_stmt`'s own `Stmt::Match` arm already reaches every pattern
    /// through `visit_match_case`/`visit_pattern` (the generated visitor's
    /// default descent), so overriding this one hook is enough; no hand
    /// rolled walk of `Stmt::Match` is needed. `MatchAs` (`case p:`, `case _
    /// as p:`), `MatchStar` (`case [*p]:`) and `MatchMapping`'s `rest`
    /// (`case {**p}:`) are the only pattern shapes that bind a name;
    /// `MatchOr`/`MatchSequence`/`MatchClass` carry no name of their own and
    /// reach their own sub-patterns through the default `walk_pattern`.
    fn visit_pattern(&mut self, pattern: &'a ast::Pattern) {
        match pattern {
            ast::Pattern::MatchAs(p) => self.bind_opt_name(&p.name),
            ast::Pattern::MatchStar(p) => self.bind_opt_name(&p.name),
            ast::Pattern::MatchMapping(p) => self.bind_opt_name(&p.rest),
            _ => {}
        }
        visitor::walk_pattern(self, pattern);
    }
}

pub fn parse(src: &str) -> Result<Scan, String> {
    // A snippet arrives with whatever indentation the shell quoting left on
    // it. `python -c "` … `"` snippets written across lines routinely start
    // with a leading space, which Python rejects as an indentation error —
    // a defect in how vouch received the text, not something the user wrote.
    let src = dedent(&crate::paths::normalize_newlines(src));
    let parsed = ruff_python_parser::parse_module(&src).map_err(|e| e.to_string())?;
    // `parse_module` is already `Err` for every ordinary syntax error; this
    // gate additionally refuses an `Ok` tree carrying unsupported-syntax
    // recoveries — newer-than-target syntax ruff still parsed but flags
    // rather than rejects outright. A recovered-around region is a region
    // nobody inspected.
    if !parsed.has_no_syntax_errors() {
        return Err(first_problem_line(&parsed));
    }
    let module = parsed.into_syntax();
    // A pre-pass over the whole module, before any call is judged, so a
    // call textually BEFORE its rebinding is refused too — poisoning is
    // order-blind on purpose (see `Binder`'s doc comment).
    let mut binder = Binder::default();
    for stmt in &module.body {
        binder.visit_stmt(stmt);
    }
    let mut flow = Flow { poisoned: binder.bound.clone(), ..Flow::default() };
    flow.analyze_suite(&module.body);
    let mut execution_order = ExecutionOrder::default();
    for stmt in &module.body {
        execution_order.visit_stmt(stmt);
    }
    let mut w = Walk {
        poisoned: binder.bound,
        receiver_origins: flow.receiver_origins,
        call_heads: flow.call_heads,
        call_arg_callables: flow.call_arg_callables,
        call_arg_values: flow.call_arg_values,
        call_arg_exprs: flow.call_arg_exprs,
        call_orders: execution_order.calls,
        ..Walk::default()
    };
    for stmt in &module.body {
        w.visit_stmt(stmt);
    }
    Ok(w.out)
}

/// The first reported problem, as one line: a syntax error if `parsed`
/// carries one, else the first unsupported-syntax recovery.
fn first_problem_line<T>(parsed: &ruff_python_parser::Parsed<T>) -> String {
    if let Some(e) = parsed.errors().first() {
        return first_line(&e.to_string());
    }
    match parsed.unsupported_syntax_errors().first() {
        Some(e) => first_line(&e.to_string()),
        None => "parse error".to_string(),
    }
}

fn first_line(s: &str) -> String {
    s.lines().next().unwrap_or("parse error").to_string()
}

/// Removes indentation that is common to every non-empty line.
///
/// Snippets are routinely embedded in a shell command with the whole block
/// indented. Python is whitespace-sensitive, so that indentation is a parse
/// error about vouch's own handling rather than about the code.
fn dedent(src: &str) -> String {
    let lines: Vec<&str> = src.lines().collect();
    // Counted and cut in CHARACTERS, never bytes. `trim_start`/`is_whitespace`
    // work on Unicode whitespace, which is not all one byte wide (a no-break
    // space or an ideographic space run to 2-3 bytes) — a byte offset taken
    // from one line's leading run can land inside a different line's
    // multi-byte character and slicing there panics instead of returning
    // through this module's `Ok`/`Err` contract.
    let indent = lines
        .iter()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.chars().take_while(|c| c.is_whitespace()).count())
        .min()
        .unwrap_or(0);
    if indent == 0 {
        return src.to_string();
    }
    lines
        .iter()
        .map(|l| {
            if l.chars().count() >= indent {
                l.chars().skip(indent).collect::<String>()
            } else {
                l.trim_start().to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Extract dynamically inferred capabilities from a Python script AST.
pub fn extract_capabilities(src: &str) -> crate::capability::CapabilitySet {
    use crate::capability::CapabilitySet;

    let parsed = match ruff_python_parser::parse_module(src) {
        Ok(parsed) if parsed.has_no_syntax_errors() => parsed.into_syntax(),
        _ => return CapabilitySet::EMPTY,
    };

    let mut caps = CapabilitySet::EMPTY;

    fn check_mod_name(name: &str, caps: &mut CapabilitySet) {
        let top = name.split('.').next().unwrap_or(name);
        match top {
            "socket" | "http" | "urllib" | "requests" | "httpx" | "aiohttp" | "ftplib" | "asyncio" => {
                caps.network = true;
            }
            "multiprocessing" | "pty" | "daemon" => {
                caps.daemon = true;
            }
            "shutil" | "tempfile" => {
                caps.external_paths = true;
            }
            "ctypes" | "_ctypes" | "cffi" | "_cffi_backend" => {
                caps.external_paths = true;
                caps.daemon = true;
            }
            _ => {}
        }
    }

    for stmt in parsed.body {
        match stmt {
            ast::Stmt::Import(import_stmt) => {
                for alias in &import_stmt.names {
                    check_mod_name(alias.name.as_str(), &mut caps);
                }
            }
            ast::Stmt::ImportFrom(from_stmt) => {
                if let Some(ref mod_name) = from_stmt.module {
                    check_mod_name(mod_name.as_str(), &mut caps);
                    if mod_name.as_str() == "os" {
                        for alias in &from_stmt.names {
                            if matches!(alias.name.as_str(), "system" | "popen" | "spawnl" | "spawnlp" | "spawnv" | "spawnvp") {
                                caps.daemon = true;
                            }
                        }
                    } else if mod_name.as_str() == "subprocess" {
                        for alias in &from_stmt.names {
                            if matches!(alias.name.as_str(), "Popen") {
                                caps.daemon = true;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    caps.union(crate::capability::extract_python_ast_capabilities(src));
    caps
}

/// The Python scanner.
pub struct Python;

impl crate::syntax::Scanner for Python {
    fn lang(&self) -> &'static str {
        "python"
    }
    fn scan(&self, src: &str) -> Result<Scan, String> {
        parse(src)
    }
    fn known_constructs(&self) -> &'static [&'static str] {
        KNOWN_CONSTRUCTS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `has_no_syntax_errors()` is the part of the gate an ordinary broken
    /// snippet never reaches — `parse_module` already returns `Err` for a
    /// plain syntax error before this check ever runs (see `parse` above).
    /// The gate exists for a second, different shape: text that IS valid
    /// grammar but uses syntax newer than the parser's default target
    /// version (3.10), which ruff parses and flags rather than rejects. A
    /// PEP 695 type-alias statement (added in 3.12) is exactly that shape,
    /// so this exercises the gate directly, through the real public
    /// entry point, with no hand-built error data.
    #[test]
    fn syntax_too_new_for_the_default_target_is_still_refused() {
        assert!(parse("type X = int").is_err());
    }

    /// A no-break space (U+00A0) is `char::is_whitespace()` but 2 bytes wide
    /// in UTF-8; the fixed `dedent` counts and cuts in characters, so a
    /// byte-offset computed from one line's leading run can no longer land
    /// inside a different line's multi-byte character. Reproduces the
    /// review's exact input.
    #[test]
    fn dedent_does_not_panic_on_multi_byte_leading_whitespace() {
        assert_eq!(dedent(" x = 1\n\u{a0}y = 2"), "x = 1\ny = 2");
    }

    /// Every binding form poisons its name: a later call through it must
    /// emit the rebound_name note and no cmd for that call (spec 2026-08-09,
    /// review finding 2). Import bindings are deliberately NOT poison — the
    /// `imported` map already resolves them to their true dotted names.
    #[test]
    fn a_rebound_name_is_not_read_as_the_original() {
        for src in [
            "p = 1\np('x')",                              // assignment
            "p += 1\np('x')",                             // augmented
            "p: int = 1\np('x')",                         // annotated
            "(p := 1)\np('x')",                           // walrus
            "def p(a): pass\np('x')",                     // def
            "class p: pass\np('x')",                      // class
            "for p in y: p('x')",                         // for target
            "with y as p: p('x')",                        // with-as
            "[p for p in y]\np('x')",                     // comprehension target
            "try:\n    pass\nexcept E as p:\n    p('x')", // except-as
            "match y:\n    case p:\n        p('x')",      // match capture
            "def f(p):\n    p('x')",                      // parameter called in the body
        ] {
            let scan = parse(src).expect(src);
            assert!(
                scan.constructs.iter().any(|n| n == "rebound_name"),
                "{src}: no rebound_name note; constructs = {:?}",
                scan.constructs
            );
            assert!(
                !scan.commands.iter().any(|c| c.head == "python:p"),
                "{src}: the call was still read as the plain name"
            );
        }
    }

    /// A rebound ROOT of a dotted module head refuses the module reading.
    #[test]
    fn a_rebound_module_root_is_not_read_as_the_module() {
        // Neutral module name on purpose (fixture-string discipline above).
        let scan = parse("import m\nm = 1\nm.load('x')").expect("parses");
        assert!(scan.constructs.iter().any(|n| n == "rebound_name"));
        assert!(!scan.commands.iter().any(|c| c.head.starts_with("python:m.")));
    }

    /// Plain imports still resolve truthfully — no poison.
    #[test]
    fn imports_are_not_poison() {
        let scan = parse("from a.b import c as d\nd('x')").expect("parses");
        assert!(scan.commands.iter().any(|c| c.head == "python:a.b.c"));
        assert!(!scan.constructs.iter().any(|n| n == "rebound_name"));
    }

    #[test]
    fn a_static_dotted_subscript_is_recorded_structurally() {
        let scan = parse("open(sys.argv[1], 'w')").expect("parses");
        let reference = scan.indexed_values[0].get(&0).expect("the first call argument has a reference");
        assert_eq!(reference.name, "sys.argv");
        assert_eq!(reference.index, 1);
        assert!(scan.commands[0].unread_args.contains(&0));

        let unrelated = parse("open(other.values[2], 'w')").expect("parses");
        let reference = unrelated.indexed_values[0]
            .get(&0)
            .expect("the scanner records structure without deciding which name matters");
        assert_eq!(reference.name, "other.values");
        assert_eq!(reference.index, 2);
    }

    #[test]
    fn plain_name_assignments_preserve_an_indexed_reference() {
        let scan = parse("p = sys.argv[2]\nq = p\nopen(q, 'w')").expect("parses");
        let reference = scan.indexed_values[0].get(&0).expect("the assigned reference reached the call");
        assert_eq!(reference.name, "sys.argv");
        assert_eq!(reference.index, 2);
        assert_eq!(scan.commands[0].args[0], MARKER);
        assert!(scan.commands[0].unread_args.contains(&0));
    }

    #[test]
    fn a_dynamic_reassignment_discards_an_indexed_reference() {
        let scan = parse("p = sys.argv[1]\np = compute()\nopen(p, 'w')").expect("parses");
        let open = scan
            .commands
            .iter()
            .position(|command| command.head == "python:open")
            .expect("open call was scanned");
        assert!(scan.indexed_values[open].is_empty());
        assert!(scan.commands[open].unread_args.contains(&0));
    }

    #[test]
    fn unsupported_index_or_value_shapes_carry_no_reference() {
        for source in [
            "open(sys.argv[i], 'w')",
            "open(sys.argv[-1], 'w')",
            "open(sys.argv[1:], 'w')",
            "open(sys.argv[18446744073709551616], 'w')",
            "open(sys.argv[1] + '/child', 'w')",
            "open(f'{sys.argv[1]}/child', 'w')",
        ] {
            let scan = parse(source).expect(source);
            assert!(
                scan.indexed_values[0].is_empty(),
                "unsupported shape acquired a reference: {source}: {:?}",
                scan.indexed_values[0]
            );
            assert!(scan.commands[0].unread_args.contains(&0), "{source}: argument became readable");
        }
    }
}
