# Changelog

## 0.70.1 (2026-12-03)


### Bug Fixes

* **Narrow Windows allow_paths test fixture in python_path_resolution_test so parent-directory traversal tests stay outside allowed paths on Windows CI**
  - **Problem & Explanation:** Narrow Windows allow_paths test fixture in python_path_resolution_test so parent-directory traversal tests stay outside allowed paths on Windows CI.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.

## 0.70.0 (2026-12-03)


### Features

* **Resolve Python local path variables and pure path compositions (pathlib.Path, slash operator, .joinpath, os.path.join, str, and .parent) against write, protected-path, and os.chdir policy via knowledge schema v18 (immutable_result, value_op, value_attrs) while keeping conditional, mutated, unknown-receiver, symlink-escape, and shell-metacharacter paths fail-closed**
  - **Problem & Explanation:** Resolve Python local path variables and pure path compositions (pathlib.Path, slash operator, .joinpath, os.path.join, str, and .parent) against write, protected-path, and os.chdir policy via knowledge schema v18 (immutable_result, value_op, value_attrs) while keeping conditional, mutated, unknown-receiver, symlink-escape, and shell-metacharacter paths fail-closed.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.

## 0.69.0 (2026-11-26)


### Features

* **Recognize Codex namespaced built-in tools in shipped knowledge**
  - **Problem & Explanation:** Codex PreToolUse hooks concatenate a built-in tool's namespace and name without a separator, sending wire tool names such as collaborationsend_message, collaborationfollowup_task, collaborationwait_agent, collaborationspawn_agent, collaborationlist_agents, collaborationinterrupt_agent, clockcurr_time, clocksleep, webrun, and tool_searchtool_search_tool alongside unnamespaced get_goal. Because shipped knowledge only listed the unprefixed tool names and the setup replay harvester dropped the Codex namespace field, live multi-agent Codex sessions stopped repeatedly on unmodeled_tool asks while pre-live replays missed the gap.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.


### Bug Fixes

* **Preserve Codex function-call namespaces when harvesting transcripts for setup replay**
  - **Problem & Explanation:** Codex PreToolUse hooks concatenate a built-in tool's namespace and name without a separator, sending wire tool names such as collaborationsend_message, collaborationfollowup_task, collaborationwait_agent, collaborationspawn_agent, collaborationlist_agents, collaborationinterrupt_agent, clockcurr_time, clocksleep, webrun, and tool_searchtool_search_tool alongside unnamespaced get_goal. Because shipped knowledge only listed the unprefixed tool names and the setup replay harvester dropped the Codex namespace field, live multi-agent Codex sessions stopped repeatedly on unmodeled_tool asks while pre-live replays missed the gap.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.

## 0.68.0 (2026-11-26)


### Features

* **Unify default state directory onto persistent user storage (~/.local/state/vouch on Unix and %LOCALAPPDATA%/vouch/state on Windows) across CLI commands, host hooks, daemon sessions, and vouch-codex-broker, and accept --state-dir on Claude Code**
  - **Problem & Explanation:** journal::state_dir now defaults to $XDG_STATE_HOME/vouch or ~/.local/state/vouch on Unix and %LOCALAPPDATA%/vouch/state or %USERPROFILE%/.local/state/vouch on Windows when VOUCH_STATE_DIR is unset, unifying vouch doctor, vouch why, vouch review, vouch tui, host hooks, daemon sessions, vouch-codex-broker, and verification helpers onto one durable journal. For example, running vouch doctor in a fresh terminal now reads live decisions from ~/.local/state/vouch instead of reporting zero decisions from an empty temp directory, and deleting the installed binary blocks shell tool execution fail-closed across hosts instead of silently failing open.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.
* **Wrap live PreToolUse hook registrations fail-closed across Claude Code, Codex, and Antigravity so a missing or failed gate binary blocks execution instead of failing open while keeping outcome and shadow hooks non-disruptive**
  - **Problem & Explanation:** vouch install now wraps live PreToolUse registrations across Claude Code, Codex (Bash and PowerShell), and Google Antigravity (Unix sh and Windows cmd) so a missing, non-executable, or non-zero-exiting gate executable discards partial stdout and emits the host's structured deny JSON fail-closed, while PostToolUse, PostToolUseFailure, PermissionDenied, and shadow PreToolUse hooks stay non-disruptive. Ownership parsing, moved-binary repointing, live-to-shadow stand-down, and vouch uninstall handle both legacy bare commands and wrapped commands while preserving unrelated and lookalike hooks, and Claude Code now accepts explicit --state-dir symmetrically with Codex and Antigravity.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.


### Bug Fixes

* **Update Antigravity hooks path references in vouch-update and vouch-status skills to ~/.gemini/config/hooks.json**
  - **Problem & Explanation:** When a registered vouch binary was removed, made non-executable, or exited non-zero after hook wiring, Claude Code and Codex treated the failed spawn as a non-blocking hook error and allowed tool calls to execute ungated. Separate default state directory fallbacks also split bare CLI commands, Claude Code hooks, and vouch-codex-broker into an ephemeral OS temp directory while Codex and Antigravity wrote live journals into persistent user storage.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.

## 0.67.2 (2026-11-26)


### Bug Fixes

* **Honor daemon.socket_path in daemon and hook paths and remove inert daemon.fail_closed setting**
  - **Problem & Explanation:** Honor daemon.socket_path in daemon and hook paths and remove inert daemon.fail_closed setting.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.

## 0.67.1 (2026-11-26)


### Bug Fixes

* **Automatically rotate and checkpoint journal.wal at 64 KiB during appends**
  - **Problem & Explanation:** Normal hook appends wrote every decision frame to journal.wal and journal.jsonl without ever truncating or checkpointing journal.wal until a read path ran, allowing journal.wal to grow past 100 MiB in active environments. Journal appends now atomically rotate and checkpoint journal.wal once it reaches 64 KiB using a tail-bounded deduplication window, keeping steady-state WAL size bounded while remaining safe under concurrent hook processes.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.
* **Cover write_file and edit_file in Antigravity hook installation and knowledge**
  - **Problem & Explanation:** Cover write_file and edit_file in Antigravity hook installation and knowledge.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.
* **Honor [logging] journal_format = "binary" in hook and daemon execution**
  - **Problem & Explanation:** Honor [logging] journal_format = "binary" in hook and daemon execution.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.
* **Reject invalid [lang.&lt;L&gt;] parser_mode values at config load and align docs**
  - **Problem & Explanation:** Reject invalid [lang.&lt;L&gt;] parser_mode values at config load and align docs.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.
* **Remove unwired sandbox, runtime, shared-memory, container-socket, and transitive-resolver subsystems and enforce live config wiring**
  - **Problem & Explanation:** Five subsystems totaling over 10,000 lines of source,
tests, and configuration schema were deserialized or compiled without any live
runtime caller in the decision, daemon, or hook pipeline: the sandbox and
cgroups configuration tables, the runtime and eBPF tracing tables, the daemon
shared-memory transport ring, the container runtime socket detector, and the
workspace manifest and transitive import resolver in capability analysis.
Keeping unwired config keys created a silent false sense of enforcement where
an operator could set sandbox or runtime options that had zero effect at run
time.
  - **Example Scenario:** An operator configures sandbox cgroup memory limits or eBPF
tracing in config.toml expecting kernel isolation; previously the keys parsed
silently with no runtime enforcement, whereas now unknown inert keys fail fast
at load time and the schema reference documents only live settings.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Removes the unwired sandbox, runtime, daemon shared-memory, container
runtime socket, and transitive lockfile resolver subsystems, regenerates the
JSON schemas and reference documentation, updates the glossary and example
configuration, and adds a regression test verifying every top-level Config
field has a live runtime consumer outside config loading.

## 0.67.0 (2026-11-07)


### Features

* **Add cryptographic selective disclosure proof export and verification for redacted binary audit bundles**
  - **Problem & Explanation:** Compliance auditors reviewing a redacted audit bundle previously could not verify a subset of records in plaintext without receiving the entire unredacted binary journal. vouch doctor now supports --export-disclosure and --verify-disclosure (with --session, --from, --to, and --seq filters) to export and cryptographically verify a self-contained VDIS selective disclosure proof whose plaintext records and per-record blake3 digests match the Ed25519-signed hash chain in the redacted bundle.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.
* **Add interactive TUI rule builder presets for place-scoped programs, executable location trust, and directory trust zones**
  - **Problem & Explanation:** Operators previously had to hand-author TOML tables for place-scoped program recognition, executable location trust, and directory trust zones in the interactive TUI rule builder. The TUI rule builder now provides PlaceScopedProgram, TrustProgram, and TrustZone presets that pre-populate the resolved binary path and working directory from the selected prompt record, simulate the candidate against the session log, and atomically write either a place-scoped program entry to my-knowledge.toml or a run trust entry to config.toml.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.
* **Add Linux cgroups v2 block I/O weight, device latency QoS targets, and per-device io.stat telemetry accounting**
  - **Problem & Explanation:** Linux cgroups v2 sandboxes now provision proportional block I/O weight (io_weight writing io.weight) and device latency QoS targets (io_latency writing io.latency), and parse per-device io.stat accounting telemetry (rbytes, wbytes, rios, wios, dbytes, dios).
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.
* **Propagate native FFI capabilities across Python ctypes and cffi shared library loaders and inline C compilation**
  - **Problem & Explanation:** The Python transitive import and capability resolver now models ctypes (CDLL, PyDLL, WinDLL, OleDLL, cdll.LoadLibrary) and cffi (FFI.dlopen, FFI.cdef, FFI.verify, FFI.set_source, FFI.compile) native library loading, propagating external_paths and daemon capabilities across module boundaries and flagging dynamic library paths, inline C compilation, and process-spawning symbols with dynamic_eval.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.
* **Propagate taint and extract nested commands across PowerShell event subscription actions and runspace pipelines**
  - **Problem & Explanation:** The PowerShell pipeline scanner now descends into Register-ObjectEvent, Register-EngineEvent, Register-WmiEvent, and Register-CimIndicationEvent -Action script blocks (seeding $Event, $EventSubscriber, $Sender, $EventArgs, and $Args from -MessageData or Dynamic) and models [powershell]::Create() runspace method chains (.AddScript, .AddCommand, .AddArgument, .AddParameter, .Invoke, .BeginInvoke) so nested commands and tainted arguments reach guard evaluation.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.

## 0.66.0 (2026-11-05)


### Features

* **Add cryptographic field redaction (--redact-fields) and zero-knowledge BLAKE3 field commitment verification (--prove-field) to vouch doctor audit bundles**
  - **Problem & Explanation:** Incident-response exports via vouch doctor --export-bundle previously included plaintext command, working-directory, and environment fields inside the zstd-compressed audit archive. Passing --redact-fields <cmd,cwd,env,...> now strips the selected plaintext fields while embedding per-record BLAKE3 salted field commitment digests and a bundle-level commitment Merkle root in the Ed25519-signed manifest, and vouch doctor --verify-bundle <path> --prove-field <seq>:<field>=<candidate> verifies candidate plaintext values against the signed bundle offline.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.
* **Add interactive TUI rule builder and candidate synthesis for per-program [[write.scope]] rules and place-scoped [[run.guards]] overrides**
  - **Problem & Explanation:** In the interactive TUI (vouch tui), write-scope and guard prompts previously offered only flat path additions or global guard edits. Pressing b or e on a write.scope node or guard node in the Policy Visualizer now cycles and stages structured [[write.scope]] rules (ProgramProject, ProgramCustom, ProjectDefault) and place-scoped [[run.guards]] overrides (PlaceScopedCwd, GlobalGuard), while the Candidate Suggestions engine synthesizes these scoped rules directly from live journal ask events.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.
* **Add Linux cgroups v2 CPU weight (cpu.weight), idle scheduling (cpu.idle), and peak memory telemetry (memory.peak and memory.swap.peak) to [run.sandbox.cgroups]**
  - **Problem & Explanation:** On Linux hosts with cgroups v2 sandboxing enabled, [run.sandbox.cgroups] now supports cpu_weight (1..=10000) and cpu_idle (true/false) to provision cpu.weight and cpu.idle in ephemeral child scopes, and CgroupScope samples memory.peak and memory.swap.peak high-water marks prior to scope teardown.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.
* **Propagate transitive capabilities across Python importlib.import_module, __import__, runpy.run_module, and runpy.run_path calls and flag dynamic module targets**
  - **Problem & Explanation:** Propagate transitive capabilities across Python importlib.import_module, __import__, runpy.run_module, and runpy.run_path calls and flag dynamic module targets.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.
* **Track PowerShell [Environment]::SetEnvironmentVariable and GetEnvironmentVariable taint and model $ExecutionContext.InvokeCommand reflective script-block execution**
  - **Problem & Explanation:** The PowerShell pipeline control-flow graph now unifies [Environment]::SetEnvironmentVariable and [Environment]::GetEnvironmentVariable (as well as [System.Environment] qualifiers and ExpandEnvironmentVariables) with the $env:<NAME> taint lattice, and models $ExecutionContext.InvokeCommand.InvokeScript, NewScriptBlock, ExpandString, and [ScriptBlock]::Create(...).Invoke() as reflective execution sinks.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.

## 0.65.0 (2026-11-05)


### Features

* **Enforce byte-exact memory.high throttling and inspect memory.swap.current and memory.swap.events telemetry in Linux cgroups v2 sandboxes**
  - **Problem & Explanation:** Support byte-exact memory high-watermark throttling and memory swap current and swap event telemetry in Linux cgroups v2 sandboxes.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.
* **Export and verify session-scoped and time-windowed cryptographic audit bundle slices in vouch doctor**
  - **Problem & Explanation:** Add session-scoped and time-windowed cryptographic audit bundle slice export and offline boundary verification to vouch doctor.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.
* **Propagate taint across PowerShell reference parameter mutations and Set-Variable, Get-Variable, New-Variable, and Clear-Variable reflection cmdlets**
  - **Problem & Explanation:** Propagate taint across PowerShell reference parameter write-backs, aliased reference mutations, and variable reflection cmdlets.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.
* **Synthesize and stage whole-tool and field-scoped tool rules in the interactive TUI RuleBuilder and Policy Visualizer**
  - **Problem & Explanation:** Extend the interactive TUI RuleBuilder and Policy Visualizer to synthesize and stage whole-tool action rules and field-scoped tool rules into my-knowledge.toml from recorded non-Bash tool prompt evidence.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.
* **Track Node.js vm dynamic compilation and Worker thread instantiation taint and transitive capabilities in JavaScript and TypeScript analysis**
  - **Problem & Explanation:** Track Node.js vm dynamic compilation and Worker thread instantiation taint and transitive file capabilities across the JavaScript and TypeScript AST scanner and import resolver.
  - **Example Scenario:** Verified through automated test suite and regression coverage.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unmodeled or unhandled. After: evaluated and enforced according to updated specification.

## 0.64.0 (2026-10-30)


### Features

* **Add interactive TUI rule builder support for exact_args program rules and verified script_constructs overrides**
  - **Problem & Explanation:** `vouch tui` previously synthesized subcommand-based `[[program]]` entries and global `[lang.<L>.constructs]` settings, leaving no interactive workflow to build argument-scoped `exact_args` program rules or SHA-256 content-pinned `[[lang.<L>.script_constructs]]` overrides. `TuiEngine` (`src/tui/engine.rs`), `TuiApp` (`src/tui/app.rs`), and `RuleCandidateNode` (`src/tui/graph.rs`) now synthesize `exact_args` candidates (`e` key in the Policy Visualizer) and verified `[[lang.<L>.script_constructs]]` overrides (with canonical script path and SHA-256 content digest when `runs_file` script provenance is present), render live TOML previews in the Rule Builder modal, and persist rules atomically to `my-knowledge.toml` or `config.toml`.
  - **Example Scenario:**
    ```toml
    # Persisted to my-knowledge.toml via 'e' (exact_args mode) in vouch tui:
    [[program]]
    match = ["open"]
    exact_args = [["-a", "Calendar"]]
    value_options = ["-a"]

    # Persisted to config.toml for a runs_file script construct prompt in vouch tui:
    [[lang.bash.script_constructs]]
    paths = ["/workspace/repo/scripts/deploy.sh"]
    sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    constructs = { function_def = "allow" }
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged (synthesizes existing `[[program]] exact_args` in `my-knowledge.toml` and `[[lang.<L>.script_constructs]]` in `config.toml`).
    - *Behavior Contrast:* Before: operators had to hand-author `exact_args` vectors and compute script SHA-256 digests manually outside the TUI. After: `vouch tui` interactively previews and persists both `exact_args` rules and SHA-256-pinned `[[lang.<L>.script_constructs]]` overrides.
* **Add Linux cgroups v2 memory swap ceiling (memory_swap_max_bytes) and OOM group kill (memory_oom_group) enforcement**
  - **Problem & Explanation:** `[sandbox.cgroups]` previously enforced `memory.max` (`memory_max_bytes`) without bounding anonymous swap usage (`memory.swap.max`) or enforcing atomic whole-cgroup OOM termination (`memory.oom.group`), allowing a runaway child process tree to spill into swap or leave orphaned sibling processes alive after a partial kernel OOM kill. `CgroupsConfig` (`src/config.rs`) and `apply_cgroup_limits_at_root` / `check_cgroups_v2_status_at_root` (`src/runtime/sandbox.rs`) now validate and write `memory.swap.max` (`0` for zero-swap enforcement or positive byte ceilings) and `memory.oom.group` (`1\n` when `true`), surface pre-execution readiness in `vouch doctor`, and update the configuration schema and reference docs.
  - **Example Scenario:**
    ```toml
    [sandbox.cgroups]
    memory_max_bytes = 2147483648
    memory_swap_max_bytes = 0
    memory_oom_group = true
    ```
  - **Delta:**
    - *Configuration Delta:* Added optional `[sandbox.cgroups] memory_swap_max_bytes` (`u64`, `0` allowed) and `memory_oom_group` (`bool`) in `config.toml`.
    - *Behavior Contrast:* Before: `[sandbox.cgroups]` wrote only `memory.max`, `pids.max`, `cpu.max`, and `io.max`. After: `[sandbox.cgroups]` also enforces `memory.swap.max` and `memory.oom.group` on Linux cgroups v2 hierarchies.
* **Add offline cryptographic audit bundle compaction and merge via vouch doctor --merge-bundles**
  - **Problem & Explanation:** Operators exporting incremental delta audit bundles (`--export-bundle <out> --since <parent>`) over time accumulated multi-file `.vbundle` chains that required passing every segment in sequence to `--verify-bundle`. `merge_vlog_bundles` (`src/journal_vlog.rs`) and `vouch doctor --merge-bundles <b1.vbundle> <b2.vbundle> ... --output <merged.vbundle>` (`src/main.rs`) now verify each input bundle's SHA-256 seal, validate contiguous or overlapping sequence-index and BLAKE3 `chain_tag` continuity across segments, deduplicate overlapping records while rejecting divergent tampering at identical sequence numbers, rebuild a unified `.vlog` + `.vidx` + terminal `.vchk` checkpoint, and seal a consolidated `.vbundle`.
  - **Example Scenario:**
    ```bash
    vouch doctor --merge-bundles /tmp/base.vbundle /tmp/delta-1.vbundle /tmp/delta-2.vbundle --output /tmp/consolidated.vbundle
    vouch doctor --verify-bundle /tmp/consolidated.vbundle
    ```
  - **Delta:**
    - *Configuration Delta:* Updated shipped `vouch` entry in `knowledge.toml` (`value_options` includes `--merge-bundles`, `--output`, `-o`) and added `--merge-bundles` / `--output` (`-o`) to `vouch doctor`.
    - *Behavior Contrast:* Before: multi-segment `.vbundle` archives could be verified together (`--verify-bundle`) but not compacted offline into a single sealed bundle. After: `--merge-bundles` verifies chain continuity and compacts contiguous or overlapping bundles into one standalone `.vbundle`.
* **Propagate PowerShell taint across scope-qualified variables (using, script, global) and parallel or background job scriptblocks**
  - **Problem & Explanation:** `VariableTaintTable` and `PsControlFlowGraph` (`src/powershell_pipeline.rs`) previously normalized variable lookups without stripping outer `${...}` braces or resolving `$using:` cross-runspace variable captures (`$using:var`, `${using:var}`, `@using:splat`) and `Start-Job` / `Start-ThreadJob` / `Invoke-Command` `-ArgumentList` (`$args`, `param(...)`) bindings. `VariableTaintTable` now normalizes braced and unbraced scope qualifiers (`$using:`, `$script:`, `$global:`, `$local:`, `$private:`), isolates child runspace local mutations inside `ForEach-Object -Parallel { ... }` while propagating `$using:` captures from the caller scope, and binds `-ArgumentList` taint into background job and `Invoke-Command` scriptblocks.
  - **Example Scenario:**
    ```powershell
    $cmd = $env:UNTRUSTED_PAYLOAD
    1..4 | ForEach-Object -Parallel { Invoke-Expression $using:cmd }
    Start-Job -ScriptBlock { param($p) Invoke-Expression $p } -ArgumentList $cmd
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: `$using:var`, `${script:var}`, and `Start-Job -ArgumentList` did not propagate caller taint across parallel or background scriptblock boundaries. After: scope-qualified variables and parallel/job scriptblocks propagate taint deterministically while keeping parallel child runspace mutations isolated.
* **Track JavaScript and TypeScript dynamic import() expressions and module.createRequire bindings in AST and transitive capability analysis**
  - **Problem & Explanation:** The native JavaScript/TypeScript AST scanner (`src/javascript.rs`) and `TransitiveImportResolver` (`src/capability.rs`) previously tracked static `import ... from` declarations and direct `require("...")` calls, missing ESM `await import(...)` (`ImportExpression`) and `createRequire(...)` from `module` / `node:module`. `JsVisitor`, `JsCapVisitor`, and `JsImportVisitor` now resolve literal `import("...")` and `createRequire` alias specifiers (stripping `"node:"` prefixes for built-in capability rules and following relative module edges across the transitive import graph) while emitting `dynamic_call` / `DynamicTarget` taint on variable, template-interpolated, or concatenated module specifiers.
  - **Example Scenario:**
    ```javascript
    import { createRequire } from 'node:module';
    const customReq = createRequire(import.meta.url);
    const cp = customReq('node:child_process');
    cp.execSync('id');
    const mod = await import('./helper.mjs');
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: `createRequire` aliases and dynamic `import(...)` expressions were not followed into imported relative modules or matched against built-in capability rules. After: literal `import()` and `createRequire` specifiers resolve transitively and non-literal specifiers flag dynamic module loading.

## 0.63.0 (2026-10-22)


### Features

* **Add [[lang.&lt;L&gt;.script_constructs]] per-script construct overrides with canonical path and SHA-256 content digest verification**
  - **Problem & Explanation:** Language constructs discovered inside `runs_file` scripts (`sh scripts/helper.sh`) were previously evaluated solely against the global `[lang.<L>.constructs]` table with no provenance recording which script file emitted them. `inspect_script_file` in `src/guards.rs` now resolves canonical script paths (`std::fs::canonicalize`, resolving symlinks and failing closed when missing or unreadable) and computes SHA-256 content digests (`Hit.script_path`, `Hit.script_sha256`), and `[[lang.<L>.script_constructs]]` in `src/config.rs` and `src/engine.rs` overrides construct verdicts (`allow`, `ask`, `deny`) only for verified script files while keeping global construct policies intact for inline commands and other scripts.
  - **Example Scenario:**
    ```toml
    [lang.bash.constructs]
    function_def = "deny"

    [[lang.bash.script_constructs]]
    paths = ["/workspace/repo/scripts/helper.sh"]
    sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    constructs = { function_def = "allow" }
    ```
  - **Delta:**
    - *Configuration Delta:* Added optional `[[lang.<L>.script_constructs]]` tables (`paths`, optional `sha256`, `constructs`) in `config.toml`.
    - *Behavior Contrast:* Before: constructs inside `runs_file` scripts inherited only global `[lang.<L>.constructs]` settings. After: verified canonical scripts (with optional SHA-256 content-digest pinning) can override specific construct actions without weakening global construct enforcement.
* **Add exact_args program recognition for complete argument sequences and zero-argument invocations (knowledge schema v11)**
  - **Problem & Explanation:** `[[program]]` entries previously scoped recognition by positional `subcommands` or `subcommand_paths` (skipping flag-value pairs) or flags-only `standalone_flags`, leaving no way to recognize a program only for specific flag-value argument vectors such as `open -a Calendar` on macOS. `Program.exact_args: Option<Vec<Vec<String>>>` (`KNOWLEDGE_SCHEMA_VERSION = 11`) in `src/guards.rs` and `src/knowledge.rs` matches complete, readable argument vectors (including `[]` for zero-argument invocations) whole-token on the unquoted view under `case_sensitive_flags`, refusing `args_from_input` wrappers (`xargs`, `find -exec`) while preserving all normal guards and write checks.
  - **Example Scenario:**
    ```toml
    [[program]]
    match = ["open"]
    exact_args = [["-a", "Calendar"], ["-a", "Preview"]]
    value_options = ["-a"]
    ```
  - **Delta:**
    - *Configuration Delta:* Added optional `exact_args: Option<Vec<Vec<String>>>` on `[[program]]` in `knowledge.toml` / `my-knowledge.toml` (schema v11).
    - *Behavior Contrast:* Before: flag-value pairs like `-a <app>` could not scope program recognition. After: `exact_args` recognizes only the exact listed argument sequences while unlisted arguments ask as `unmodeled_command`.
* **Add incremental delta audit bundle export (--since) and multi-bundle offline chain verification (--verify-bundle)**
  - **Problem & Explanation:** Exporting cryptographic audit bundles previously copied the entire binary journal on every archive run. Adding `vouch doctor --export-bundle <path> --since <parent.vbundle>` in `src/journal_vlog.rs` and `src/main.rs` emits compact version 2 (`VLOG_BUNDLE_VERSION_V2`) delta bundles (`VLOG_BUNDLE_FLAG_DELTA`) anchored to the parent bundle's SHA-256 seal, sequence index, and terminal chain tag (`export_vlog_delta_bundle`), and repeatable `--verify-bundle` flags (`verify_vlog_bundle_chain`) verify multi-bundle chains offline from genesis.
  - **Example Scenario:**
    ```bash
    vouch doctor --export-bundle /tmp/base.vbundle
    vouch doctor --export-bundle /tmp/delta-1.vbundle --since /tmp/base.vbundle
    vouch doctor --verify-bundle /tmp/base.vbundle --verify-bundle /tmp/delta-1.vbundle
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged (uses `[logging] journal_format = "binary"`).
    - *Behavior Contrast:* Before: `--export-bundle` exported the full `.vlog` from genesis and `--verify-bundle` inspected a single file. After: `--export-bundle <out> --since <parent>` exports incremental delta bundles and repeatable `--verify-bundle` verifies multi-bundle chain continuity offline.
* **Add Linux cgroups v2 Pressure Stall Information telemetry and psi_stall_warn_pct backpressure thresholds**
  - **Problem & Explanation:** Linux cgroups v2 telemetry previously inspected discrete throttle and limit event counters (`memory.events`, `pids.events`, `cpu.stat`) without measuring kernel Pressure Stall Information (`cpu.pressure`, `memory.pressure`, `io.pressure`). `CgroupsConfig` (`psi_stall_warn_pct`) in `src/config.rs` and `CgroupPsiLine`, `CgroupPsiMetric`, `CgroupPressureReport`, `parse_cgroup_psi`, `read_pressure_report`, and `exceeding_psi_subsystems` in `src/runtime/sandbox.rs` now read Linux PSI `some` and `full` (`avg10`, `avg60`, `avg300`, `total` microsecond stall counters) and flag contended subsystems exceeding `psi_stall_warn_pct`.
  - **Example Scenario:**
    ```toml
    [sandbox.cgroups]
    psi_stall_warn_pct = 25.0
    ```
  - **Delta:**
    - *Configuration Delta:* Added optional `[sandbox.cgroups] psi_stall_warn_pct` (`0.0 < pct <= 100.0`).
    - *Behavior Contrast:* Before: cgroups v2 telemetry inspected only discrete event counters. After: parses continuous Linux PSI stall percentages and total stalled microseconds across CPU, memory, and I/O and evaluates `psi_stall_warn_pct` backpressure thresholds.
* **Model vouch model subcommands with in_place_edit guard rules on --write and add vouch model tool --snippet-from CLI flag**
  - **Problem & Explanation:** Invoking `vouch model` previously asked as `unmodeled_command` because `model` was missing from the shipped `vouch` entry in `knowledge.toml`, and `vouch model tool` supported single-language `--snippet <field:lang>` without multi-language `language_from` / `language_values` mappings. `knowledge.toml` now models `vouch model` and its flag vocabulary with `in_place_edit` guard rules when `--write` / `-w` is passed (leaving dry-run candidate inspection unguarded), and `src/cli/model.rs` adds `--snippet-from <field:lang_field:k=v,...>` on `vouch model tool`.
  - **Example Scenario:**
    ```bash
    vouch model program open --value-flag -a
    vouch model tool mcp__srv__exec --snippet-from code:lang:py=python,sh=bash --write
    ```
  - **Delta:**
    - *Configuration Delta:* Updated shipped `vouch` entry in `knowledge.toml` and added `--snippet-from` to `vouch model tool`.
    - *Behavior Contrast:* Before: `vouch model` prompted as `unmodeled_command` and `vouch model tool` could not emit `language_from` / `language_values` mappings. After: dry-run `vouch model` commands allow, `--write` / `-w` trips `in_place_edit`, and `--snippet-from` generates multi-language tool snippet entries.

## 0.62.0 (2026-10-21)


### Features

* **Add an in-session config.toml amendment undo stack and unified diff patch preview modal to the Policy Visualizer TUI**
  - **Problem & Explanation:** Applying single (`a`) or batch (`A`) policy amendments from `ViewTab::Visualizer` in `vouch tui` previously wrote directly to `config.toml` without an in-session rollback mechanism or a unified TOML patch preview across staged nodes. `TuiEngine` (`src/tui/engine.rs`) and `TuiApp` (`src/tui/app.rs`) now maintain an in-session `ConfigUndoSnapshot` stack (`u` key) that atomically restores the pre-amendment `config.toml` contents, re-evaluates the active policy DAG, and restores reverted review candidates, alongside a unified diff patch preview modal (`Shift+P` / `P` key) that renders the exact `--- a/config.toml` / `+++ b/config.toml` diff for all staged nodes before saving.
  - **Example Scenario:**
    ```text
    # In `vouch tui` -> Tab (Policy Visualizer):
    # Stage [PATH] and [RULE] nodes with Space, press 'P' to inspect the unified config.toml diff,
    # press 'A' to apply atomically, and press 'u' to roll back the last applied amendment.
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged (TUI workflow enhancement).
    - *Behavior Contrast:* Before: applied amendments (`a`/`A`) in the Policy Visualizer required manual editing of `config.toml` to revert. After: maintains an in-session undo stack (`u`) with atomic rollback and unified TOML diff preview (`P`).

* **Enforce Linux cgroups v2 cpu.max bandwidth quotas with cpu.stat throttling inspection and io.max block device throughput limits**
  - **Problem & Explanation:** Linux cgroups v2 sandboxed execution scopes previously enforced `memory.max`, `memory.high`, and `pids.max` while relying on hard process-killing `RLIMIT_CPU` for processor bounds and leaving block device I/O unthrottled. `CgroupsConfig` (`src/config.rs`) and `CgroupV2Manager` (`src/runtime/sandbox.rs`) now support `cpu_max_quota_us` and `cpu_max_period_us` (writing `"$QUOTA $PERIOD"` to `cpu.max` and parsing `nr_periods`, `nr_throttled`, and `throttled_usec` from `cpu.stat`) alongside `io_max` per-device block I/O limits (validating `"MAJ:MIN rbps=... wbps=... riops=... wiops=..."` rules and writing `io.max`).
  - **Example Scenario:**
    ```toml
    [sandbox.cgroups]
    cpu_max_quota_us = 50000
    cpu_max_period_us = 100000
    io_max = ["259:0 rbps=104857600 wbps=52428800 wiops=1000"]
    ```
  - **Delta:**
    - *Configuration Delta:* Added optional `[sandbox.cgroups] cpu_max_quota_us`, `cpu_max_period_us`, and `io_max`.
    - *Behavior Contrast:* Before: cgroups v2 enforced memory and pids caps without kernel CPU bandwidth throttling or block I/O ceilings. After: enforces `cpu.max` quota/period bandwidth throttling (`cpu.stat` inspection) and `io.max` device throughput limits.

* **Export self-contained .vbundle cryptographic audit archives and verify offline frame, index, and compaction lineage in vouch doctor**
  - **Problem & Explanation:** Archiving or transferring binary audit logs across hosts previously required copying separate `journal.vlog`, `journal.vidx`, and `journal.vchk` files from the active state directory. `src/journal_vlog.rs` and `src/main.rs` now implement self-contained `.vbundle` archives (`VBND` 96-byte binary header with a SHA-256 bundle seal over the header metadata and concatenated `.vlog`, `.vidx`, and `.vchk` payload slices) via `vouch doctor --export-bundle <path>` and standalone offline verification of bundle seal, intra-file frame chaining, and cross-compaction continuity via `vouch doctor --verify-bundle <path>`.
  - **Example Scenario:**
    ```bash
    vouch doctor --export-bundle /tmp/session-audit.vbundle
    vouch doctor --verify-bundle /tmp/session-audit.vbundle
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged (uses `[logging] journal_format = "binary"`).
    - *Behavior Contrast:* Before: `verify_vlog_chain` operated only on live `.vlog`/`.vidx`/`.vchk` files in the active state directory. After: supports deterministic `.vbundle` export (`--export-bundle`) and standalone offline verification (`--verify-bundle`).

* **Resolve Python uv.lock and poetry.lock local editable and directory packages and Bun/pnpm catalog: workspace dependencies in transitive capability analysis**
  - **Problem & Explanation:** Transitive AST capability analysis previously indexed `pyproject.toml`, `requirements.txt`, PEP 723 headers, `package.json`, `pnpm-lock.yaml`, `tsconfig.json`, and `deno.json`, but did not resolve local package paths recorded in `uv.lock` or `poetry.lock` or workspace `"catalog:"` protocol dependencies in Bun and pnpm monorepos. `WorkspaceManifestIndex` in `src/capability.rs` now parses `uv.lock` (`source = { editable = "..." }` / `{ directory = "..." }`) and `poetry.lock` (`[package.source] type = "directory"`) local packages and resolves default and named `catalog:` / `catalogs:` mappings in `pnpm-workspace.yaml` and root `package.json` to local workspace packages and external capability sets.
  - **Example Scenario:**
    ```yaml
    # pnpm-workspace.yaml
    packages:
      - "packages/*"
    catalog:
      "@acme/shared-fs": "workspace:*"
      axios: "^1.7.0"
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged (automatic lockfile and workspace catalog discovery within workspace root).
    - *Behavior Contrast:* Before: `uv.lock` / `poetry.lock` local package sources and `catalog:` dependencies were unindexed during transitive import resolution. After: resolves local `uv.lock` / `poetry.lock` packages and `catalog:` references within workspace bounds.

* **Track taint through PowerShell PSDefaultParameterValues parameter injection, dynamic call and dot-source operators, and class instance properties**
  - **Problem & Explanation:** PowerShell scripts can inject tainted parameter values ambiently via `$PSDefaultParameterValues['Remove-Item:Path'] = $untrusted`, invoke commands dynamically via `& $cmd` or `. $script`, or store tainted values on PowerShell `class` instance properties (`$this.TargetPath = $untrusted`) before invoking another method that executes a sink. `PsControlFlowGraph` and `VariableTaintTable` in `src/powershell_pipeline.rs` now model `$PSDefaultParameterValues` hashtable literals, indexed assignments, `.Add(...)` calls, and wildcard cmdlet keys (`*:Path`), resolve literal targets or flag tainted targets passed to `&` and `.`, and propagate taint across PowerShell class properties (`$this.Prop`, `$obj.Prop`) and method calls.
  - **Example Scenario:**
    ```powershell
    $PSDefaultParameterValues['Remove-Item:Path'] = $env:UNTRUSTED_TARGET
    Remove-Item -Recurse
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged (engine analysis enhancement).
    - *Behavior Contrast:* Before: taint tracking covered direct variables, scopes, `@params` splatting, and `-PipelineVariable`. After: also tracks `$PSDefaultParameterValues` ambient injection, `& $cmd` / `. $script` dynamic calls, and PowerShell `class` instance properties.

## 0.61.0 (2026-10-20)


### Features

* **Enforce Linux cgroups v2 pids.max process limits and POSIX RLIMIT_NOFILE, RLIMIT_NPROC, and RLIMIT_CPU resource ceilings in sandboxed execution plans**
  - **Problem & Explanation:** Sandboxed subagent execution previously enforced Linux cgroups v2 memory limits (`memory.max`, `memory.high`), namespaces, seccomp-BPF syscall filters, and Landlock LSM path rules, but did not cap process concurrency or POSIX file-descriptor and CPU time limits. `CgroupV2Manager` and `PosixRlimitSpec` in `src/runtime/sandbox.rs` alongside `[sandbox.cgroups] pids_max` and `[sandbox] max_open_files` / `max_cpu_seconds` in `src/config.rs` now write `pids.max` (and parse `pids.events` fork-throttle counters) on Linux cgroups v2 and enforce POSIX `setrlimit` caps (`RLIMIT_NOFILE`, `RLIMIT_NPROC`, `RLIMIT_CPU`) before subagent exec.
  - **Example Scenario:**
    ```toml
    [sandbox]
    max_open_files = 1024
    max_cpu_seconds = 300

    [sandbox.cgroups]
    pids_max = 64
    ```
  - **Delta:**
    - *Configuration Delta:* Added optional `[sandbox.cgroups] pids_max`, `[sandbox] max_open_files`, and `[sandbox] max_cpu_seconds`.
    - *Behavior Contrast:* Before: sandbox resource gating covered cgroups v2 `memory.max` and `memory.high`. After: adds cgroups v2 `pids.max` process caps (`pids.events` inspection) and POSIX `setrlimit` enforcement (`RLIMIT_NOFILE`, `RLIMIT_NPROC`, `RLIMIT_CPU`).

* **Maintain detached journal.vchk cryptographic continuity checkpoints across binary audit log compactions and verify multi-generation lineage in vouch doctor**
  - **Problem & Explanation:** While `journal.vlog` frames carried rolling intra-file SipHash-2-4 hash chains (`VLOG_FLAG_HASH_CHAINED`), running `compact_vlog` rewrote the `.vlog` file from a fresh genesis root without recording a detached cryptographic proof linking the compacted file back to the pre-compaction audit history. `src/journal_vlog.rs` now appends a 64-byte keyed SipHash-2-4 checkpoint record to `journal.vchk` during `compact_vlog` (committing to the pre-compaction head digest, post-compaction root digest, frame counts, and compaction generation) and verifies unbroken multi-generation lineage in `verify_vlog_chain` and `vouch doctor`.
  - **Example Scenario:**
    ```bash
    vouch doctor
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged (uses `[logging] journal_format = "binary"`).
    - *Behavior Contrast:* Before: `verify_vlog_chain` verified intra-file hash chaining from the current `.vlog` file's genesis. After: `compact_vlog` persists detached `journal.vchk` continuity proofs and `vouch doctor` verifies cross-compaction lineage against wholesale file replacement or rollback.

* **Propagate taint through PowerShell @params hashtable and array splatting, evaluate switch -Regex and -Wildcard branch reachability, and track -PipelineVariable bindings across pipeline stages**
  - **Problem & Explanation:** PowerShell scripts commonly assemble cmdlet arguments into a hashtable or array variable (`$p = @{ Path = $ext }`) and pass it via splatting (`Remove-Item @p`), branch on `-Regex` or `-Wildcard` `switch` patterns, or bind upstream pipeline outputs via `-PipelineVariable` (`-pv`) for reference in downstream scriptblocks. `PsControlFlowGraph` and `VariableTaintTable` in `src/powershell_pipeline.rs` now propagate value taint into hashtable/array definitions, expand `@splat` arguments at cmdlet call sites, statically evaluate `-Regex` and `-Wildcard` `switch` arms to prune dead branches, and propagate `-PipelineVariable` / `-pv` bindings across subsequent pipeline stages.
  - **Example Scenario:**
    ```powershell
    $params = @{ Path = (Get-Content -Path ./target.txt) }
    Remove-Item @params
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: taint tracking followed direct `$var` arguments and exact-literal `switch` cases. After: taint propagates through `@splat` parameter tables, `-Regex`/`-Wildcard` switch patterns, and `-PipelineVariable` (`-pv`) pipeline stage bindings.

* **Resolve Deno and Bun import maps (deno.json, deno.jsonc, import_map.json) and Python PEP 723 inline script metadata dependencies and uv local path sources in transitive AST capability analysis**
  - **Problem & Explanation:** Deno and Bun workspaces map bare module specifiers and prefix scopes via W3C import maps (`deno.json`, `deno.jsonc`, `import_map.json` `"imports"` and `"scopes"`), and standalone Python scripts declare inline dependencies and `[tool.uv.sources]` path packages using PEP 723 (`# /// script` ... `# ///`) metadata blocks. `WorkspaceManifestIndex` and `TransitiveImportResolver` in `src/capability.rs` now index Deno/W3C import maps with longest-prefix scope and specifier matching and parse PEP 723 inline script metadata blocks to infer capabilities from declared packages (such as `requests` and `paramiko`) and recursively traverse local `[tool.uv.sources]` path dependencies within the workspace root.
  - **Example Scenario:**
    ```python
    # /// script
    # dependencies = ["requests>=2.31"]
    # ///
    import requests
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged. Automatically discovered from `deno.json`, `deno.jsonc`, `import_map.json`, and PEP 723 `# /// script` headers within the workspace root.
    - *Behavior Contrast:* Before: static capability resolution indexed `pyproject.toml`, `requirements.txt`, `package.json`, `pnpm-lock.yaml`, and `tsconfig.json`. After: also resolves Deno/Bun import maps and PEP 723 inline script dependencies and local path sources.

* **Support multi-node staging, cumulative policy simulation with session-wide impact preview, and atomic batch configuration amendments in the Policy Visualizer TUI**
  - **Problem & Explanation:** Complex commands in `vouch tui` (`ViewTab::Visualizer`) can trigger multiple independent `[PATH]` or `[RULE]` nodes simultaneously, so simulating a single node (`d`) still leaves the overall command verdict at `ASK` until all blocking nodes are addressed together. `PolicyGraph` (`src/tui/graph.rs`), `TuiEngine` (`src/tui/engine.rs`), and `TuiApp` (`src/tui/app.rs`) now support staging multiple `[PATH]` / `[RULE]` nodes with Space (`[STAGED]` badge), running cumulative multi-node simulation (`D`) with a session-wide batch impact counter (`Session batch impact: X / Y historical ASK prompt(s) -> ALLOW`), and applying all staged amendments atomically (`A`).
  - **Example Scenario:**
    ```bash
    vouch tui
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: `d` simulated a single selected node against the current record. After: Space stages multiple nodes, `D` simulates their combined effect across the current DAG and all historical `ASK` records in the loaded journal, and `A` writes the deduplicated batch amendment atomically.

## 0.60.0 (2026-10-17)


### Features

* **Add interactive in-memory policy amendment simulation and side-by-side verdict impact diffing in vouch tui**
  - **Problem & Explanation:** Inspecting a policy evaluation Directed Acyclic Graph (DAG) in the TUI Policy Visualizer tab (`ViewTab::Visualizer`) previously showed static TOML previews (`p`) without indicating whether applying the candidate rule would fully unblock the command or leave another construct or guard active. `TuiEngine::simulate_candidate` in `src/tui/engine.rs` and `PolicyGraph::render_ascii` in `src/tui/graph.rs` now allow pressing `d` on a `[PATH]` or `[RULE]` node to evaluate the command against an in-memory amended `Config` (`decide_command_at`), displaying an inline `[SIMULATED: ASK -> ALLOW]` badge and a side-by-side before/after verdict impact diff without modifying `config.toml` on disk.
  - **Example Scenario:**
    ```bash
    vouch tui
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: operators could preview raw TOML (`p`) or immediately write to disk (`a`). After: pressing `d` simulates the candidate amendment in memory against the full decision pipeline and renders the before/after verdict transition while refusing simulation on `[GUARD]` nodes.

* **Add Linux Landlock LSM unprivileged filesystem access enforcement via sandbox.landlock_enforce**
  - **Problem & Explanation:** Sandboxed subagent worker processes on Linux previously isolated user, PID, mount, and network namespaces alongside cgroups v2 memory limits and seccomp-BPF syscall class filters, but did not enforce path-granular VFS write boundaries inside the kernel. `LandlockRulesetPlan::from_write_policy` in `src/runtime/sandbox.rs` and `[sandbox] landlock_enforce = true` in `src/config.rs` compile Vouch's `[write].allow_paths` into an unprivileged Linux Landlock LSM ruleset (`landlock_create_ruleset`, `landlock_add_rule`, `landlock_restrict_self`, ABI v1–v3) that grants read/execute access across `/` while restricting file creation, truncation, unlinking, and writing strictly to resolved allowed hierarchies.
  - **Example Scenario:**
    ```toml
    [sandbox]
    unshare_namespaces = true
    landlock_enforce = true

    [write]
    allow_paths = ["~/workspace/**", "/tmp/**"]
    ```
  - **Delta:**
    - *Configuration Delta:* Added optional `[sandbox] landlock_enforce = true` (default `false`).
    - *Behavior Contrast:* Before: kernel sandbox isolation operated at the namespace, cgroup, and syscall-number level. After: Linux kernels supporting Landlock LSM additionally enforce `[write].allow_paths` at the VFS `path_beneath` layer without requiring root privileges.

* **Add rolling cryptographic hash-chained binary audit frames and vouch doctor tamper-evidence verification for journal.vlog**
  - **Problem & Explanation:** Binary audit journal frames (`journal.vlog` / `journal.vidx`) previously verified individual record payloads using per-frame IEEE 802.3 CRC32 checksums, which detected accidental bit rot or torn writes but could not detect out-of-band frame deletion, splicing, or reordering. `src/journal_vlog.rs` extends each frame header to 16 bytes (`[payload_len: u32][crc32: u32][chain_tag: u64]`) with a rolling 64-bit keyed FNV-1a cryptographic chain tag (`compute_frame_chain_tag(prev_tag, crc32, index)`) and wires `verify_vlog_integrity` into `vouch doctor` to detect payload corruption, broken hash chains, truncated frames, and `.vidx` sidecar mismatches.
  - **Example Scenario:**
    ```bash
    vouch doctor
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged (uses `[logging] journal_format = "binary"`).
    - *Behavior Contrast:* Before: `.vlog` frames were validated independently by CRC32. After: each frame cryptographically commits to its predecessor and position, and `vouch doctor` verifies end-to-end chain and sidecar integrity.

* **Model PowerShell trap exception handlers, labeled loop jumps, and cross-scope script and global variable taint propagation**
  - **Problem & Explanation:** PowerShell scripts frequently propagate state across helper functions using `$script:` or `$global:` scope-qualified variables, handle errors via statement-scoped `trap [Exception] { ... }` blocks (`continue` vs `break`), and exit nested loops via `:label` targets (`break :outer`, `continue :outer`). `PsControlFlowGraph` and `VariableTaintTable` in `src/powershell_pipeline.rs` now preserve `$script:` and `$global:` taint across function boundaries, connect `trap` handler blocks with `continue`/`break` reachability semantics, and prune dead basic blocks following labeled loop jumps.
  - **Example Scenario:**
    ```powershell
    function Set-Target { $script:targetProc = (Get-Process -Name worker) }
    Set-Target
    Stop-Process -Id $script:targetProc.Id
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: taint tracking was function-local and CFG analysis modeled `try`/`catch`/`finally` without `trap` or labeled loop jumps. After: CFG and taint analysis track `$script:`/`$global:` mutations across functions, model `trap` handlers, and prune dead code after `break :label` / `continue :label`.

* **Resolve Node.js package.json # subpath imports and TypeScript composite project references during static capability inference**
  - **Problem & Explanation:** Modern Node.js packages map internal modules via the `package.json` `"imports"` field (`"#internal/*": "./src/internal/*.ts"`), and TypeScript monorepos link composite packages via `"references": [{ "path": "./packages/core" }]` in `tsconfig.json`. `WorkspaceManifestIndex` in `src/capability.rs` now indexes `package.json` `"imports"` (including conditional `"import"`/`"require"`/`"default"` targets scoped to the nearest enclosing package) and recursively traverses `tsconfig.json` `"references"` (with `dist/` to `src/` composite source fallback) while enforcing canonical workspace root containment.
  - **Example Scenario:**
    ```bash
    node -e "import { runDaemon } from '#internal/spawner'; runDaemon();"
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged. Automatically discovered from `package.json` `"imports"` and `tsconfig.json` `"references"` within the workspace root.
    - *Behavior Contrast:* Before: `#` subpath imports were treated as external specifiers and `tsconfig.json` `"references"` were not traversed. After: both resolve transitively within workspace bounds for static AST capability propagation.

## 0.59.0 (2026-10-14)


### Features

* **Add Linux network namespace isolation (isolate_network) and seccomp-BPF syscall filter profiles (seccomp_profile) for sandboxed subagents**
  - **Problem & Explanation:** Sandboxed subagents previously isolated user, PID, and mount namespaces alongside cgroups v2 memory limits, leaving host network interfaces and dangerous kernel syscalls reachable unless externally restricted. `src/runtime/sandbox.rs` and `src/config.rs` add `isolate_network = true` (`CLONE_NEWNET` with isolated loopback `lo`) and `seccomp_profile` (`"disabled"`, `"standard"`, `"strict"`), assembling deterministic seccomp-BPF instruction programs (`SeccompBpfProgram`) across `x86_64` and `aarch64` to return `EPERM` on `kexec_load`, kernel module loading (`init_module`, `finit_module`, `delete_module`), `ptrace`, filesystem mount/pivot (`mount`, `umount2`, `pivot_root`, `swapon`, `swapoff`), and raw `AF_PACKET` sockets.
  - **Example Scenario:**
    ```toml
    [sandbox]
    unshare_namespaces = true
    isolate_network = true
    seccomp_profile = "strict"
    ```
  - **Delta:**
    - *Configuration Delta:* Added optional `[sandbox] isolate_network = true` and `seccomp_profile = "standard" | "strict" | "disabled"`.
    - *Behavior Contrast:* Before: sandboxed subagent workers shared host network namespace interfaces and had no seccomp syscall filter program. After: workers can unshare `CLONE_NEWNET` and enforce deterministic seccomp-BPF syscall filters on Linux.

* **Model PowerShell switch case reachability, try/catch/finally exception edges, and ForEach-Object Begin/Process/End stages in CFG analysis**
  - **Problem & Explanation:** PowerShell scripts frequently dispatch commands via `switch ($mode) { ... }`, wrap operations in `try { ... } catch { ... } finally { ... }`, and pass multi-block `-Begin`, `-Process`, and `-End` scriptblocks to `ForEach-Object`. `PsControlFlowGraph` in `src/powershell_pipeline.rs` now evaluates static `switch` conditions (`-Exact`, `-Wildcard`, `-Regex`, and `default` fallback) to prune unreachable case arms, routes exception edges to `catch` only when the `try` block can throw while guaranteeing `finally` execution before downstream statements, and orders `-Begin`/`-Process`/`-End` stages with upstream pipeline cmdlet taint inference.
  - **Example Scenario:**
    ```powershell
    $mode = "safe"
    switch ($mode) {
        "safe" { Get-Date }
        "nuke" { Remove-Item -Recurse -Force /etc/passwd }
    }
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: CFG analysis modeled only `if`/`elseif`/`else` branches and linear pipeline scriptblocks. After: CFG prunes statically unreachable `switch` arms and pure-try `catch` blocks while preserving `finally` and multi-stage `ForEach-Object` dataflow.

* **Resolve TypeScript and JavaScript tsconfig.json and jsconfig.json path aliases (paths and baseUrl) within workspace bounds**
  - **Problem & Explanation:** Modern TypeScript and JavaScript repositories configure `compilerOptions.baseUrl` and `compilerOptions.paths` (such as `"@/*": ["./src/*"]`) in `tsconfig.json` or `jsconfig.json`, often using JSON with Comments (JSONC) and `"extends"` inheritance. `WorkspaceManifestIndex` in `src/capability.rs` now strips JSONC comments and trailing commas via a string-aware state machine, follows bounded `"extends"` chains, and resolves path alias imports across `.ts`, `.tsx`, `.js`, and `.jsx` files while enforcing canonical workspace root containment.
  - **Example Scenario:**
    ```bash
    node -e "import { run } from '@/services/network'; run();"
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged. Automatically discovered from `tsconfig.json` and `jsconfig.json` within the workspace root.
    - *Behavior Contrast:* Before: `@/` and `~/` path aliases were treated as unresolved external package specifiers. After: path aliases resolve transitively to local workspace modules under strict root containment.

* **Support direct TOML preview (p) and config.toml rule amendment (a) from PATH and RULE nodes in the TUI Policy Visualizer tab**
  - **Problem & Explanation:** Inspecting an evaluation Directed Acyclic Graph (DAG) in the TUI Policy Visualizer tab (`ViewTab::Visualizer`) previously required switching back to Tab 1 (`Rule Candidates`) and locating the corresponding entry to preview or apply a rule amendment. `GraphNode::to_review_candidate` in `src/tui/graph.rs` and `apply_selected_visualizer_node` in `src/tui/app.rs` now allow pressing `p` to preview the exact TOML delta and `a` to write `write.allow_paths` or construct rules directly from `[PATH]` and `[RULE]` nodes in the visualizer, while explicitly refusing standing approval on `[GUARD]` nodes.
  - **Example Scenario:**
    ```bash
    vouch tui
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: the Policy Visualizer tab was read-only for configuration changes. After: operators can preview (`p`) and apply (`a`) `config.toml` amendments directly on selected `[PATH]` and `[RULE]` DAG nodes.

* **Support incremental binary journal (.vlog / .vidx) compaction and live index-offset tail streaming in vouch tui**
  - **Problem & Explanation:** When `[logging] journal_format = "binary"` was enabled, `JournalTailReader` in `src/tui/engine.rs` could not stream newly appended `.vlog` records incrementally, and `compact_journal_if_needed` in `src/journal.rs` only compacted text `journal.jsonl` files. `src/journal_vlog.rs` introduces `read_vlog_from_index_offset`, `inspect_vlog_watermark`, and `compact_vlog`, enabling real-time $O(1)$ index-offset tail streaming in `vouch tui` with compaction watermark reset detection and atomic binary journal compaction.
  - **Example Scenario:**
    ```toml
    [logging]
    journal_format = "binary"
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged (uses `[logging] journal_format = "binary"`).
    - *Behavior Contrast:* Before: live TUI tailing and background compaction operated only on `journal.jsonl`. After: both live TUI tailing and background journal compaction natively support binary `journal.vlog` and `journal.vidx` files.

## 0.58.0 (2026-10-14)


### Features

* **Dynamic inter-procedural control flow graph (CFG) analysis for PowerShell**
  - **Problem & Explanation:** PowerShell scriptblocks frequently define local helper functions (`function Invoke-Cleanup($target) { Remove-Item $target -Recurse }`) and guard execution paths behind conditional branches (`if ($false) { ... }`) or early returns (`return; Remove-Item /etc/hosts`). Linear statement walking treated unreachable branches as active and could not propagate argument taint across local function boundaries. `src/powershell_pipeline.rs` introduces `PsControlFlowGraph`, `BasicBlock`, and `FunctionSummaryTable`, evaluating static boolean conditions (`$false`, `$true`, `0`, `1`, literal string comparisons), pruning dead basic blocks after early `return`/`exit`/`break`/`throw` terminators, and binding caller arguments into local function parameter taint tables up to bounded recursion depth.
  - **Example Scenario:**
    ```powershell
    function Remove-Target($p) { Remove-Item -Path $p -Recurse -Force }
    if ($false) { Stop-Process -Name lsass } else { Remove-Target "/etc/passwd" }
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: all branches were analyzed linearly without pruning dead conditionals or resolving local function parameter taint. After: unreachable branches are pruned and inter-procedural function calls propagate caller argument taint to inner destructive cmdlets.

* **Kernel namespaces and cgroups v2 memory gating for sandboxed subagents**
  - **Problem & Explanation:** Subagent worker processes executing untrusted build scripts or heavy compilation tasks shared host OS memory limits and process/mount visibility, creating the risk of host out-of-memory exhaustion or cross-worker inspection. `src/runtime/sandbox.rs` implements `CgroupV2Manager`, `CgroupScope`, and `NamespaceSpec`, enforcing Linux cgroups v2 memory limits (`memory.max`, `memory.high`), parsing `memory.events` OOM kill counters, and isolating user, PID, and mount namespaces (`CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNS`) with clean RAII scope teardown and graceful cross-platform fallback.
  - **Example Scenario:**
    ```toml
    [sandbox]
    unshare_namespaces = true

    [sandbox.cgroups]
    max_memory_mb = 2048
    high_memory_mb = 1536
    ```
  - **Delta:**
    - *Configuration Delta:* Added optional `[sandbox] unshare_namespaces = true` and `[sandbox.cgroups] max_memory_mb` / `high_memory_mb` settings.
    - *Behavior Contrast:* Before: worker processes executed without kernel cgroup memory quotas or namespace isolation. After: sandboxed workers enforce cgroup v2 memory caps and unshare user/PID/mount namespaces on supported Linux kernels.

* **Memory-mapped binary audit log persistence and indexing (.vlog)**
  - **Problem & Explanation:** As audit trails grow to hundreds of thousands of events, scanning append-only text `journal.jsonl` files linearly incurs high I/O and deserialization latency during timeline queries, TUI reviews, and compaction. `src/journal_vlog.rs` implements a memory-mapped binary audit log (`journal.vlog`) with a 64-byte magic/version header (`VLOG\x00\x01\x00\x00`), IEEE 802.3 CRC32-verified length-prefixed frames, torn-write tail recovery, and a fixed-stride 32-byte `journal.vidx` offset index supporting $O(\log N)$ binary search over microsecond timestamps and zero-parse verdict/outcome bitflag filtering.
  - **Example Scenario:**
    ```toml
    [logging]
    journal_format = "binary"
    ```
  - **Delta:**
    - *Configuration Delta:* Added optional `[logging] journal_format = "binary"` (`"jsonl"` default).
    - *Behavior Contrast:* Before: journal persistence relied exclusively on sequential text JSONL scans. After: binary `.vlog` storage provides memory-mapped zero-copy framing and $O(\log N)$ indexed timestamp range queries.

* **TUI interactive policy visualizer and graph exploration**
  - **Problem & Explanation:** Operators reviewing complex command evaluations in `vouch tui` previously saw flat text tables of candidates and decisions without a structural view of how wrapper expansions, inferred script capabilities, path checks, and guards combined to produce a verdict. `src/tui/graph.rs` and `src/tui/app.rs` introduce `PolicyGraph` and `ViewTab::Visualizer` (toggled via `v`), rendering an interactive ASCII/Unicode Directed Acyclic Graph (DAG) with node cursor navigation (`j`/`k`), decision switching (`h`/`l`), and subtree folding (`Space`/`Enter`).
  - **Example Scenario:**
    ```bash
    vouch tui
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: TUI displayed only flat tabular lists of rule candidates and recent decisions. After: TUI includes an interactive Policy Visualizer tab rendering collapsible evaluation DAGs and node-level configuration hints.

* **Workspace manifest and lockfile package resolution for Python and Node**
  - **Problem & Explanation:** Transitive AST capability resolution previously resolved only explicit relative imports (`from .utils import x`, `require('./lib')`) or direct root files, missing internal monorepo packages, `src/`-layout Python packages, editable installs (`requirements.txt` `-e ./pkg`), and Node workspace/subpath exports (`@org/pkg/client`). `src/capability.rs` introduces `WorkspaceManifestIndex`, parsing `pyproject.toml`, `requirements.txt`, `package.json` (`workspaces`, `exports`, `file:`/`link:` dependencies), and `pnpm-lock.yaml` within the workspace root while strictly blocking symlink or relative-path escapes outside the workspace boundary.
  - **Example Scenario:**
    ```bash
    node -e "import { connect } from '@acme/net-utils/client'; connect();"
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged. Automatically discovered by `TransitiveImportResolver` within workspace roots.
    - *Behavior Contrast:* Before: non-relative workspace package imports were treated as external unanalyzed modules. After: workspace manifests and lockfiles resolve local monorepo and `src/`-layout packages transitively under strict workspace containment.


### Bug Fixes

* **Allow force updating release-please tracking ref in land-private-release**
  - **Problem & Explanation:** When `release-please` force-updates its pull request branch across successive releases, fetching the PR head without a force prefix (`+`) into the local remote-tracking ref failed with a non-fast-forward ref update error in `scripts/land-private-release.sh`. Prefixing the refspec with `+` allows `git fetch` to update the local tracking reference cleanly while preserving all exact-commit and ancestry verification checks.
  - **Example Scenario:**
    ```bash
    bash scripts/land-private-release.sh 109
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: fetching a force-updated `release-please` branch failed when a prior release's tracking ref existed locally. After: the tracking ref updates cleanly and proceeds through exact-object verification.

## 0.57.0 (2026-10-08)


### Features

* **Deep AST scriptblock dataflow and variable taint tracking for PowerShell**
  - **Problem & Explanation:** PowerShell scripts often assign sensitive or destructive targets (such as system files or processes) to variables or iterate over pipeline collections via `ForEach-Object` / `foreach` loops. Previous pipeline inspection only checked literal cmdlet arguments, allowing variable indirections (`$victim = "/etc/shadow"; Remove-Item $victim`) to evade policy checks. `src/powershell_pipeline.rs` introduces `VariableOrigin` and `VariableTaintTable`, tracing assignment values and loop induction variables through scriptblock ASTs and propagating taint to downstream destructive cmdlets (`Remove-Item`, `Stop-Process`).
  - **Example Scenario:**
    ```powershell
    $target = "/etc/passwd"; Remove-Item -Path $target -Force
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged. Evaluated through existing PowerShell pipeline and guard policies.
    - *Behavior Contrast:* Before: variable assignments obscured target paths and names from cmdlet argument inspections. After: variable definitions and taint flows are tracked across scriptblock scopes to evaluate effective arguments against safety policies.

* **Interactive TUI live session log streaming and regex filtered search**
  - **Problem & Explanation:** The terminal user interface (TUI) previously loaded session log events statically upon startup, requiring a full exit and restart to observe newly recorded audit events, and lacked interactive search capabilities across large event journals. `src/tui/engine.rs` and `src/tui/app.rs` introduce `JournalTailReader` for live event log tailing over bounded mpsc channels with non-blocking updates, paired with an interactive regex search mode (`/`, `<Enter>`, `n`, `N`, `<Esc>`) and live match counters for efficient audit log navigation.
  - **Example Scenario:**
    ```bash
    vouch tui
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: TUI events were frozen at launch time with no interactive search or filtering. After: TUI dynamically streams live journal appends and provides real-time regex filtering and match navigation.

* **Synchronous IPC fallback transport with anonymous shared memory**
  - **Problem & Explanation:** High-throughput telemetry and daemon evaluation queries across concurrent agent worker processes could encounter OS domain socket or named pipe queue backpressure, serialization latency, or connection exhaustion. `src/daemon/shm.rs` implements `ShmTransport` and `ShmRingBuffer`, utilizing anonymous memory-mapped circular ring buffers (`shm_open`/`mmap` and `CreateFileMapping`/`MapViewOfFile`) with atomic sequence locks (`AtomicU64`) and cache-line aligned frame headers, achieving sub-microsecond roundtrip IPC fallback under heavy agent concurrency without socket allocation overhead.
  - **Example Scenario:**
    ```bash
    vouch daemon --start
    ```
  - **Delta:**
    - *Configuration Delta:* Added optional `[daemon] shared_memory = true` and `shm_size_kb = 4096` configuration options.
    - *Behavior Contrast:* Before: daemon communications relied exclusively on Unix domain sockets or Windows named pipes. After: concurrent processes seamlessly leverage anonymous shared memory ring buffers for high-speed zero-copy IPC transport.

* **Transitive AST import graph resolver for local Python and Node packages**
  - **Problem & Explanation:** Static capability inspection previously examined only the entry script file; imported local workspace helper modules (`from .utils import net_helper`, `const auth = require('./lib/auth')`) remained uninspected, allowing privileged capabilities (networking, daemonization, dynamic eval) to hide in transitive dependencies. `src/capability.rs` implements `TransitiveImportResolver` and `CapabilityReport`, parsing local Python (`ruff_python_parser`) and JavaScript/TypeScript (`oxc_parser`) import trees with cycle detection, configurable depth and file traversal limits, and strict workspace root containment guarantees.
  - **Example Scenario:**
    ```bash
    python3 -c "from services.worker import launch; launch()"
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged. Integrated with runtime capability emitters.
    - *Behavior Contrast:* Before: capability checks only observed imports declared directly in the entry script file. After: transitive local dependencies are resolved and aggregated into a comprehensive capability report.

* **Zero-copy eBPF event deserialization via typed ring buffer slices**
  - **Problem & Explanation:** Kernel eBPF tracepoint streams emit high-frequency file write records; allocating heap strings and intermediate event structs on every raw kernel event caused memory allocation spikes and latency overhead in performance-critical gating loops. `src/runtime/ebpf.rs` and `src/runtime/policy.rs` implement `ZeroCopyTraceDecoder` and `BorrowedTraceEvent<'a>`, deserializing packed memory records directly into typed slice references with zero intermediate allocations, coupled with `evaluate_event_borrowed` and `evaluate_trace_zero_copy` for high-throughput zero-copy trace validation.
  - **Example Scenario:**
    ```bash
    vouch run_command 'make -j8 build'
    ```
  - **Delta:**
    - *Configuration Delta:* Added `[runtime] zero_copy = true` and `buffer_page_count = 64` configuration options.
    - *Behavior Contrast:* Before: eBPF event parsing allocated heap strings and owned event structures for every raw kernel record. After: trace verification operates directly over borrowed buffer slices without dynamic allocations.


### Bug Fixes

* **Windows process liveness checking and daemon lifecycle test gating**
  - **Problem & Explanation:** On Windows systems, sending signal 0 via `kill` to check process liveness is unsupported, leading to panic or false stale detections when managing daemon PID files. Additionally, the Unix domain socket server test attempted to run on Windows where Unix sockets require platform-specific handling. `src/daemon/lifecycle.rs` implements native Windows process liveness checks using `OpenProcess` and `GetExitCodeProcess`, and gates Unix socket unit tests to Unix target platforms.
  - **Example Scenario:**
    ```bash
    cargo test --test daemon_lifecycle_test
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: process liveness detection failed or panicked on Windows platforms. After: native Win32 process queries accurately confirm process existence, and platform-specific tests are appropriately gated.

## 0.56.0 (2026-10-07)


### Features

* **Background daemon detachment, PID file management, and signal-driven teardown**
  - **Problem & Explanation:** Starting `vouch daemon` in headless environments or container initialization previously blocked the invoking terminal session and lacked standardized operating system daemon detachment, PID file locking, and clean POSIX signal handlers. `src/daemon/lifecycle.rs` implements double-fork detachment with standard file descriptor redirection to `/dev/null`, advisory PID file locking via `fcntl`/`flock` with automatic stale PID detection, session authentication token generation, and graceful `SIGTERM`/`SIGINT` teardown hooks.
  - **Example Scenario:**
    ```bash
    vouch daemon --start --detach
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged. Added `--detach` and `--stop` flags to `vouch daemon` CLI.
    - *Behavior Contrast:* Before: daemon execution remained in the foreground with no PID management or process lifecycle tracking. After: daemon supports clean background detachment, advisory PID locking, and signal-driven teardown.

* **Dynamic AST capability extraction for Python and JavaScript inline scripts**
  - **Problem & Explanation:** Python and JavaScript scripts executed via `-c` or inline CLI invocations could invoke arbitrary system utilities or spawn long-running daemons (`subprocess.Popen`, `child_process.fork`, `execSync`). Static regex or naive token heuristics failed to inspect nested calls, string literals, or indirect imports. `src/capability.rs`, `src/python.rs`, and `src/javascript.rs` integrate `ruff_python_parser` and `oxc_parser` to perform AST capability extraction, identifying child process creation, network listener binding, and daemon execution directly from parsed syntax trees while remaining immune to false positives in comments or string literals.
  - **Example Scenario:**
    ```bash
    python3 -c "import subprocess; subprocess.Popen(['server', '--listen'])"
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged. Inlined scripts evaluated dynamically against standard safety policies.
    - *Behavior Contrast:* Before: capabilities of inline scripts were uninspected or estimated via lexical string heuristics. After: structural AST inspection extracts precise execution capabilities and daemonization behaviors.

* **Live Linux kernel eBPF ring buffer reader for runtime filesystem write verification**
  - **Problem & Explanation:** The previous eBPF verifier relied on polling or simulated mocks rather than streaming live kernel perf events or ring buffer data. In production environments without heavy runtime C dependencies (like libbpf), capturing kernel write probes requires pure-Rust ring buffer interaction. `src/runtime/ebpf.rs` introduces the `RingBufferReader` abstraction with `PerfRingBufferReader`, interacting directly with kernel memory maps and perf event headers via `libc` without external library dependencies, and provides `MockRingBufferReader` for deterministic unit testing.
  - **Example Scenario:**
    ```bash
    vouch run_command 'cat /dev/urandom > /tmp/sensitive.raw'
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged (`[runtime]` configuration options already supported).
    - *Behavior Contrast:* Before: runtime eBPF verifier relied on placeholder reads or external tooling. After: native memory-mapped ring buffer reader captures live filesystem write events directly from kernel probes.

* **OS-level unbuffered terminal raw mode for interactive TUI navigation**
  - **Problem & Explanation:** Terminal interaction in the interactive TUI previously required pressing Enter after each input character due to standard line-buffered canonical terminal modes. `src/tui/backend.rs` implements authentic OS-level unbuffered raw mode using `termios` (`tcgetattr`/`tcsetattr`) on Unix and `SetConsoleMode` on Windows, accompanied by an RAII `RawModeGuard` that guarantees terminal restoration upon exit, panic, or interrupt, and an ANSI escape sequence parser for immediate single-keystroke navigation (arrow keys, hjkl, and Enter/Esc).
  - **Example Scenario:**
    ```bash
    vouch tui
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: interactive review required line-buffered input or simulated keystrokes. After: instant unbuffered single-keystroke responses with guaranteed terminal state restoration.

* **Pure-Rust lexical tokenizer and scriptblock AST statement walker for PowerShell pipelines**
  - **Problem & Explanation:** Analyzing chained PowerShell pipelines previously depended on naive substring matching or regex splitting on pipe characters (`|`), which misidentified pipes inside double-quoted strings, subexpressions `$()`, or scriptblocks `{}`. `src/powershell_pipeline.rs` implements a pure-Rust lexical tokenizer (`PsLexer`, `PsTokenStream`) and a recursive statement walker that extracts pipeline stages and nested scriptblocks with full quote and brace tracking, eliminating heuristics and avoiding external .NET/pwsh runtime dependencies.
  - **Example Scenario:**
    ```powershell
    Get-Process | Where-Object { $_.CPU -gt 100 } | Stop-Process
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: pipeline boundaries were estimated by substring matching, producing false positives on pipe characters in strings and missing commands inside scriptblock arguments. After: pure-Rust lexical tokenizer accurately parses pipeline stages and nested scriptblocks.


### Bug Fixes

* **Handle --help and --socket flags in vouch daemon without blocking on socket creation**
  - **Problem & Explanation:** Invoking `vouch daemon --help` or specifying a custom `--socket` parameter previously attempted to bind or open the default socket immediately before evaluating command line flags, resulting in blocking behavior or permission errors when requesting usage assistance. `src/main.rs` extracts CLI flags prior to daemon initialization, allowing `--help`, `--version`, and `--socket` arguments to be parsed and handled cleanly without side effects.
  - **Example Scenario:**
    ```bash
    vouch daemon --help
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: `vouch daemon --help` attempted socket binding and failed or hung if an instance was running. After: flag arguments are parsed first, printing help or configuring socket paths immediately.

## 0.55.0 (2026-10-03)


### Features

* **Deep PowerShell pipeline AST analysis for nested script blocks and pipeline chains**
  - **Problem & Explanation:** Multi-stage PowerShell command pipelines, complex scriptblocks passed to cmdlets like `Where-Object` or `ForEach-Object`, and chained commands could obscure destructive or privileged operations within downstream pipeline elements. `src/powershell_pipeline.rs` introduces deep PowerShell AST pipeline analysis that breaks apart pipeline chains, analyzes scriptblock bodies, and evaluates each pipeline element independently against safety policies and guard rules, ensuring pipeline chaining cannot conceal dangerous operations.
  - **Example Scenario:**
    ```powershell
    Get-Service | Where-Object { $_.Status -eq 'Running' } | Stop-Process -Force
    ```
  - **Delta:**
    - *Configuration Delta:* Automated pipeline analysis evaluates pipeline elements against standard safety rules and guards.
    - *Behavior Contrast:* Before: complex chained pipeline commands could bypass individual element inspections when nested inside scriptblocks. After: each pipeline stage and script block is individually inspected and gated.

* **eBPF-assisted runtime filesystem write verifier for Linux environments**
  - **Problem & Explanation:** File access security historically relied on static inspection of command strings and paths declared in CLI arguments. On Linux environments, processes can perform runtime file mutations via hidden paths, symbolic link redirections, or in-process file writes not evident from the command invocation alone. `src/runtime/` introduces an eBPF-assisted runtime filesystem write verifier that traces filesystem-modifying system calls (`openat`, `write`, `rename`, `unlink`) via a ring buffer kernel probe, correlating actual runtime writes against declared and permitted paths with graceful no-op fallback on non-Linux platforms.
  - **Example Scenario:**
    ```bash
    vouch run_command 'python3 -c "with open(\"/tmp/output.txt\", \"w\") as f: f.write(\"data\")"'
    ```
  - **Delta:**
    - *Configuration Delta:* Added `[runtime]` configuration table supporting `ebpf_tracing = true`, `ebpf_mode = "audit"` or `"enforce"`, and `trace_ring_buffer_pages = 64`.
    - *Behavior Contrast:* Before: write path enforcement was strictly evaluated before process execution based on command arguments. After: runtime system calls are observed and verified against policy, catching undeclared or redirected writes.

* **Interactive policy review terminal UI via vouch tui and vouch review --interactive**
  - **Problem & Explanation:** Policy tuning and reviewing previous prompt decisions required reading terminal logs or manually inspecting JSON state files to identify candidate paths or flags for inclusion in `config.toml` or `my-knowledge.toml`. `src/tui/` introduces a full-screen interactive Terminal UI accessible via `vouch tui` and `vouch review --interactive` (with headless backend support for automated test suites), enabling operators to browse recent decisions, review proposable candidate rules, inspect guard non-proposability explanations, and apply approved rule additions directly.
  - **Example Scenario:**
    ```bash
    vouch tui
    ```
  - **Delta:**
    - *Configuration Delta:* Added `vouch tui` and `vouch review -i` / `vouch review --interactive` subcommands.
    - *Behavior Contrast:* Before: reviewing past friction decisions required manual state file inspection and manual configuration editing. After: interactive TUI provides structured navigation of recent decisions and direct application of candidate configuration additions.

* **Multi-client streaming IPC daemon protocol for concurrent subagent evaluations**
  - **Problem & Explanation:** Subagent execution workflows spawn concurrent coding agents that query vouch simultaneously. The previous daemon implementation operated on synchronous single-shot requests that serialized access, leading to lock contention and potential socket deadlocks under high-throughput concurrent agent operations. `src/daemon/` introduces a framed streaming IPC protocol with multi-tenant session isolation, non-blocking connection dispatch, fine-grained read-lock scoping, and support for concurrent client evaluations over Unix domain sockets.
  - **Example Scenario:**
    ```bash
    vouch daemon --start
    ```
  - **Delta:**
    - *Configuration Delta:* Added streaming frame protocol support with concurrent request dispatch in `[daemon]`.
    - *Behavior Contrast:* Before: daemon handled one client connection sequentially, blocking concurrent subagent requests. After: streaming daemon services concurrent subagents in parallel with dedicated worker tasks and connection framing.

* **Strongly typed transitive capability propagation across command wrappers**
  - **Problem & Explanation:** Command wrappers (such as `sudo`, `env`, `chroot`, container engines, or script runners) can modify or escalate the execution capabilities of wrapped inner commands. Previously, capability checking was loosely typed and did not systematically propagate transitive capabilities across deeply nested wrapper stacks. `src/capability.rs` introduces strongly typed `CapabilitySet` bitflags and a `CapabilityEmitter` trait that propagates execution capabilities transitively across wrapper hierarchies and container engines, preventing capability bypass or unmodeled privilege escalation.
  - **Example Scenario:**
    ```bash
    sudo chroot /jail docker run -v /tmp:/data alpine touch /data/file
    ```
  - **Delta:**
    - *Configuration Delta:* Container engines and wrappers declare `capabilities` in `knowledge.toml`.
    - *Behavior Contrast:* Before: wrapper capabilities were evaluated ad-hoc per wrapper without transitive bitflag propagation. After: composite wrappers propagate capabilities across all nesting levels, ensuring full end-to-end security boundary enforcement.

## 0.54.0 (2026-10-02)


### Features

* **Detect container runtime sockets and normalize bind mount paths**
  - **Problem & Explanation:** Container orchestration and containerized developer workflows rely on diverse runtimes beyond standard Docker, including Podman, Colima, Lima, Finch, and nerdctl. These runtimes use varied socket locations (`/var/run/docker.sock`, `~/.colima/default/docker.sock`, Podman rootless sockets) and pass host paths via bind mounts. `src/container_runtime.rs` provides cross-platform container runtime detection and socket path resolution across standard Unix socket locations, while expanding knowledge rules to support `colima`, `finch`, and `nerdctl` with bind-mount write path extraction.
  - **Example Scenario:**
    ```bash
    nerdctl run -v /tmp/scratch:/workspace:rw alpine touch /workspace/file.txt
    ```
  - **Delta:**
    - *Configuration Delta:* Added `colima`, `finch`, and `nerdctl` knowledge entries in `knowledge.toml` with container volume extraction rules.
    - *Behavior Contrast:* Before: alternative container runtimes like nerdctl or Finch were treated as unmodeled generic binaries and their socket paths were undetected. After: container runtimes and their active sockets are detected across platforms, with host bind mounts extracted and evaluated against `[write]` policy.

* **Protect state journal writes with framed write-ahead logging and CRC32 checks**
  - **Problem & Explanation:** Decision journaling and session state updates previously wrote directly to flat JSON log files. Abrupt process termination, concurrent hook executions, or power failure could result in torn writes, corrupted log lines, or lost decision trails. `src/journal_wal.rs` introduces a framed write-ahead log (WAL) protocol with CRC32 frame checksumming, atomic segment rotation, automated crash recovery replay, and periodic deduplicated checkpointing, ensuring crash resilience and zero data corruption for audit trails.
  - **Example Scenario:**
    ```bash
    vouch explain 'git status'
    ```
  - **Delta:**
    - *Configuration Delta:* State journaling automatically uses `.wal` framed storage with atomic snapshot checkpoints.
    - *Behavior Contrast:* Before: state journals relied on unstructured append writes susceptible to partial write truncation. After: every journal entry is framed with CRC32 integrity checks and replayed deterministically during crash recovery.

* **Streamline release actions for unified repository publishing**
  - **Problem & Explanation:** vouch previously maintained release automation workflows tailored to separate split repositories. In preparation for open-source transition and streamlined single-repository development, `.github/workflows/release.yml` was modernized to remove multi-repo synchronization cruft, unify binary asset packaging across Linux, macOS, and Windows runners, and verify release tags hermetically in a single pipeline.
  - **Example Scenario:**
    ```bash
    gh release view v0.54.0
    ```
  - **Delta:**
    - *Configuration Delta:* Simplified `.github/workflows/release.yml` with consolidated multi-platform release matrix and unified packaging artifacts.
    - *Behavior Contrast:* Before: release automation required coordinated multi-repository mirror steps across separate release workflows. After: single unified release pipeline packages and verifies assets across all supported targets.

* **Support official .NET PowerShell reference AST worker with bounded fallback**
  - **Problem & Explanation:** PowerShell commands with complex pipelines, scriptblocks, nested quotes, or Windows PowerShell syntax previously had to be parsed using an internal scanner or native AST engine that could diverge from the official System.Management.Automation parser shipped with PowerShell. `src/powershell_worker.rs` and `scripts/worker/PowerShellAstWorker.ps1` introduce an official .NET PowerShell reference AST worker communicating over line-delimited JSON IPC, with configurable parser modes (`worker`, `native`, `auto`), fallback timeouts, and bounded subprocess lifecycle management.
  - **Example Scenario:**
    ```bash
    powershell -Command "Get-ChildItem -Path C:/scratch | Where-Object { $_.Length -gt 1000 } | Remove-Item -Force"
    ```
  - **Delta:**
    - *Configuration Delta:* Added `[parser.powershell]` table in `config.toml` supporting `parser_mode` (`"auto"`, `"native"`, `"worker"`), `worker_binary`, and `worker_timeout_ms`.
    - *Behavior Contrast:* Before: PowerShell commands were parsed solely by built-in tree scanners without official AST validation. After: `auto` mode delegates to official .NET PowerShell AST worker when available with sub-millisecond execution and graceful bounded fallback to native scanner.

* **Synthesize candidate knowledge entries via doctor and model CLI commands**
  - **Problem & Explanation:** Operators frequently introduce custom or project-specific developer tools, subcommands, or scripts that lack entries in `knowledge.toml` or `my-knowledge.toml`, resulting in unnecessary interactive prompts during safe workflows. `src/synthesizer.rs` introduces automated knowledge synthesis: `vouch doctor --synthesize` analyzes unmodeled command friction and generates suggested knowledge configurations, while `vouch model --auto <cmd>` inspects tool help output and usage strings to automatically extract subcommands, flag shapes, and write effects into high-confidence TOML definitions.
  - **Example Scenario:**
    ```bash
    vouch doctor --synthesize
    vouch model --auto mytool
    ```
  - **Delta:**
    - *Configuration Delta:* Added `--synthesize` flag to `vouch doctor` and `--auto` flag to `vouch model`.
    - *Behavior Contrast:* Before: modeling new tools required manual reverse-engineering of flags and writing TOML entries by hand. After: doctor and model CLI proactively synthesize candidate knowledge definitions directly from tool inspection and audit logs.

## 0.53.0 (2026-09-30)


### Features

* **Container volume bind mount evaluation derives host paths for docker and podman**
  - **Problem & Explanation:** Container runtime CLI commands (`docker run`, `podman run`) specify host filesystem directories to bind-mount into containers via short flags (`-v`, `--volume`) or structured mount parameters (`--mount`). Previously, vouch did not extract host-side bind mount sources as written paths, allowing container commands to write into protected host directories without gating, or requiring manual command-level prompts. `src/guards.rs` now introduces `ContainerVolume` configuration and bind mount path extraction, deriving host write paths from both `-v <host>:<container>[:options]` and `--mount type=bind,source=<host>,target=<container>`. Read-only mounts (`:ro`) are cleanly excluded from writes, named volumes are ignored, and write paths undergo full destination resolution and guard gating.
  - **Example Scenario:**
    ```bash
    docker run -v /tmp/scratch:/app:rw alpine touch /app/output.txt
    ```
  - **Delta:**
    - *Configuration Delta:* Added `container_volume = { volume_flags = ["-v", "--volume"], mount_flags = ["--mount"] }` to `docker` and `podman` entries in `knowledge.toml`.
    - *Behavior Contrast:* Before: host paths in container volume arguments were ignored by write path extraction. After: read-write bind mount host paths are extracted and evaluated against `[write]` policy, allowing permitted scratch directories and halting on protected paths.

* **Persistent gating daemon and in-memory IPC runtime accelerate hook evaluation to sub-two-millisecond latency**
  - **Problem & Explanation:** Hook evaluations invoked per tool call previously incurred cold-start overhead initializing AST parsers, loading configuration files, and compiling knowledge models on every CLI invocation. `src/daemon.rs` introduces an optional resident background daemon maintaining pre-warmed configuration and knowledge state in memory. Communication occurs over a local Unix domain socket (`~/.config/vouch/vouch.sock`) delivering hook decisions in under two milliseconds with hot-reloading on configuration updates and fail-closed local evaluation fallback if the daemon socket is unavailable or times out.
  - **Example Scenario:**
    ```bash
    vouch daemon &
    ```
  - **Delta:**
    - *Configuration Delta:* Added optional `[daemon]` configuration table in `config.toml` with `socket_path`, `timeout_ms = 50`, and `fail_closed = true`.
    - *Behavior Contrast:* Before: every hook execution performed fresh process initialization and file reads. After: resident daemon answers queries in <2ms with transparent fallback to standalone evaluation if absent.

* **Separate vouch model for knowledge definitions from vouch trust for security policy**
  - **Problem & Explanation:** Operational responsibilities for knowledge modeling (describing what tools and programs do in `my-knowledge.toml`) and security policy (granting directory and path permissions in `config.toml`) were previously conflated under `vouch trust`. The CLI now cleanly decouples these concerns: `vouch model` manages program descriptions, verbs, flags, and tool definitions in `my-knowledge.toml`, while `vouch trust` manages allow paths, trust zones, and program-location trust in `config.toml`. Full backward compatibility is preserved for existing invocations.
  - **Example Scenario:**
    ```bash
    vouch model mytool --subcommand build --writes all_args
    vouch trust path C:/workspace/**
    ```
  - **Delta:**
    - *Configuration Delta:* Added `plugin/skills/vouch-model` skill and refactored `plugin/skills/vouch-trust` to focus on `config.toml` policy.
    - *Behavior Contrast:* Before: `vouch trust` mixed descriptive knowledge modeling with prescriptive security policy. After: `vouch model` and `vouch trust` operate on distinct configuration boundaries with dedicated CLI interfaces.

* **Structured tool argument gating rules support schema-driven field extraction and predicate ranking**
  - **Problem & Explanation:** Harness and MCP tools frequently pass arguments as structured JSON objects (such as `command`, `query`, or nested parameter dictionaries). Previously, vouch could only inspect string snippets via language scanners or evaluate file write paths. `src/guards.rs` and `src/route.rs` now introduce `[[tool.rule]]` declarations supporting dotted field path resolution (`params.sql`), exact string matching (`when_exact`), and case-insensitive regular expressions (`when_pattern`), with deterministic ranking where deny overrides ask and ask overrides allow.
  - **Example Scenario:**
    ```toml
    [[tool]]
    match = ["mcp__db__query"]
    source = "database queries"
    [[tool.rule]]
    field = "sql"
    when_pattern = "(?i)\\b(drop|delete|truncate)\\b"
    action = "deny"
    reason = "destructive database operations denied"
    ```
  - **Delta:**
    - *Configuration Delta:* Supported `[[tool.rule]]` table in `knowledge.toml` and `my-knowledge.toml` with `field`, `action`, `when_pattern`, `when_exact`, `reason`, and `guard`.
    - *Behavior Contrast:* Before: tool inputs could not be gated on structured parameter fields without whole-language snippet parsing. After: schema-driven field extraction applies fine-grained rules directly to tool arguments.

* **Synthetic grammar generator produces permutation corpus for offline property testing**
  - **Problem & Explanation:** Property and replay test suites previously relied on manual synthetic test cases or private recorded machine history which cannot be committed to public repositories. `tests/common/generator.rs` introduces a deterministic grammar-based synthetic command generator capable of producing thousands of complex command permutations across pipelines, redirections, heredocs, subshells, compound lists, and parameter expansions. A committed, privacy-scanned synthetic grammar corpus enables thorough offline verification across fresh clones without requiring real machine history.
  - **Example Scenario:** Generating combinatorial syntax permutations across operators and shell constructs:
    ```rust
    let mut gen = GrammarGenerator::new(42);
    let corpus = gen.generate_corpus(500);
    ```
  - **Delta:**
    - *Configuration Delta:* Added `tests/fixtures/synthetic_grammar_corpus.json` and `tests/synthetic_permutation_test.rs`.
    - *Behavior Contrast:* Before: property testing depended on hand-written synthetic fixtures or uncommitted machine history. After: deterministic grammar generator exercises syntactic edges comprehensively in green standalone clones.


## 0.52.0 (2026-09-29)


### Features

* **Decouple decision engine evaluation from process-global knowledge state for offline measurements**
  - **Problem & Explanation:** Engine evaluation pathways previously coupled directly to process-global `Knowledge` state initialized in a static OnceLock. Offline measurement utilities, custom harness replay runs, and unit tests requiring alternative or overlay knowledge configurations could not evaluate commands against distinct knowledge instances without mutating or conflicting with process-wide state. `src/engine.rs` now provides `decide_command_with_knowledge`, `decide_command_in_with_knowledge`, and scoped directory traversal variants that accept an explicit `Option<&Knowledge>`, enabling hermetic offline measurements and isolated evaluation.
  - **Example Scenario:**
    ```rust
    let custom_kb = Knowledge::from_file("tests/fixtures/overlay.toml")?;
    let verdict = decide_command_with_knowledge("git reset --hard", &cfg, Some(&custom_kb));
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: engine decisions always accessed the process-global static knowledge cache, preventing hermetic multi-knowledge evaluation. After: callers can pass an explicit knowledge reference for isolated evaluations while default functions continue using the shared cache.

* **Eliminate heap allocations in flag token classification and consolidate wrapper value-consumption loops**
  - **Problem & Explanation:** Flag token classification and argument walking previously allocated transient `String` objects on every token inspection during wrapper command analysis. In addition, twelve-line option consumption loops were duplicated across wrapper command walkers. `src/flags.rs` now introduces zero-allocation borrowed string slice tokens (`Class<'a>`, `Spell<'a>`) deriving `Copy`, alongside consolidated helper functions (`consume_flag_value`, `ArgWalk::consume_step`) that eliminate heap allocations across hot wrapper evaluation paths.
  - **Example Scenario:** Evaluating chained wrapper commands with long option sequences (e.g. `sudo -u dev env VAR=val command --flag=val`).
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: repeated heap allocations on every flag and argument token during wrapper parsing. After: zero heap allocations in flag token classification and unified option value consumption across all wrapper walks.

* **Record sanitized working directory provenance in corpus rows for placement-sensitive replay**
  - **Problem & Explanation:** Harvested session transcripts did not capture the working directory context associated with executed commands. Replaying corpus rows evaluated relative paths and directory-sensitive commands against a single synthetic root, hiding placement-dependent regressions. The transcript harvester in `tests/fixtures/build_fixture.py` now extracts and sanitizes working directories across Claude, Codex, and Antigravity logs to neutral fixture paths (`C:/Users/dev`, `C:/Users/dev/workspace`), and `tests/common/mod.rs` records the sanitized `cwd` in corpus rows for placement-sensitive replay.
  - **Example Scenario:** Replaying corpus entries with relative paths (e.g. `rm -rf ./build`) where verdict validity depends on the execution working directory.
  - **Delta:**
    - *Configuration Delta:* Added optional `cwd` field to corpus row representations in test fixtures.
    - *Behavior Contrast:* Before: corpus replay executed in a uniform fixed directory without working directory context. After: corpus rows replay within their sanitized execution directory, preserving path resolution accuracy.


### Bug Fixes

* **Enforce single-quoted flag guard coverage across destructive tools and pin directory abbreviation refusals**
  - **Problem & Explanation:** Destructive command guards previously lacked explicit regression tests for single-quoted option spellings (such as `git reset '--hard'` or `rm '-r'`), risking silent bypass if tokenizer handling diverged. Additionally, directory option abbreviation refusals lacked end-to-end integration test pins against active knowledge entries. Comprehensive single-quoted test fixtures across all guarded commands and abbreviation refusal pins have been added to ensure fail-closed prompt guarantees.
  - **Example Scenario:**
    ```bash
    git reset '--hard' HEAD~1
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: single-quoted flag variations were not pinned across all guarded tools in test coverage. After: single-quoted options are comprehensively pinned across destructive tools and fail-closed abbreviation refusals are verified end-to-end.

## 0.51.0 (2026-09-25)


### Features

* **Modernize GitHub Actions release workflow pins to Node-24-supported releases**
  - **Problem & Explanation:** Pinned actions in `.github/workflows/release.yml` and `release-please.yml` previously targeted the deprecated Node.js 20 runner runtime, generating runner deprecation warning annotations across release and publication workflows. Workflow pins are now modernized to `actions/checkout@v4.2.2`, `actions/upload-artifact@v4.6.1`, and `actions/download-artifact@v4.1.9`.
  - **Example Scenario:** Automated CI release builds and release-please automation runs on GitHub Actions runners.
  - **Delta:**
    - *Configuration Delta:* Updated action version tags in `.github/workflows/release.yml` and `.github/workflows/release-please.yml`.
    - *Behavior Contrast:* Before: runner logs emitted deprecation warnings on Node.js 20 runtimes. After: clean execution under modern runner releases without deprecation annotations.

* **Route subscript and call-result callback occupants to `callable_argument`**
  - **Problem & Explanation:** Subscript and call-result expressions passed in declared callback argument positions (such as `re.sub('a', cbs[0], s)`) were previously classified by nothing, bypassing by-reference callable evaluation and falling to generic `callback_argument` asks. When an operator configured `callback_argument = "allow"`, unreadable subscripted callbacks silently allowed while named callables still asked, creating a knowability security inversion. `src/python.rs` now classifies `Expr::Subscript` and `Expr::Call` as `CallableArg::Unresolved`, routing unreadable callback occupants to `callable_argument` via `unresolved_callback_argument`.
  - **Example Scenario:**
    ```python
    re.sub('pattern', callbacks[0], text)
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: unreadable subscripted callbacks allowed under `callback_argument = "allow"` while named callables asked. After: unreadable subscript expressions route consistently to `callable_argument` and prompt unless `callable_argument = "allow"` is set.

* **Scan `trap` handler arguments as inline bash snippets and validate flags**
  - **Problem & Explanation:** The `trap` shell builtin was previously unmodeled, causing all `trap` commands in shell scripts (including harmless cleanup handlers like `trap 'rm -f "$tmp"' EXIT`) to prompt as unknown programs, while never scanning the registered handler for destructive operations. In `knowledge.toml`, `trap` is now modeled as an `arg_0` bash snippet wrapper with verified standalone flags (`-p`, `-l`). Registered trap handler strings are recursively scanned and evaluated as bash code, while listing/inspection invocations (`trap -p`, `trap -l`) are recognized without wrapping.
  - **Example Scenario:**
    ```bash
    trap 'rm -f "$temp_file"' EXIT
    ```
  - **Delta:**
    - *Configuration Delta:* Added program entry for `trap` in `knowledge.toml` with `wraps = "arg_0"`, `wrap_lang = "bash"`, `case_sensitive_flags = true`, and `standalone_flags = ["-p", "-l"]`.
    - *Behavior Contrast:* Before: `trap` prompted unconditionally as an unmodeled command. After: harmless cleanup traps within allowed write paths are allowed, dangerous commands inside traps trip guards, and inspection flags (`-p`, `-l`) are recognized without argument wrapping.

* **Split wrapper fork enumeration discovery from terminal adjudication**
  - **Problem & Explanation:** The wrapper fork enumeration driver in `src/engine.rs` previously computed full decisions for every intermediate prefix of the wrapper reading tree, even though non-terminal prefixes encountering subsequent forks only require branch fork discovery. On command lines with multiple undescribed wrapper flags, intermediate evaluations were immediately discarded, causing unnecessary latency overhead. `src/engine.rs` now separates `discover_fork_points` from terminal `judge_parsed` adjudication, evaluating full verdicts only on terminal leaves.
  - **Example Scenario:** Evaluating commands wrapped with multiple wrapper flags and arguments (e.g. `sudo -u dev env VAR=val command`).
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: evaluated full decisions across 11 internal passes on multi-wrapper lines. After: discovers fork points without full evaluation and adjudicates only the 4 terminal leaves, reducing decision latency.

* **Validate language overrides in test configuration builder**
  - **Problem & Explanation:** Test configuration helpers in `tests/common/mod.rs` previously ignored language override table entries that specified unrecognized language names. A typo in a test fixture's language name (e.g. `[lang.javascrip]`) silently dropped the override and ran tests against default settings without failing, masking broken tests. The test configuration builder now validates language keys against `SUPPORTED_TEST_LANGUAGES`, panics on unrecognized language names, and formats configuration tables across all supported scanner languages.
  - **Example Scenario:** Authoring unit and integration tests using `config_text_with` with language table overrides.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: typos in language names in test builders passed silently without applying overrides. After: builder panics with an informative error message listing supported languages when an unrecognized language is specified.

## 0.50.0 (2026-09-25)


### Features

* **Consolidate git hook dispatcher maintenance into a shared library**
  - **Problem & Explanation:** Repository and global git hook installation scripts previously duplicated boilerplate hook dispatcher generation, validation, and self-repair code across multiple shell scripts. The shared logic is now consolidated into scripts/lib/hook-dispatcher.sh, providing unified dispatcher templates and verification routines across both repository and global hook installers.
  - **Example Scenario:** Installing or updating git hooks via scripts/install-hooks.sh or scripts/install-global-hooks.sh.
  - **Delta:**
    - *Configuration Delta:* Extracted shared dispatcher logic into scripts/lib/hook-dispatcher.sh.
    - *Behavior Contrast:* Before: duplicated hook generation logic across scripts. After: single source of truth for hook dispatcher generation and validation.

* **Curate flag vocabularies and directory-changing flags for sudo and doas rest wrappers**
  - **Problem & Explanation:** Privilege elevation tools sudo and doas share a rest wrapper mode, but previously lacked explicit flag vocabularies in knowledge.toml. Flag arguments with trailing values or flags changing working directories (such as sudo -D /path or --chdir=/path) were misparsed as wrapper heads or obscured the wrapped command. vouch now decouples sudo and doas entries with verified flag lists, value-taking flag declarations, and run_dir_flags.
  - **Example Scenario:**
    ```bash
    sudo -u dev -D /repo git status
    ```
  - **Delta:**
    - *Configuration Delta:* Separated sudo and doas in knowledge.toml, defining standalone_flags, value_flags, and run_dir_flags = ["-D", "--chdir"].
    - *Behavior Contrast:* Before: flag options interfered with finding the wrapped command head, causing false-positive unmodeled prompts. After: flags are parsed cleanly and directory changes update execution context for path validation.

* **Implement native AWK syntax scanner for inline scripts and file programs**
  - **Problem & Explanation:** AWK programs passed via inline arguments (awk '{print $1}' f) or script files (awk -f script.awk) were previously classified as an unreadable snippet language, causing all AWK invocations to halt autonomous workflows with unreadable_language prompts. A dedicated AWK syntax scanner in src/awk.rs now parses print statements, variable assignments, system calls, command pipes, and output redirections into structural commands for engine adjudication, retiring awk from unreadable languages into the registered scanner suite.
  - **Example Scenario:**
    ```bash
    awk '{print $1, $2}' input.txt
    ```
  - **Delta:**
    - *Configuration Delta:* Retired awk from unreadable_language in knowledge.toml and registered awk as a full syntax scanner under [lang.awk].
    - *Behavior Contrast:* Before: every safe AWK invocation prompted on unreadable_language. After: safe AWK invocations are recognized and allowed, while dangerous operations (system("rm -rf ...") or output file redirection to protected paths) are caught by guards.

* **Inspect interpreter script files at read time within safety limits and evaluate inner commands**
  - **Problem & Explanation:** When an interpreter (bash, node, python, awk) was invoked with a script file argument (bash script.sh), vouch previously had not read the script content, falling back to evaluated_input (which inherits dynamic_command = "ask"). vouch now inspects regular script files on disk up to a configurable safety limit (max_script_bytes, default 64KiB) at decision time and evaluates inner parsed commands against guards, allowing safe scripts and catching destructive actions without false-positive prompt fatigue. Oversized, missing, or unreadable scripts fail closed to evaluated_input.
  - **Example Scenario:**
    ```bash
    bash safe_build_script.sh
    ```
  - **Delta:**
    - *Configuration Delta:* Added optional max_script_bytes under [lang.<name>] in configuration (defaults to 65536 bytes).
    - *Behavior Contrast:* Before: executing any script file prompted on evaluated_input / dynamic_command. After: regular script files within limit are inspected at read time; safe scripts are allowed and inner guarded operations trip their specific guards.

* **Normalize executable heads case-insensitively and resolve bash.exe to logical bash**
  - **Problem & Explanation:** On Windows and WSL environments, launcher executables like bash.exe and wsl.exe invoke shell interpreters, but casing or the .exe extension caused executable matching to miss knowledge.toml entries defined for bash. vouch now normalizes executable heads case-insensitively by stripping .exe extensions, resolving bash.exe to logical bash across wrap claims, argument indexing, and scanner routing.
  - **Example Scenario:**
    ```powershell
    bash.exe -c "git status"
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged; knowledge mapping resolves .exe binaries to canonical heads.
    - *Behavior Contrast:* Before: bash.exe failed to match logical bash rules and prompted as unmodeled. After: bash.exe normalizes to bash, inheriting wrap semantics and scanner inspection.

## 0.49.0 (2026-09-25)


### Features

* **Add mechanical CI gates for documentation host completeness and changelog richness**
  - **Problem & Explanation:** CI previously lacked mechanical tests to enforce that README documentation, plugin manifests, and changelog release notes accurately enumerate supported agent hosts, registered language scanners, and demonstrative patch notes. Gates 9 and 10 in schema_docs_test now mechanically prevent documentation drift.
  - **Example Scenario:** Running cargo test to verify repository documentation and release note richness invariants.
  - **Delta:**
    - *Configuration Delta:* Added Gate 9 and Gate 10 assertions in schema_docs_test.rs.
    - *Behavior Contrast:* Before: documentation and manifest drift went undetected by CI. After: mechanical gates assert host/scanner completeness and four-part patch note richness.

* **Demonstrative changelog patch notes and automated release note enrichment**
  - **Problem & Explanation:** Release notes previously contained bare one-line commit summaries without explaining problem context, reproducing scenarios, or deltas. CHANGELOG.md entries from v0.48.0 back through v0.38.0 are now expanded into demonstrative four-part patch notes, and the release-please plugin runner now automates enrichment on candidate releases.
  - **Example Scenario:** Viewing release notes in CHANGELOG.md or GitHub release pages.
  - **Delta:**
    - *Configuration Delta:* Enhanced release-please plugin runner with enrichChangelog.
    - *Behavior Contrast:* Before: bare single-line summaries. After: rich patch notes detailing problem explanations, example scenarios, configuration deltas, and behavioral contrasts.

* **Reconcile public documentation and plugin manifests across all supported hosts and native scanners**
  - **Problem & Explanation:** Public documentation and plugin manifests omitted Google Antigravity and JavaScript scanner support, and schema docs had drifted from struct definitions. Documentation and manifests now declare all three hosts (Claude Code, Codex, Google Antigravity) and all four native scanners (bash, powershell, python, javascript).
  - **Example Scenario:** Reading README.md or inspecting plugin metadata in Claude Code, Codex, or Google Antigravity.
  - **Delta:**
    - *Configuration Delta:* Reconciled schema reference documentation and plugin manifests.
    - *Behavior Contrast:* Before: omitted newly supported agent hosts and native scanners. After: accurate enumeration across all manifests and user-facing documentation.

## 0.48.0 (2026-09-24)

### Features

* **Emit `unmodeled_import` construct on unmodeled Python top-level imports**
  - **Problem & Explanation:** When running Python inline snippets (`python -c "..."`), importing a module executes its top-level code immediately. Previously, vouch only recorded imported names to resolve function calls, but did not analyze the `import` statements themselves. Untrusted or unvetted package imports had no security check and were silently allowed. vouch now inspects top-level imports and flags any module outside a curated inert standard library list as an unmodeled import.
  - **Example Scenario:**
    ```bash
    python -c "import untrusted_pkg; print('done')"
    ```
  - **Delta:**
    - *Configuration Delta:* Added construct `unmodeled_import` under `[lang.python.constructs]`:
      ```toml
      [lang.python.constructs]
      unmodeled_import = "allow"
      ```
    - *Behavior Contrast:* Before: evaluated as `ALLOW` with 0 commands detected. After: prompts with `ASK` citing construct `unmodeled_import (untrusted_pkg)` with an actionable configuration off-switch.

* **Model bare `exec` redirection sequences across subsequent shell pipeline commands**
  - **Problem & Explanation:** In shell scripts, `exec < file` redirects descriptor 0 (standard input) for subsequent commands. Previously, `exec` was treated as an isolated command without propagating stdin to later commands, causing subsequent commands to evaluate input as empty instead of file-backed. vouch now tracks sequential descriptor 0 redirections from bare `exec` commands and propagates input provenance across same-scope and child-scope subsequent commands.
  - **Example Scenario:**
    ```bash
    exec < /etc/passwd; cat
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: `cat` evaluated with empty stdin (`Nothing`). After: `cat` inherits descriptor 0 file provenance (`File`) and is evaluated against file read/guard rules.

* **Extend `runs_file` script-file ask mechanism to Node, Perl, Ruby, and Bun interpreters**
  - **Problem & Explanation:** Executing unmodeled external script files via interpreters (`node script.js`, `ruby app.rb`, `perl script.pl`, `bun index.ts`) previously bypassed script gating because `runs_file` was only declared for Python and shells. vouch now declares `runs_file = "arg_0"` for `node`, `perl`, `ruby`, and `bun` in shipped knowledge, while allowing inline code flags (`node -e`, `perl -e`) to bypass `runs_file` and evaluate inline syntax directly.
  - **Example Scenario:**
    ```bash
    node untrusted_script.js
    ```
  - **Delta:**
    - *Configuration Delta:* Declared `runs_file = "arg_0"` for `node`, `perl`, `ruby`, and `bun` in `knowledge.toml`.
    - *Behavior Contrast:* Before: script file execution bypassed file gating. After: script file execution prompts with `ASK` on `runs_file (untrusted_script.js)`. Inline code evaluations (`node -e "..."`) continue to evaluate inline AST directly.

* **Deduplicate on-demand verdict measurement dumps into single-pass execution**
  - **Problem & Explanation:** Measurement test suites previously evaluated the entire test corpus twice when writing both TSV decisions and JSONL per-row dumps, doubling test execution time and CPU overhead. The test harness now unifies evaluation passes so both TSV decisions and JSONL per-row dumps are generated from a single pass over the decision engine.
  - **Example Scenario:** Running `cargo test --test measurement_dump_test`.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Tooling & Performance Contrast:* Before: two complete passes over the decision engine. After: unified single-pass evaluation emitting both TSV and JSONL formats simultaneously.

* **Smoke test macOS release asset execution before release publishing**
  - **Problem & Explanation:** The automated release workflow built macOS Apple Silicon binaries without verifying they execute properly on native runners before packaging and uploading release bundles, risking publishing broken binary assets. The release build matrix now runs native execution smoke tests on each runner before asset staging and upload.
  - **Example Scenario:** GitHub Actions release workflow execution during release publishing.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Workflow Contrast:* Before: packaged and uploaded binary bundles directly. After: runs `vouch --version`, `vouch-mcp-broker --version`, and smoke probes on the native runner before packaging.

## 0.47.0 (2026-09-24)

### Features

* **Separate internal sentinels into typed tokens and unify position offset indexing across write arms**
  - **Problem & Explanation:** Internal string sentinel markers (`"$?"`, `"$**"`, `"$,"`) previously shared string representations with potential user arguments, risking unread marker collisions during write destination resolution. vouch now separates sentinels into strongly-typed `ArgToken` and `TargetHead` enums and unifies position offset indexing across write evaluation arms.
  - **Example Scenario:** A command passing literal argument `"$?"` to an executable.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: literal argument matching sentinel spelling could resolve as an unread marker. After: strongly-typed tokens distinguish internal markers from real literal paths, resolving arguments deterministically.

* **Support gitignored operator patterns file in private data scanner and git hooks**
  - **Problem & Explanation:** Operators needing custom privacy scans for internal identifiers or project-specific secrets previously had to edit tracked scanner regexes, risking leaking sensitive patterns into repository history. vouch now supports an uncommitted, gitignored operator patterns file (`.vouch-private-patterns` or `VOUCH_PRIVATE_PATTERNS_FILE`).
  - **Example Scenario:** Staging an internal secret matching a pattern in `.vouch-private-patterns`.
  - **Delta:**
    - *Configuration Delta:* Uncommitted file `.vouch-private-patterns` read by `scan-private-data.sh`.
    - *Behavior Contrast:* Before: scanner only checked built-in generic patterns. After: checks operator-defined patterns case-insensitively, redacts pattern values in diagnostics, and refuses staging the patterns file.

### Bug Fixes

* **Check redirection descriptor bounds in shell parser to prevent integer overflow panics**
  - **Problem & Explanation:** When parsing shell redirection operators with very large descriptor numbers (e.g. `9999999999999>&1`), standard integer conversion could overflow and cause a panic in the parser thread. Pre-parse descriptor bounds checking now ensures descriptor tokens fit safely within 32-bit signed integer limits.
  - **Example Scenario:**
    ```bash
    echo test 9999999999999999>&1
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Diagnostic Contrast:* Before: thread panic on integer overflow. After: parser safely catches bounds errors and returns a structured parse diagnostic without crashing.

* **Handle raw strings and structural test markers in Python scanner test harness**
  - **Problem & Explanation:** The Python scanner test harness previously truncated test modules across arbitrary boundaries, occasionally slicing through raw string literals and producing invalid AST parse errors during test runs. The harness now respects raw string boundaries and structural module markers.
  - **Example Scenario:** Running Python scanner property and AST tests with raw string regex literals (`r"..."`).
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Tooling Contrast:* Before: test harness truncation caused spurious syntax errors on raw strings. After: parses raw strings cleanly and bounds module slices to valid AST statements.

* **Refuse sample destination when no existing ancestor path can be canonicalized in parse failure dumps**
  - **Problem & Explanation:** In parse failure sample dumps (`examples/dump_parse_failures.rs`), providing an output destination whose parent directories did not exist resulted in unhandled raw I/O errors rather than clear refusal diagnostics.
  - **Example Scenario:** Running `cargo run --example dump_parse_failures -- /nonexistent/dir/out.tsv`.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Diagnostic Contrast:* Before: raw filesystem I/O panic. After: cleanly refuses with `DestinationRefusal::NoExistingAncestor` and reports actionable remediation.

## 0.46.0 (2026-09-23)

### Features

* **Reconcile skill installation destination files, prune bytecode cache directories, and report file-level progress**
  - **Problem & Explanation:** Installing developer skills previously copied directory trees wholesale without pruning Python bytecode caches (`__pycache__`, `*.pyc`), cluttering installation directories and leaving orphaned skill files behind when skills were renamed or removed. The skill installer now reconciles destination files, deletes orphaned files, strips cache directories, and reports explicit file-level progress.
  - **Example Scenario:** Running `scripts/install-skill.sh`.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Tooling Contrast:* Before: stale files and bytecode caches lingered in skill install directories. After: destination directories match source trees exactly with clean file-level reporting.

* **Record verified minimum supported Rust version 1.96 in package manifest**
  - **Problem & Explanation:** `Cargo.toml` lacked an explicit `rust-version` field, allowing users on older unsupported compilers to encounter confusing syntax or feature compilation errors instead of clear compatibility diagnostics.
  - **Example Scenario:** Building vouch on an outdated Rust toolchain.
  - **Delta:**
    - *Configuration Delta:* Added `rust-version = "1.96"` in `Cargo.toml`.
    - *Build Contrast:* Before: build failed late with internal macro/compiler errors. After: cargo warns or errors immediately with the exact required compiler floor.

### Bug Fixes

* **Clarify host plugin tooling version warning contract and align documentation with present-tense rules**
  - **Problem & Explanation:** Documentation previously described future or past mechanisms in ambiguous tenses, creating confusion about whether plugin version mismatch warnings were advisory or blocking. Documentation was aligned to present-tense rules and the advisory warning contract clarified.
  - **Example Scenario:** Inspecting plugin version warnings in status output.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Documentation Contrast:* Before: ambiguous predictive phrasing. After: crisp, present-tense statements defining the advisory warning boundary.

* **Harden setup replay verification assertions, isolate run paths, and partition stood-down denials**
  - **Problem & Explanation:** In the setup replay test harness (`scripts/verify_settings.py`), test assertions did not strictly partition stood-down permission denials from live gate denials, risking masked regressions. The harness now runs across isolated temporary state directories and partitions verdict classes strictly.
  - **Example Scenario:** Running `python3 scripts/verify_settings.py`.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Tooling Contrast:* Before: potential test state crosstalk between replay runs. After: fully isolated scratch environments with independent verdict assertions.

* **Optimize advisory predictor module lookups, unify false-positive ledger lists, and eliminate redundant tree hashing**
  - **Problem & Explanation:** The test-impact predictor (`scripts/predict_affected_tests.py`) repeatedly rehashed git trees and performed redundant file lookups across candidate test modules, adding noticeable delay to pre-commit checks. Lookups were memoized and unified into single-pass tree traversals.
  - **Example Scenario:** Running `scripts/test-predict-affected.sh`.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Performance Contrast:* Before: multi-second tree hashing per test prediction. After: instant single-pass module lookups.

## 0.45.0 (2026-09-23)

### Features

* **Isolate measurement session records from production journal traffic and doctor statistics**
  - **Problem & Explanation:** Verification and measurement test runs (`cargo test`, benchmark runs) recorded dummy decisions into the live audit journal, inflating decision counts and skewing `vouch doctor` diagnostic reports. Journal records now carry a measurement marker under `VOUCH_MEASUREMENT=1` and are filtered from production views.
  - **Example Scenario:** Running `vouch doctor` after executing test suites.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: doctor showed thousands of test decisions mixed with user commands. After: test records are cleanly separated and excluded from production statistics.

* **Declarative program rule veto argument positions in knowledge schema**
  - **Problem & Explanation:** In `knowledge.toml`, `unless_flags` vetoes previously evaluated flags across all argument positions or hardcoded positions in Rust logic. Knowledge rules now declaratively specify `unless_position = "arg_0"` or `"any"`, allowing fine-grained position matching for commands like `kill -0 1234`.
  - **Example Scenario:** `kill -0 1234` (process ping) vs `kill 1234` (process termination).
  - **Delta:**
    - *Configuration Delta:* Added `unless_position` to `[[program.rule]]` in `knowledge.toml`.
    - *Behavior Contrast:* Before: positional flag matching required custom Rust code. After: declaratively vetted in knowledge schema v19.

* **Declarative parameter vocabulary for handed-over receiver object method execution**
  - **Problem & Explanation:** In Python snippets, passing objects whose own methods are invoked internally (e.g. `datetime.now(tz=timezone.utc)`) triggered false `callable_argument` or write prompts because vouch could not express receiver method delegation. Knowledge program entries now declare `invokes_methods`.
  - **Example Scenario:**
    ```bash
    python -c "import datetime; datetime.datetime.now(datetime.timezone.utc)"
    ```
  - **Delta:**
    - *Configuration Delta:* Added `invokes_methods` to `[[program]]` in `knowledge.toml`.
    - *Behavior Contrast:* Before: prompted on `callable_argument` or unmodeled method. After: allows safe receiver method execution cleanly.

### Bug Fixes

* **Canonicalize git hook path comparisons across drive-letter and posix representations**
  - **Problem & Explanation:** On Windows, git hook installers comparing `core.hooksPath` between Windows drive-letter format (`C:/...`) and POSIX format (`/c/...`) reported false configuration mismatches and prompted for redundant reinstalls. Paths are now canonicalized before comparison.
  - **Example Scenario:** Running `scripts/install-hooks.sh` in Git Bash on Windows.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Tooling Contrast:* Before: false mismatch error on drive representation. After: idempotent execution recognizing matching physical paths.

## 0.44.0 (2026-09-23)

### Features

* **Add synthetic PowerShell corpus and section 5 net property test coverage across all constructs**
  - **Problem & Explanation:** Property tests previously verified the Section 5 invariant ("every prompt names the setting that turns it off") exclusively over bash command syntax. PowerShell constructs were only tested by individual unit tests. A synthetic PowerShell corpus and generator now tests the Section 5 invariant exhaustively across all 27 PowerShell constructs.
  - **Example Scenario:** Running `cargo test --test property_test`.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Test Coverage Contrast:* Before: Section 5 property checks covered bash only. After: automated property verification covers all PowerShell AST syntax trees.

* **Add duplicate match checks and directory changer claim guarding to `vouch trust`**
  - **Problem & Explanation:** Running `vouch trust <program>` blindly appended new entries to `my-knowledge.toml` without checking if the entry already existed, allowing bare entries to shadow richer existing rules. It also allowed directory changers to be trusted without specifying `changes_dir`. `vouch trust` now detects duplicates and rejects unbacked directory changer claims.
  - **Example Scenario:** Running `vouch trust git` when `git` already has custom knowledge rules.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Tooling Contrast:* Before: shadowed existing custom rules with duplicate entries. After: warns or updates in place without clobbering rich definitions.

* **Add mechanical verification of shipped and development skills against repository invariants**
  - **Problem & Explanation:** Documentation and procedures in skill files (`.claude/skills/`, `plugin/skills/`) previously had no automated validation against repository rules, allowing outdated advice or broken section references to ship unnoticed. Gate 8 in `tests/schema_docs_test.rs` now verifies frontmatter, anti-patterns, and section anchors.
  - **Example Scenario:** Running `cargo test --test schema_docs_test`.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Quality Contrast:* Before: skill file drift discovered only through manual review. After: mechanical CI gate fails builds on any skill invariant violation.

### Bug Fixes

* **Break engine verdict ties by diagnostic specificity to preserve by-reference and guard reasons**
  - **Problem & Explanation:** When a command triggered multiple checks at the same decision priority, the first writer retained the reason slot, allowing a generic write prompt to mask a more informative guard or callable reference diagnostic. The engine now breaks ties by diagnostic specificity.
  - **Example Scenario:** A Python snippet triggering both a generic write check and a specific guard check.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Diagnostic Contrast:* Before: displayed generic prompt reason. After: presents the most specific diagnostic reason explaining the exact risk.

* **Order config migration instructions to prioritize moving legacy `vouch.toml` before example templates**
  - **Problem & Explanation:** When migrating from older setups, initialization diagnostics suggested copying the example config and moving old configs in an ambiguous order that could lead operators to overwrite their custom configurations. Instructions were reordered to prioritize preserving existing configs.
  - **Example Scenario:** Running `vouch` on a machine with legacy `~/.config/vouch.toml`.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Diagnostic Contrast:* Before: risk of clobbering user config by following instructions in printed order. After: strictly ordered safe migration steps.

## 0.43.0 (2026-09-22)

### Features

* **Compact audit journals and outcome logs during review and doctor passes to enforce bounded storage while preserving recent decisions**
  - **Problem & Explanation:** The audit journal in `~/.local/state/vouch/journal.jsonl` grew unboundedly with every tool call, consuming disk space and slowing review passes. Journaling now features atomic deduplicating compaction, preserving a recent window (1,000 records) and collapsing historical duplicates with aggregated counts under a hard cap (5,000 records).
  - **Example Scenario:** Running `vouch doctor` or `vouch review` on a high-traffic host.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Performance Contrast:* Before: unbounded log file growth. After: automatic bounded storage with sub-millisecond tail reads.

* **Declare literalpath destination flag for powershell pushd and push-location**
  - **Problem & Explanation:** Navigating directories in PowerShell using `pushd -LiteralPath <path>` triggered undeclared option prompts because `-LiteralPath` was missing from knowledge definitions.
  - **Example Scenario:**
    ```powershell
    pushd -LiteralPath "C:/Users/dev/[project]"
    ```
  - **Delta:**
    - *Configuration Delta:* Added `"-literalpath"` to `dest_dir_flags` for `pushd` and `push-location` in `knowledge.toml`.
    - *Behavior Contrast:* Before: prompted on undeclared option `-literalpath`. After: allows directory stack navigation to paths containing bracket wildcards cleanly.

### Bug Fixes

* **Cap doctor undeclared options display at twenty items and anchor option line parsing**
  - **Problem & Explanation:** On developer hosts with many custom scripts, `vouch doctor` could print thousands of lines of undeclared options, scrolling actionable diagnostics off screen. Display is now capped at 20 representative items with total counts reported in the header.
  - **Example Scenario:** Running `vouch doctor` on a machine with varied tool invocations.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Diagnostic Contrast:* Before: unbounded terminal output flooding stdout. After: concise 20-item preview with total unique count.

* **Clean up newly written `my-knowledge` on failed trust rollback and route slash-shaped flags into member validation**
  - **Problem & Explanation:** If `vouch trust` failed verification during rollback, newly created zero-byte `my-knowledge.toml` files could be left on disk. Rollback now cleans up newly created files. Slash-shaped flags (`/flag`) are also routed into member validation to reject invalid subcommands.
  - **Example Scenario:** `vouch trust tool /invalid-flag`.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Tooling Contrast:* Before: empty zero-byte residue left on disk. After: atomic cleanup and rejection of slash-shaped invalid subcommands.

* **Isolate relative directory navigation from ambient CDPATH search diversion**
  - **Problem & Explanation:** In bash, relative directory navigation (`cd dirname`) can be diverted to unrelated locations if the `CDPATH` environment variable is set. Unanchored relative directory changes now fail closed to Ask under ambient `CDPATH`, while dot-anchored (`cd ./dirname`) and absolute paths remain allowed.
  - **Example Scenario:**
    ```bash
    export CDPATH="/other/dir"; cd project
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: evaluated directory change against local cwd, ignoring `CDPATH` diversion. After: detects ambient `CDPATH` and prompts on unanchored relative moves.

## 0.42.0 (2026-09-21)


### Features

* **Automatically detect parent shell environment for explain and why commands**
  - **Problem & Explanation:** When developers queried `vouch explain` or `vouch why` from a PowerShell prompt, vouch defaulted to POSIX bash syntax unless `--shell powershell` was passed explicitly, showing bash-oriented quoting and diagnostics. Vouch now inspects the parent process environment to detect PowerShell and automatically format diagnostics for the calling shell.
  - **Example Scenario:** Running `vouch explain "Get-ChildItem -Path C:\Project"` from a PowerShell terminal.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: required `--shell powershell` or defaulted to bash parsing rules. After: automatically detects parent PowerShell shell and parses with native PowerShell syntax.

* **Evaluate higher-order callable references in functools.reduce**
  - **Problem & Explanation:** Python scripts passing write or destructive functions into `functools.reduce` (such as `functools.reduce(os.remove, items)`) bypassed callable target detection because `reduce` was not modeled as taking a callable in its first argument position. The Python scanner now models callback positions in `functools.reduce`, accurately detecting write targets passed by reference.
  - **Example Scenario:**
    ```python
    import functools, os
    functools.reduce(os.remove, file_list)
    ```
  - **Delta:**
    - *Configuration Delta:* Modeled in knowledge schema callback declarations.
    - *Behavior Contrast:* Before: treated `os.remove` as an uninvoked reference and missed write tracking. After: intercepts higher-order call and gates write paths against allowed write destinations.

* **Recognize standard stream writes on sys.stdout and sys.stderr**
  - **Problem & Explanation:** Python code writing to `sys.stdout.write(...)` or `sys.stderr.write(...)` triggered unmodeled filesystem write prompts because any method named `write` was conservatively classified as a file-modification side effect. Standard stream writes are now explicitly recognized as terminal handle writes, keeping harmless console output unblocked.
  - **Example Scenario:**
    ```python
    import sys
    sys.stdout.write("task complete\n")
    ```
  - **Delta:**
    - *Configuration Delta:* Standard stream handles modeled in built-in Python knowledge.
    - *Diagnostic Contrast:* Before: prompted operator for permission to write to unmodeled file targets. After: recognizes standard stream handle writes and allows console output without interruption.


### Bug Fixes

* **Halt on rebound_name when shadowed imported callables are passed by reference**
  - **Problem & Explanation:** If a script imported a safe function and later rebound that name to a different function or variable in local scope, passing that identifier by reference could incorrectly resolve to the original imported symbol. Vouch now halts resolution on rebound names and asks the operator rather than dispatching under false assumptions.
  - **Example Scenario:**
    ```python
    from os import path
    path = custom_mutator
    dispatch(path)
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: evaluated reference using original imported target. After: halts on `rebound_name` and safely prompts when local reassignments shadow imported symbols.

* **Provide actionable build and copy guidance on absent corpus in test gate**
  - **Problem & Explanation:** When property or measurement tests ran in environments where the private real-traffic corpus was absent, tests emitted ambiguous skip or failure notices that did not explain how to acquire or regenerate the dataset. The gate runner now displays direct commands for building or copying the corpus.
  - **Example Scenario:** Running cargo test on a fresh machine without local fixture cache.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Diagnostic Contrast:* Before: vague test skip message without remediation steps. After: prints exact copy and build commands (`tests/fixtures/build_fixture.py`).

## 0.41.0 (2026-09-18)


### Features

* **Detect unified diff added environment dumps in pre-push hook**
  - **Problem & Explanation:** The pre-push git hook safety scanner checked committed file content but did not inspect patch hunks specifically for added lines that dump process environments or secret variables (`env`, `printenv`, `export -p`). The scanner now scans unified diff additions specifically, catching accidental leak inclusions before push.
  - **Example Scenario:** A commit adding `env > /tmp/debug.log` to a deployment script.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Tooling Contrast:* Before: only full tracked file scans ran, missing transient patch hunk additions. After: pre-push hook verifies added patch lines and blocks credential/environment dumps.

* **Evaluate mode-conditioned writes by reference as unresolved invocations**
  - **Problem & Explanation:** When a Python file opener or handler was passed as a function reference without an explicit mode argument, vouch assumed default read mode (`r`) even when the callable was invoked downstream for writing. Mode-conditioned references are now conservatively marked as unresolved invocations that require operator permission when writing cannot be ruled out.
  - **Example Scenario:** Passing an uninvoked `open` reference to a helper function that chooses write mode at runtime.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: assumed read mode and allowed potentially destructive file opening. After: flags mode-conditioned callable references as unresolved and prompts safely.

* **Exempt literal None in higher-order callback argument positions**
  - **Problem & Explanation:** In Python idioms like `filter(None, sequence)`, passing literal `None` as the callback function caused vouch to report an unmodeled callable error, prompting the operator even though `filter(None, ...)` is standard Python for filtering truthy elements. Literal `None` in callback positions is now exempted as a built-in identity filter.
  - **Example Scenario:**
    ```python
    truthy_items = list(filter(None, raw_items))
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: raised unmodeled callable diagnostic on `None`. After: evaluates `filter(None, ...)` as safe in-memory filtering without prompting.

* **Format unresolved python variable targets with unresolved marker token**
  - **Problem & Explanation:** When a Python script wrote to an expression that could not be statically evaluated, the resulting diagnostic output rendered shell variable syntax (`$VAR`) instead of Python notation, confusing operators reviewing the prompt. Unresolved Python targets now use the canonical `<?>` marker token.
  - **Example Scenario:** `f = open(get_dynamic_target(), "w")`.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Diagnostic Contrast:* Before: printed `$target` in prompt summary. After: displays `<?>` with context explaining that the write target could not be statically derived.

* **Replace phantom reconcile skill with inline remediation in config diagnostics**
  - **Problem & Explanation:** Configuration diagnostics and parse errors directed operators to invoke a non-existent `/vouch-reconcile` agent skill when configuration keys were missing or drifted. These messages have been replaced with clear inline remediation steps and suggestions to run `vouch doctor`.
  - **Example Scenario:** Encountering a deprecated or drifted key in `config.toml`.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Diagnostic Contrast:* Before: advised running `/vouch-reconcile`. After: provides concrete inline remediation and points directly to `vouch doctor`.

## 0.40.0 (2026-09-18)


### Features

* **Guard vocabulary is declared in knowledge schema version 17 with prompt effect descriptions**
  - **Problem & Explanation:** Security guard names and categories were hardcoded in Rust source code, making it impossible for knowledge files to declare human-readable prompt explanations for custom guards. Knowledge schema version 17 moves guard definitions into data declarations with clear effect descriptions that display in prompts.
  - **Example Scenario:** A guard triggering on recursive directory deletion explains the exact risk in plain language.
  - **Delta:**
    - *Configuration Delta:* Schema version bumped to 17 with new `[guards]` tables.
    - *Diagnostic Contrast:* Before: cryptic internal guard identifiers shown to the operator. After: human-readable explanation of why the guard fired and what destructive effect it prevents.

* **In-snippet PowerShell environment variable assignments evaluate against rebound name lookup checks**
  - **Problem & Explanation:** When PowerShell scripts executed through `-Command` set environment variables (`$env:TARGET = "val"`), subsequent commands within the same snippet that referenced `$env:TARGET` failed rebound variable lookup checks and caused false-positive unmodeled prompts. In-snippet environment assignments are now tracked across statements.
  - **Example Scenario:**
    ```powershell
    $env:DEST = "C:\Allowed\dest"; Copy-Item src.txt $env:DEST
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: treated `$env:DEST` as an unknown external variable and prompted. After: tracks in-snippet assignment and resolves the destination path within the allowed zone.

* **Mechanical lint test and path helper prevent un-drive-qualified test fixture paths**
  - **Problem & Explanation:** Integration tests on Windows runners frequently broke when fixture paths used Unix-style `/tmp` paths that lacked drive qualifiers (`C:`), leading to platform-specific test flake. A mechanical lint test and shared path helper now prevent un-drive-qualified paths from entering test fixtures.
  - **Example Scenario:** Creating a temporary directory fixture in an integration test.
  - **Delta:**
    - *Configuration Delta:* Shared test helper in `tests/common`.
    - *Tooling Contrast:* Before: platform-dependent test failures on Windows runners. After: mechanical CI gate enforces normalized drive-qualified paths across all platforms.

* **Slash-shaped flags support colon-attached values and runas is modeled as a rest wrapper**
  - **Problem & Explanation:** Windows command-line utilities frequently use slash-style flags with colon separators (such as `/user:Administrator`). Vouch's flag parser previously split on whitespace only, misparsing colon-attached arguments. Slash flags with attached values are now parsed properly, enabling wrapper tools like `runas` to be modeled accurately.
  - **Example Scenario:** `runas /user:Administrator "cmd.exe /c cleanup.bat"`.
  - **Delta:**
    - *Configuration Delta:* `runas` modeled as a rest wrapper in Windows knowledge definitions.
    - *Behavior Contrast:* Before: misidentified `/user:Administrator` as an invalid flag. After: parses slash flag values and unpacks wrapped commands for security evaluation.


### Bug Fixes

* **Git hook scanner excludes consecutive assignments containing command substitutions from dump backstops**
  - **Problem & Explanation:** Pre-commit hooks designed to block accidental environment dumps falsely flagged shell scripts containing consecutive local variable assignments when those assignments included command substitutions (`VAR=$(cmd)`). The hook scanner now distinguishes shell variable assignments from bulk environment dumping.
  - **Example Scenario:**
    ```bash
    FIRST=$(git rev-parse HEAD)
    SECOND=$(git rev-parse HEAD~1)
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged in git hook definitions.
    - *Tooling Contrast:* Before: hook rejected legitimate multi-line assignment scripts as potential credential dumps. After: allows consecutive assignments containing command substitutions.

## 0.39.0 (2026-09-18)


### Features

* **Support subcommand-specific option definitions and output destination derivation in knowledge schemas**
  - **Problem & Explanation:** Many CLI tools use the same flag letter for different purposes depending on the subcommand (for example, `-o` meaning output file in one verb but something unrelated in another). Knowledge definitions previously applied options globally across a program, leading to false destination inferences. Schema version 16 introduced subcommand-scoped option definitions.
  - **Example Scenario:** A multi-verb tool where `tool build -o file.bin` writes to a file, but `tool query -o json` specifies formatting.
  - **Delta:**
    - *Configuration Delta:* Knowledge schemas support `[commands.tool.subcommands.verb.options]`.
    - *Behavior Contrast:* Before: global flag definitions caused false write prompts on query verbs. After: resolves options and write destinations specific to the invoked subcommand.

* **Enumerate command substitution positions via canonical AST visitors shared between the shell parser and measurement harnesses**
  - **Problem & Explanation:** The shell execution parser and the fixture measurement harnesses previously used independent AST traversal logic to find `$(...)` and backtick substitutions. Slight differences in traversal led to subtle mismatches during verification. A shared canonical AST visitor now guarantees identical command substitution enumeration.
  - **Example Scenario:** Nested command substitutions inside arithmetic expressions and heredocs.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Tooling Contrast:* Before: potential discrepancies between production gating and offline measurement scripts. After: single canonical AST visitor shared across engine and test harnesses.

* **Introduce unified restriction, grant, and ranked reduction combinators on candidate base sets**
  - **Problem & Explanation:** Decision resolution across trust zones, distrust zones, guards, and knowledge grants used ad-hoc boolean logic in multiple evaluation paths, making precedence order subtle and difficult to audit. Base set combinators now unify candidate evaluation into formal ranked restriction and grant reductions.
  - **Example Scenario:** Evaluating a command that touches both an allowed read path and a distrusted zone.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: scattered conditional checks for zone precedence. After: deterministic ranked reduction combinators with transparent decision auditing in `vouch why`.

* **Unify wrapper expansion state into structured occurrence records with consolidated source provenance**
  - **Problem & Explanation:** When unwrapping commands inside `sudo`, `xargs`, or `sh -c`, the parser maintained parallel arrays of command names, arguments, and sources. If these arrays fell out of sync, error messages could report misleading source line numbers. Wrapper expansion now uses strongly typed occurrence records with consolidated provenance.
  - **Example Scenario:** `sudo sh -c "echo clean > /tmp/out"`.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Diagnostic Contrast:* Before: error messages could point to outer wrapper positions instead of inner commands. After: each unwrapped command retains exact source provenance back to its original location.


### Bug Fixes

* **Skip parameter expansions as units and enforce arithmetic context for heredoc operators in substitution parsing**
  - **Problem & Explanation:** The command substitution boundary scanner previously misidentified parameter expansions containing braces (such as `${VAR//foo/bar}`) or arithmetic shift operators (`<<`) inside heredocs as nested substitutions or heredoc delimiters, triggering false syntax errors. The parser now handles parameter expansions as atomic units and verifies arithmetic context.
  - **Example Scenario:**
    ```bash
    echo "${PATH//:/ }"
    cat <<EOF
    $(( 1 << 4 ))
    EOF
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: failed parsing with syntax error prompts. After: accurately identifies parameter expansion boundaries and heredoc contents without false alarms.

## 0.38.0 (2026-09-18)


### Features

* **Support bash 5.3 non-forking value substitutions in same-process scopes**
  - **Problem & Explanation:** Bash 5.3 introduced non-forking value substitutions (`${ cmd; }`), which execute inside the main shell process without creating a subshell. Vouch treated all substitutions as subshells, missing variable modifications or triggering subshell warnings. Vouch now models non-forking substitutions as same-process child scopes while still enforcing safety checks.
  - **Example Scenario:**
    ```bash
    val=${ cat /tmp/token.txt; }
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: flagged non-forking substitutions as unmodeled syntax or subshell constructs. After: walks substitution commands in a same-process scope, accurately tracking effects.

* **Deduplicate wrapped snippet AST scans across decision evaluations**
  - **Problem & Explanation:** Scripts passed into interpreters via `-c` or `-Command` were being parsed twice: once during initial occurrence discovery and again during policy gating. On large shell scripts or wrapped Python commands, this redundant parsing added measurable latency to agent tool calls. Snippet ASTs are now scanned once and cached on the occurrence record.
  - **Example Scenario:** Multi-line inline scripts invoked via `bash -c "..."` or `python -c "..."`.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Performance Contrast:* Before: redundant AST traversals on every wrapper evaluation. After: single-pass scan cached on occurrence records, cutting tool-call gating overhead.

* **Distinguish literal single-quoted tokens from expandable arguments in PowerShell**
  - **Problem & Explanation:** In PowerShell, single-quoted strings are verbatim literals, whereas double-quoted strings can expand variables. Vouch's token scanner previously treated single-quoted tokens containing `$` signs as expandable variables, prompting operators for unbound variable names that were actually string literals.
  - **Example Scenario:**
    ```powershell
    Write-Output 'Price is $100'
    ```
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: prompted operator for undefined variable `$100`. After: recognizes verbatim single-quoted strings and suppresses false variable expansion prompts.

* **Report trigger-specific diagnostic details for scanner constructs**
  - **Problem & Explanation:** When a scanner rejected a command due to an unmodeled syntax construct (such as process substitutions or coprocesses), the diagnostic prompt only reported a generic construct error without explaining which token triggered it. An out-of-band diagnostic channel now surfaces the specific token and reason in prompts.
  - **Example Scenario:** Running a command using bash process substitution `<(cmd)`.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Diagnostic Contrast:* Before: generic "unmodeled construct" message. After: detailed prompt naming the exact construct (`ProcessSubstitution`), token location, and explaining why it was gated.


### Bug Fixes

* **Cap nested subshell recursion depth to prevent stack exhaustion**
  - **Problem & Explanation:** Malicious or deeply nested command inputs containing hundreds of nested subshells or arithmetic groups (`$(( $(( $(( ... )) )) ))`) could cause deep recursion in the parser and exhaust the thread stack. A recursion depth limit now halts traversal cleanly with a contextual error prompt.
  - **Example Scenario:** Highly nested generated shell expressions.
  - **Delta:**
    - *Configuration Delta:* Unchanged.
    - *Behavior Contrast:* Before: potential stack overflow crash on deeply nested syntax trees. After: safely caps recursion depth and returns a clean parse failure prompt.

## 0.37.0 (2026-09-18)


### Features

* comprehensive PowerShell AST construct classification via poshtree
* full ECMAScript AST parsing via oxc for JavaScript inline snippets


### Bug Fixes

* relocate Windows boundary junction test target outside allowed paths

## 0.36.0 (2026-09-18)


### Features

* inline JavaScript snippet scanner for node, bun, and deno inline evaluation
* literal loop variable enumeration in compound shell commands


### Bug Fixes

* deduplicate unknown command heads case-insensitively in unmodeled command prompts
* reconcile Deno CLI inline evaluation knowledge claims
* same-command variable assignment resolution in guard prompt target display
* validate shipped knowledge fixture schema versions against drift
* Windows temp mount target canonicalization resolving 8.3 aliases

## 0.35.0 (2026-09-17)


### Features

* attribute acting command and attempted sources in unresolved path diagnostics
* benchmark per-tool-call overhead across lifecycle phases
* inherit tool server snippet declarations in bare exact entries


### Bug Fixes

* isolate relative target resolution in replay against test runner cwd

## 0.34.0 (2026-09-17)


### Features

* derive archive creation write destinations conditionally from mode flags in program knowledge

## 0.33.0 (2026-09-16)


### Features

* add positional-count-dependent write thresholds for program entries
* redact secret shapes and exclude active sessions in the corpus builder


### Bug Fixes

* display canonical resolved paths in shell redirection diagnostic prompts
* preserve explicit zero when overriding subcommand positional write thresholds
* validate run-dir and wrap-head flags against merged knowledge options

## 0.32.0 (2026-09-16)


### Features

* configurable gated read paths prevent sensitive files and credentials from silent exposure in transcripts
* diagnostics and environment redirection notices format filesystem paths with canonical forward slashes
* unparseable hook input and tool snippets emit explicit configurable decisions rather than silently abstaining
* write rule suggestions in prompts narrow to specific files and leaf directories rather than root drives

## 0.31.0 (2026-09-16)


### Features

* recognize shell functions defined within the same command as non-programs rather than unmodeled binaries

## 0.30.0 (2026-09-15)


### Features

* resolve shell mount points to canonical host destinations during path normalization

## 0.29.1 (2026-09-15)


### Bug Fixes

* emit force_ask for Antigravity so Ask decisions prompt unconditionally

## 0.29.0 (2026-09-15)


### Features

* track intra-line environment variable exports in compound shell commands

## 0.28.0 (2026-09-15)


### Features

* enable operator subcommands in user knowledge to refine whole-program recognition


### Bug Fixes

* avoid early pipe termination on changelog diff during mirror publish

## 0.27.0 (2026-09-14)


### Features

* add token-normalized shape extraction with PII and literal sanitization to vouch-setup
* expose six-stage pipeline visualizer in vouch why output
* itemize per-command breakdown on multi-command lines in diagnostic traces
* resolve variable targets in guard diagnostic prompts and report unresolvable variable notices


### Bug Fixes

* preserve host execution permissions for workspace file writes and redirections to prevent sandbox denial

## 0.26.3 (2026-09-14)


### Bug Fixes

* restore standard cargo target directory layout for cross-platform release builds

## 0.26.2 (2026-09-14)


### Bug Fixes

* auto-seed Git and Cargo subcommand permissions and disable redundant sandbox prompts during Antigravity installation
* model Python os.environ.copy, os.getenv, os.listdir, and os.scandir in shipped knowledge

## 0.26.1 (2026-09-13)


### Bug Fixes

* enforce command head containment and preserve host execution for script files
* seed standard shell and Python interpreter permissions in Antigravity settings

## 0.26.0 (2026-09-13)


### Features

* evaluate argument paths and script files for Antigravity sandbox containment
* reconcile vouch and git tool permissions in Antigravity settings

## 0.25.0 (2026-09-13)


### Features

* auto-seed clean unsandboxed tool wildcards in Antigravity settings during vouch install
* recognize PowerShell expressions and extract command heads inside parenthesized subexpressions
* statically resolve predictable command substitutions for intra-command variable assignments
* support subcommand-level capability filtering in knowledge schema v15 and demote offline subcommands to sandbox
* synthesize baseline knowledge overlays from multi-host transcripts and verify candidate rules

## 0.24.0 (2026-09-13)


### Features

* support $WORKSPACE_ROOT expansion in program location trust rules
* support wildcard name_patterns in program location trust rules

## 0.23.0 (2026-09-12)


### Features

* evaluate host and network capabilities through the AST for Antigravity sandbox demotion

## 0.22.0 (2026-09-11)


### Features

* model gh, kubectl, flux, just, tmux, gofmt, npx, curl, man, col, lsof, helm, gitleaks, and harness tools

## 0.21.0 (2026-09-10)


### Features

* demote BypassSandbox on local Ask verdicts in Antigravity host protocol
* inspect readable literal argv and eval strings in Python subprocess and eval calls
* unify entry_applies in heredoc_feeds with standalone run check


### Bug Fixes

* exclude gh from sandbox demotion in Antigravity
* exclude git mutating commands from sandbox demotion in Antigravity
* exclude release scripts from sandbox demotion in Antigravity

## 0.20.0 (2026-09-10)


### Features

* harvest tool calls across Claude Code, Codex, and Antigravity transcripts
* introduce `vouch uninstall [--host claude|codex|agy] [--write]` to cleanly remove vouch hooks while preserving other configuration
* model `uninstall` and `--write` mutating operations in `knowledge.toml` under `in_place_edit` guard
* model native Codex and Antigravity agent tools in shipped knowledge
* support `--write` flag on `vouch install` to atomically write merged configuration to the host settings/hooks file

## 0.19.0 (2026-09-09)


### Features

* agy hook installer generation targeting hooks.json
* automatic sandbox demotion for safe local workspace operations when BypassSandbox is requested
* knowledge definitions for Antigravity tools (run_command, write_to_file, replace_file_content, and inspection tools)
* native Google Antigravity (agy) host support, toolCall protocol parsing, and decision rendering

## 0.18.1 (2026-09-09)


### Bug Fixes

* a case statement inside a command substitution is read past its pattern parentheses
* a command substitution holding a dollar-single-quote string with an escaped quote is read whole instead of refused
* a command substitution in a for-clause value list, a case subject or pattern, or an extended-test operand is judged instead of silently allowed
* a command substitution in a redirect target, a here-string or an unquoted here-document body is judged
* a command substitution inside an arithmetic expression is walked instead of refused as unreadable
* a command substitution nested inside another's double-quoted string is read to its own closer
* a command substitution whose body carries a here-document is read whole, apostrophes and backticks in the here-document's text included
* a comment beginning right after a close parenthesis inside a command substitution no longer ends the substitution early
* a comment inside a command substitution no longer ends the substitution at a parenthesis in the comment's text
* a comment marker right after a nested substitution's closing parenthesis is text, not a comment
* a deeply nested substitution is refused at the nesting cap instead of costing the gate exponential time
* a function definition's own redirect list is judged, including a substitution in its target
* a guard, a write or an undescribed program inside a command substitution is judged instead of allowed by the subshell construct
* a substitution or subshell in an or-tail no longer coarsens the enclosing line's directory placement
* arithmetic expansion, a single-quoted or escaped substitution spelling no longer raise the subshell construct

## 0.18.0 (2026-09-06)


### Features

* javascript, awk and perl snippets each name their own construct setting, rather than sharing one setting that silenced all of them together
* the knowledge schema is 13, so a wrap language may name javascript, awk or perl


### Bug Fixes

* a PowerShell Start-Process handed a variable as its argument list now asks instead of allowing silently

## 0.17.5 (2026-09-06)


### Bug Fixes

* a flag unrelated to standard input no longer makes an inline-code run ask
* a shell given its code by an inline-code flag no longer asks about code vouch cannot see merely because an unrelated flag looks like a standard-input marker
* a snippet in a language vouch cannot scan names that language's setting on the command path, as it already did on the tool path
* a verb an entry does not cover no longer asks citing code vouch cannot see, and a flag an entry lists as standalone no longer does either
* an entry scoped to one shell language no longer has its standard-input claim consulted on a line of another
* an inline-code flag written with its payload attached is judged the same as one written with a space, instead of asking about code vouch had already read
* an unquoted here-document body carrying a backslash is no longer treated as reaching its consumer unchanged
* an unread-code ask raised by a python call names python's own construct setting instead of the host shell's, so setting python's turns it off
* an unresolved write path found in a snippet names that snippet's language, matching the sibling site that already did
* an unresolved write path found in a snippet whose base directory could not be proven also names that snippet's language, not the host's

## 0.17.4 (2026-09-06)


### Bug Fixes

* a described write inside a compound body within a wrapped snippet now names its destination instead of refusing with unresolved_path
* a redirect inside a wrapped snippet now resolves against the directory that snippet's own cd moved to, instead of the directory the wrapping command ran in

## 0.17.3 (2026-09-05)


### Bug Fixes

* a brace form in a for-loop's value list raises its construct instead of passing unexamined
* a command inside a subshell whose only content is a subshell is judged instead of allowed unseen, so a delete there reaches its guard and a write there reaches the write rules
* a recursive delete inside an arithmetic for-loop asks on its guard, like the same delete written in a plain loop
* an arithmetic expression carrying a command substitution asks instead of allowing a command whose text is absent from the line

## 0.17.2 (2026-09-04)


### Bug Fixes

* the shipped knowledge's read-only section says where build, install and deploy tools do get described, instead of claiming they are not described at all
* the vouch-trust skill now describes a destructive operation and proposes the rule that makes it ask by naming the effect, instead of directing you to leave it unrecognised

## 0.17.1 (2026-09-03)


### Bug Fixes

* a place-scoped entry and a loosening guard override reach a command on the same terms, and the allow names every tree and directory that let it through
* a place-scoped entry missed by known directories recommends widening only_under, instead of saying no remedy can help
* a place-scoped run.guards entry no longer tightens a command whose every possible directory is known and outside its tree
* a prompt naming a place-scoped guard override names every entry holding the line, not only the first
* a prompt no longer says vouch cannot prove where a command runs when every directory it could be in is known
* a redirect after a directory change that an and-chain proved is judged from the directory the shell actually moved to, rather than from both that directory and the one it left
* a redirect written on a loop, brace group or conditional is judged from the directory that construct runs in, instead of asking about a position vouch could not place
* a run-place prompt no longer says vouch cannot prove where a command runs when it has proven every possibility
* a trust zone recognises a command when every directory it could be running in is inside the zone, instead of refusing because there is more than one
* a trust zone that covers some but not all of a command's possible directories says so, and names the ones it does not cover
* a trust_nothing_under zone no longer holds a command whose every possible directory is known and outside the zone

## 0.17.0 (2026-09-01)


### Features

* a cd inside a subshell, pipeline stage, or backgrounded member is contained in its own child scope, so the rest of the line keeps its provable directory instead of going unplaceable
* a write behind a fallback or failable cd is judged over every surviving candidate directory - an and-chained success certifies the move, an or-branch fall-through refutes it, and a target that provably exists discharges the failure branch
* a write inside a brace group or conditional body is judged over the directories that body can actually be in, rather than the top level's walk state
* an unplaceable directory change asks with its actual cause named - the stack form, the unreadable destination, the loop carry, the unplaced position - instead of one blanket cannot-order sentence


### Bug Fixes

* a relative destination after a cd that only moved a subshell or pipeline stage is no longer resolved as if the whole line had moved

## 0.16.0 (2026-08-30)


### Features

* a new guard, bypass_enforcement, asks when a command instructs a tool to skip its own configured checks
* git --no-verify on commit, push, merge, rebase and am now asks under that guard, while the -n spellings meaning dry-run or no-stat continue to allow

## 0.15.0 (2026-08-30)


### Features

* a function vouch already describes, handed to a call like sorted through its key argument, is now judged and allowed instead of asking about a function it could not see
* a new lang.python.constructs.callable_argument setting controls the prompt for a by-reference callable vouch could not resolve or fully evaluate
* handing a destructive function to another function is now judged as what it does
* sorted, min, max, map and filter are now recognized, so a real callable handed to their key or function argument is judged instead of the whole call going unmodeled


### Bug Fixes

* datetime.now with a timezone no longer prompts about a function it never calls
* passing a plain replacement string to re.sub no longer prompts about a function

## 0.14.0 (2026-08-28)


### Features

* vouch-landing ends as a consumer, installing the verified released pair and updating the plugin instead of leaving a dev build live
* vouch-update distinguishes a same-version dev build from the release archive by byte-comparing against a present clone's build

## 0.13.0 (2026-08-28)


### Features

* a /vouch:status command surfaces the status check beside /vouch:setup and /vouch:update
* a vouch-status skill reports installed binary, knowledge, and plugin versions against the newest release, read-only

## 0.12.0 (2026-08-28)


### Features

* a /vouch:update command surfaces the update procedure beside /vouch:setup
* a vouch-update skill updates an installed gate from the newest verified release bundle on an explicit accept

## 0.11.0 (2026-08-28)


### Features

* Reuse an exact public candidate test on publisher push while repeating every privacy and mutation-boundary scan
* Reuse exact full and phase verification evidence by default while retaining an explicit forced-rerun command


### Bug Fixes

* Continue already-authorized required gates through bounded repair and rerun recovery without repeating a matching successful pass

## 0.10.0 (2026-08-28)


### Features

* add retractable snippet_args knowledge declarations for indexed snippet argument vectors
* resolve static Python sys.argv indices from inline and explicit standard input interpreter arguments


### Bug Fixes

* discard indexed snippet references after dynamic reassignment

## 0.9.0 (2026-08-28)


### Features

* Resume exact completed verification phases after a later isolated phase fails
* Run independent short verification suites concurrently while keeping publisher verification isolated

## 0.8.1 (2026-08-27)


### Bug Fixes

* reject incomplete or version-mismatched notes before release automation
* require every release-bearing commit to enumerate independently visible outcomes
* restore the missing v0.8.0 release details
* verify the pinned release engine emits multiple detail bullets without the private summary

## 0.8.0 (2026-08-27)


### Features

* add exact nested command paths without trusting sibling operations
* recognize only codex mcp get, codex mcp remove, codex plugin list, and codex plugin remove
* guard confidential output, local-state initialization, and removals independently
* teach the trust procedure to add and prove exact nested paths


### Bug Fixes

* keep one watcher attached to long landing gates and freeze their worktree inputs

## 0.7.0 (2026-08-27)


### Features

* track Python directory changes

## 0.6.0 (2026-08-27)


### Features

* track Python value provenance

## 0.5.4 (2026-08-27)


### Bug Fixes

* resolve project roots in diagnostics

## 0.5.3 (2026-08-27)


### Bug Fixes

* pass portable cwd to Windows fixture

## 0.5.2 (2026-08-27)


### Bug Fixes

* normalize Windows program-location fixtures

## 0.5.1 (2026-08-27)


### Bug Fixes

* harden and accelerate release closeout

## 0.5.0 (2026-08-26)


### Features

* define program-location trust rules
* explain program-location recognition
* recognise programs by proven location
* resolve existing program locations


### Bug Fixes

* preserve program-location path identity

## 0.4.1 (2026-08-26)


### Bug Fixes

* test the assembled public tree before publishing

## 0.4.0 (2026-08-26)


### Features

* make declared repository state mechanically enforceable

## 0.3.6 (2026-08-26)


### Bug Fixes

* treat Git identity email as public attribution

## 0.3.5 (2026-08-25)


### Bug Fixes

* preserve the exact scanned public release

## 0.3.4 (2026-08-25)


### Bug Fixes

* make verb resolution and Codex shadow evidence reliable
* scan release candidates before remote writes

## 0.3.3 (2026-08-24)


### Bug Fixes

* compare Windows directories by identity

## 0.3.2 (2026-08-24)


### Bug Fixes

* distinguish repository exposure from local context
* install source binaries outside the build tree
* preserve binary recovery copies
* show the complete release route before landing

## 0.3.1 (2026-08-22)


### Bug Fixes

* preserve unrelated Codex hook entries
* the full verifier keeps real command samples out of transcripts
* use native Codex approval for broker

## 0.3.0 (2026-08-22)


### Features

* eval says what vouch knows about it
* the public commit message carries the change's own account, and a commit skill teaches the shape
* the push hook refuses a push that is not built on the remote's live tip


### Bug Fixes

* a relative cwd yields no project root, instead of borrowing the process's directory
* stage first, then scan exactly the index
* the private-data scanner fails closed on a bad invocation, and stands down the account-name check for git's own identity fields
* the publish scans what git add -A will commit, not the whole working tree
* verify discovers a squash-merged publish, and an empty discovery refuses aloud

## 0.2.0 (2026-08-22)


### Features

* commit subjects take a conventional prefix, and content is judged first
* first-publish seeds an empty destination, and refuses one with history
* release-please runs here, and the build workflow's tag path stays in the mirror
* tag cuts the release, runs the verify itself, and reads the mirror's own version
* the manifest names workflows one at a time, refuses dead entries, and validates its flag
* the publish delivers a branch and a pull request, never a push to master
* verify proves the merge landed what was published, under every merge method


### Bug Fixes

* close the review holes in verify.sh's gate and the commit-msg hook
* the mirror's version comes from the mirror, and stray files stop riding along

## Changelog

Release notes are generated by release-please from the structured nested
`feat`/`fix` entries in release-bearing commits, with private summary lines and
forge links removed before anything is merged. Entries begin at the first
release cut after 2026-08-21.
