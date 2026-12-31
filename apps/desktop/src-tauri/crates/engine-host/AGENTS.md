# Engine host and stand-in module

`sitecmd-engine-host` embeds the sandboxed engine module in the CLI, checks it, and runs it under
Wasmtime with no imports, bounded memory, and deadlines. `standin/` is `sitecmd-engine-standin`, a
synthetic module with the same ABI that tests and CI use in place of the real one.

## Code map

- `Cargo.toml`: the package. Wasmtime is pinned exactly with default features off; the `compile`
  feature enables Cranelift for `load_bytes`.
- `build.rs`: the build script. `build_input.rs` resolves and pins the module bytes;
  `build_support.rs` holds the Wasmtime configuration shared by build and load.
- `src/lib.rs`: the public API: `load`, `Engine`, `EngineError`, `ModuleSession`, `Interrupt`,
  the limits, `redact_evidence`, and the `wants` and `walker_pruning` modules.
- `src/load.rs`: loads the embedded precompiled module, verifies the digest, refuses imports, and
  starts the epoch clock that enforces deadlines.
- `src/session.rs`: instantiates a guest with store limits, frames requests and answers through
  guest memory, checks the ABI version, and drives `session_begin` and `session_continue`.
- `src/wants.rs`: the `HostIo` trait, `ReadBudget`, and `answer`, which turns one module want
  into a host answer or a refusal. A plain `DatabaseSchema` want gets indexes without partial or
  expression facts: partial indexes are left out and expression keys cut the column list there;
  `DatabaseSchemaWithIndexFacts` gets them all.
- `src/workers.rs`: splits `analyze_files` work into batches across worker instances.
- `src/walker_pruning.rs`: directory names and path prefixes that project walks skip.
- `src/*_tests.rs`: unit tests, including hand-written WAT modules for refusal cases.
- `standin/src/lib.rs` and `standin/src/audit.rs`: the stand-in's exports and its synthetic audit, which
  asks for one round of file analysis and leaves out files that look minified, as the real module does.
- `standin/corpus.json`: cases the stand-in answers; `tests/standin_corpus.rs` runs them.

## Entry points

- `load()` returns the embedded `Engine` once per process.
- `Engine::session` and `Engine::session_with_deadline` open a `ModuleSession`; `begin` and
  `resume` advance it, and `analyze_files` runs per-file analysis. Code Scan and fix requests use
  `session_with_deadline` to give the session and its workers one absolute deadline.
- `Engine::local_site_evaluate` runs one local page evaluation under `LOCAL_SITE_DEADLINE`.
- `wants::answer` answers a want through a caller's `HostIo`.
- `embedded_module()` returns the original `.wasm` bytes for `sitecmd engine info --save`.

## How it works

1. At build time, `build.rs` reads the module (see `../../AGENTS.md`), checks its SHA-256 against
   `/engine.lock` unless unpinned, precompiles it for the target, and writes both forms to
   `OUT_DIR` for `include_bytes!`. Wasmtime runs the module as native code on every platform.
   The [macOS code signing guide](/docs/engineering/macos-code-signing.md) explains the
   hardened runtime entitlement that permits it.
2. `load` checks the embedded `.wasm` against the build digest, deserializes the precompiled
   module, refuses any import, and reads `engine_info`. A module whose `abi_version` differs from
   `ENGINE_ABI_VERSION` fails with `EngineError::AbiMismatch`.
3. A session sends a `SessionBegin` task. The module answers with wants, audit report pages,
   or a done result.
   The caller answers each want, usually through `wants::answer` with its own `HostIo`, and calls
   `resume` until `Done`. `ModuleSession` drains audit report pages internally, checking their
   framed size, order and final counts before returning a complete `Done::Audit`. The sequence has
   a 1 GiB framed byte budget and stops at the earlier of 60 seconds from the first page or the
   session's audit deadline. The host also accepts a single audit answer.
4. `AnalyzeFiles` wants run through `ModuleSession::analyze_files`, which spreads the files over
   up to eight worker instances chosen by `SITECMD_ENGINE_WORKERS` or the available parallelism.
   Every worker inherits the session's absolute audit deadline. A worker frees an oversized answer
   and retries the batch in two halves on the same instance. If a single file still exceeds the
   64 MiB answer limit, the scan fails with that file's incomplete-coverage entry.
5. Every store allows one memory up to `MODULE_MEMORY_LIMIT`, one table up to
   `MODULE_TABLE_ELEMENT_LIMIT`, and one instance. Answers larger than `MODULE_ANSWER_LIMIT` are
   refused before parsing. An `Interrupt` or a deadline stops the guest. The module's code gets
   `MODULE_STACK_LIMIT` of native stack, 512 KiB, set in `build_support.rs`. Past it the host
   raises a trap that fails the session.

## Invariants

- A module with any import, a digest mismatch, an ABI mismatch, a second table, or growth past
  the limits is refused, and interrupts and deadlines stop a spinning module: `src/load_tests.rs`.
- Runaway recursion in the module fails the session on a thread with a 2 MiB stack, the size of
  the threads that run sessions: `runaway_recursion_fails_the_session_on_a_worker_sized_stack`
  in `src/load_tests.rs`.
- The build and runtime share one Wasmtime configuration, so a precompiled module for another
  configuration is refused: the tests in `src/load.rs`.
- The embedded module runs natively on every platform, as checked by the tests in `src/load.rs`.
  The release dependency leaves Wasmtime's `pulley` feature off:
  `/tools/scripts/lib/guardrail-engine-host-rules.mjs`.
- This is the only crate that depends on Wasmtime, with default features off and only the
  allowed features: `/tools/scripts/lib/guardrail-engine-host-rules.mjs`.
- Its dependencies come from crates.io or the protocol path:
  `/tools/scripts/lib/guardrail-protocol-contents-rules.mjs`.
- Dependency manifests and lockfiles share a 256 MiB allowance per Code Scan session and a
  16 MiB cap per file. `src/wants.rs` refuses a request before I/O when its file would exceed
  the remaining dependency allowance. See `a_dependency_file_over_16_mib_answers_too_large`
  and `listed_and_offered_dependencies_share_a_cumulative_read_budget` in `src/wants_tests.rs`.
- After the listing, size, and budget checks pass, invalid UTF-8 always answers `NotText`.
  The host refuses a NUL byte only in listed or offered source files. It treats dependency
  offers as non-source files regardless of extension. Every other valid UTF-8 file reaches
  the module with its bytes unchanged and counts against its usual read budget.
  The module must record a coverage entry for each non-source file it drops because of a
  NUL byte or its size. The runtime names a source file over the size limit.
  The host and runtime share the source extension list in
  `sitecmd_engine_host::wants::is_source_file`. The Wasm stand-in cannot depend on the host,
  so it keeps a copy in `standin/src/audit.rs`. See `a_nul_byte_answers_not_text`,
  `listed_files_with_a_nul_byte_match_only_source_extensions`,
  `a_nul_byte_blocks_typescript_but_preserves_agent_instructions`,
  `a_gitignore_with_a_nul_byte_still_requires_utf8`,
  `offered_files_with_a_nul_byte_follow_their_source_type`, and
  `a_dependency_offer_with_a_nul_byte_uses_the_dependency_budget` in `src/wants_tests.rs`.
- The stand-in answers every case in `standin/corpus.json` the way the host expects, its local
  site answers carrying results only, with no score: `tests/standin_corpus.rs`.

## Testing

From `/apps/desktop/src-tauri`, with the stand-in built and the environment from
`../../AGENTS.md`:

```bash
cargo test --locked -p sitecmd-engine-host -p sitecmd-engine-standin
```

Rebuild the stand-in with `node tools/scripts/build-standin.mjs` from the repository root after
changing `standin/`; the host embeds whatever `SITECMD_ENGINE_WASM` names at build time.
The `standin_` corpus tests run in CI and the stand-in replay. The embedded module's ABI,
empty-import, and exact-export checks also run against the pinned module in release preflight.

## Boundaries

- The engine module: release builds embed the module pinned in `/engine.lock`, which comes from
  outside this repository. Its exports and messages follow
  `../protocol/src/engine_abi/`, and `ENGINE_ABI_VERSION` there must match the module.
- The stand-in: `/tools/scripts/build-standin.mjs` builds it with the `wasm-release` profile into
  the workspace's target/standin folder, and CI and local tests embed that file.
- The runtime implements `HostIo` in `../../src/core/engine_io.rs` and drives sessions from
  `../../src/core/audit/`.
- `/docs/engineering/engine-boundary.md` explains this boundary to readers who want to verify it.

## Guide triggers

- `Cargo.toml`
- `build.rs`
- `build_input.rs`
- `build_support.rs`
- `src/lib.rs`
- `src/load.rs`
- `src/session.rs`
- `src/wants.rs`
- `src/workers.rs`
- `src/walker_pruning.rs`
- `standin/Cargo.toml`
- `standin/src/lib.rs`
- `standin/corpus.json`
