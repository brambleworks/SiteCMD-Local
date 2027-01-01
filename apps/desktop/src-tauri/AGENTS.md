# Rust workspace

The Cargo workspace for the open `sitecmd` CLI: the binary, its runtime, the wire protocol, and
the host that runs the sandboxed engine module. Each crate has its own guide; read it before
editing that crate.

## Code map

- `Cargo.toml`: the members (`crates/protocol`, `crates/engine-host`, `crates/engine-host/standin`,
  `crates/runtime`, `crates/cli`) and the build profiles, including `wasm-release` for Wasm builds.
- `Cargo.lock`: the locked graph. CI fetches, builds, and tests with `--locked`.
- `rust-toolchain.toml`: the pinned toolchain, its components, and the release and Wasm targets.
- `deny.toml`: cargo-deny policy for advisories, licenses, bans, and sources.
- `clippy.toml`: Clippy thresholds.
- `build_config.rs`: included by the runtime build script. It bakes `SITECMD_CONNECTED_ENDPOINT`
  from the environment, or from a .env file at the repository root when one exists.
- `crates/cli/`: the `sitecmd_cli` binary. Guide: `crates/cli/AGENTS.md`.
- `crates/runtime/`: the manifest and build script of `sitecmd-runtime`, whose source is `src/`.
  Guide: `src/AGENTS.md`.
- `crates/engine-host/`: loads and runs the engine module; `crates/engine-host/standin/` is the
  synthetic module used in tests. Guide: `crates/engine-host/AGENTS.md`.
- `crates/protocol/`: wire types shared by the CLI, the engine module, and the connected service.
  Guide: `crates/protocol/AGENTS.md`.
- `src/`: the runtime source, with guides in `src/cli/AGENTS.md` and `src/core/AGENTS.md`.
- `tests/fixtures/`: shared fixtures, including Connect code-flow responses pinned by commit and
  SHA-256 in `tests/fixtures/connect/code-flow/provenance.json` (including the approved `rotation`
  decision), fix-template checkouts, the shared
  route storage corpus in `tests/fixtures/sync/route-cases.json`, and the wire identifier corpus
  in `tests/fixtures/parity/wire_identifiers.json`. Add each new live manifest digest to that
  file's valid manifest digests as the first example, where the engine's regenerate test writes it,
  and preserve the earlier examples.

## Entry points

- `crates/cli/src/main.rs`: `fn main` of the `sitecmd_cli` binary.
- `crates/engine-host/build.rs`: reads, pins, precompiles, and embeds the engine module.
- `crates/runtime/build.rs`: runs `build_config.rs`.
- `/tools/scripts/sitecmd.mjs`: `pnpm sitecmd -- <args>` builds and runs the CLI from a checkout.

## How it works

1. `crates/engine-host/build.rs` reads the module named by `SITECMD_ENGINE_WASM`, or the one
   `pnpm engine:fetch` writes under `/engine/`. Unless `SITECMD_ENGINE_UNPINNED=1`, it refuses a
   module whose SHA-256 differs from `/engine.lock`. It precompiles the module with Wasmtime for
   the build target on every platform and embeds both the original and the compiled bytes.
2. `crates/cli` parses arguments and calls command functions in `sitecmd_runtime::cli`. Those use
   `src/core/` for Code Scan, `src/connected_snapshot.rs` for in-memory Code Scan snapshots,
   and `src/connected_service.rs` for the connected service.
3. The engine module owns check verdicts, coverage, and severity. Callers supply evaluation time
   and typed facts. The module has no clock, filesystem, network, or environment access; it sees
   only what the host hands it.

Code Scan runs per-file analysis on up to eight module instances, defaulting to the available
parallelism clamped to 1 through 8. Set `SITECMD_ENGINE_WORKERS` to an unsigned decimal integer
for benchmarking or CI. The host clamps valid values to 1 through 8 and refuses invalid values.
The audit deadline defaults to 30 minutes. Set `SITECMD_CODE_SCAN_TIMEOUT_SECS` to a positive
decimal integer in seconds to override it. The host refuses any other value or a value beyond
the timer's supported range.

## Invariants

- Open crates depend only on each other and on crates.io, and only the engine host depends on
  Wasmtime, with default features off: `/tools/scripts/lib/guardrail-engine-host-rules.mjs`, run
  by `pnpm audit:deps:rust-policy`.
- `wasmtime-wasi` and `wasi-common` stay banned in `deny.toml`; the fixture in
  `/tools/scripts/testdata/deny-wasi/` proves the ban rejects them
  (`/tools/scripts/audit/check-rust-dependency-policy.mjs`).
- The Linux keyring crate keeps zbus's own runtime. Its `rt-tokio` feature would start a nested one.
  `native_constructor_inside_tokio_neither_panics_nor_stalls_the_runtime` in
  `src/cli/credential_store/tests.rs` checks this on Linux only.
- `pnpm audit:deps:rust` fails on a yanked crate in `Cargo.lock` as well as on an unexpected
  advisory, and names the crate either way (`/tools/scripts/format-rust-audit-finding.mjs`).
- No engine source path or engine crate name enters the tree:
  `/tools/scripts/lib/publication-history-rules.mjs`, run by the public tree check.
- The CLI and runtime versions match each other and `Cargo.lock`, are never lower than the
  newest release in `/CHANGELOG.md`, and every member declares `rust-version = "1.95.0"`:
  `/tools/scripts/lib/guardrail-version-sync-rules.mjs`. Bump versions with
  `pnpm release <version>`.
- The toolchain pin stays explicit, and the toolchain and cargo-deny graph cover every shipped
  CLI target: `/tools/scripts/audit/check-rust-toolchain.mjs`.
- Rust files stay within line budgets (`/tools/scripts/lib/guardrail-rust-loc-rules.mjs`), and
  bare `.expect()` and inline `Duration::from_*` stay within their ratchets
  (`/tools/scripts/lib/guardrail-rust-ratchets.mjs`). Split code instead of raising a budget.
- Code under `crates/` takes time from its caller, never an ambient clock:
  `/tools/scripts/lib/guardrail-ambient-clock-rules.mjs`, which scans only `crates/`. The runtime
  reads the clock through `src/time.rs` (convention, not checked).

## Testing

Build the stand-in from the repository root, then run the workspace from this folder so rustup
applies the pinned toolchain:

```bash
fnm exec --using="$(cat .nvmrc)" node tools/scripts/build-standin.mjs
cd apps/desktop/src-tauri
export SITECMD_ENGINE_WASM="$PWD/target/standin/sitecmd_engine_standin.wasm"
export SITECMD_ENGINE_UNPINNED=1
cargo test --locked --workspace
cargo clippy --locked --all-targets --workspace -- -D warnings
cargo fmt --check --all
```

Add `-p <package>` for one crate and `-- <test_name>` for one test. CI also runs doctests with
`cargo test --locked --doc --workspace` and checks the workspace on Rust 1.95.0.

Release preflight and the engine pin workflow run nextest with the pinned module and the
`release-real` profile in `.config/nextest.toml`. Start test names and dedicated fixture helpers
with `standin_` when they rely on the stand-in's synthetic rules, findings, or responses. The
`release-real` profile excludes those tests and runs the embedded module's ABI and import checks.
A test that needs the pinned module's own rules returns early when
`sitecmd_engine_host::unpinned()` is true, as `a_rules_file_with_a_nul_byte_is_in_the_report` in
`src/core/audit/report_tests.rs` does, so it asserts only in a build that embeds the pin.
The `ci` profile runs the full workspace with the stand-in in preflight, and the required CI
workflow uses the full stand-in suite.

## Boundaries

- The engine module comes from the engine release that `/engine.lock` pins by version, URL, and
  SHA-256. `pnpm engine:fetch` downloads and verifies it; release builds embed it. CI uses the
  stand-in module.
- The ABI between this workspace and the module is `crates/protocol/src/engine_abi/`.
- The connected service implements the other side of the wire types in `crates/protocol/src/sync/`,
  specified in `/docs/engineering/connected-service/connected-protocol-spec.md`.
- Connected-service and GitHub Actions OIDC requests use Hyper's system proxy matcher through `hyper-util`,
  the same dependency reqwest uses for proxy selection.
- `/.github/workflows/release.yml` builds `sitecmd-cli` for macOS universal, static musl Linux
  x86_64 and arm64, and Windows x86_64. `/packaging/npm/` and `/install.sh` distribute the result.

## Guide triggers

- `Cargo.toml`
- `Cargo.lock`
- `rust-toolchain.toml`
- `deny.toml`
- `clippy.toml`
- `.config/nextest.toml`
- `build_config.rs`
- `crates/*/Cargo.toml`
- `crates/*/build.rs`
- `crates/engine-host/standin/Cargo.toml`
- `tests/fixtures/connect/code-flow/provenance.json`
- `tests/fixtures/parity/wire_identifiers.json`
- `tests/fixtures/sync/route-cases.json`
