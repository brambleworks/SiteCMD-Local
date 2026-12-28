# CLI binary

The `sitecmd-cli` package builds the `sitecmd_cli` binary that ships as `sitecmd`. It parses
arguments, prints help, picks exit codes, and calls command functions in `sitecmd-runtime`. Command
behavior lives in the runtime; see `../../src/cli/AGENTS.md`.

## Code map

- `Cargo.toml`: the package. It depends on `sitecmd-runtime`, `env_logger`, and `tokio` only.
- `src/main.rs`: `fn main`, the subcommand dispatcher, and the argument parsers for `init`,
  `scan`, `fix`, `watch`, `check`, `connected`, `deploy`, and `gate`.
- `src/audit_dispatch.rs`, `src/autofix_dispatch.rs`, `src/connect_dispatch.rs`,
  `src/login_dispatch.rs`, `src/rules_dispatch.rs`: dispatch for commands whose parsing lives in
  the runtime or needs its own file.
- `src/help.rs`: the main and per-command help text.
- `src/validators.rs`: shared value parsers for severity, seconds, and category keys.
- `src/tests.rs`: unit tests of the parsers.
- `tests/`: integration tests that run the built binary; `tests/support/` holds their helpers,
  including local site and page servers for local scans.

## Entry points

- `fn main` in `src/main.rs`. With no arguments it prints help. `--version` and `-V` print
  `sitecmd <version>`, with a `+unpinned` suffix when the embedded module was not pinned. A first
  argument starting with `--` runs an implicit `scan`.
- Subcommands dispatched by `match first.as_str()`: `init`, `login`, `logout`, `connect`, `audit`,
  `rules`, `engine`, `autofix`, `scan`, `fix`, `watch`, `check`, `connected`, `deploy`, `gate`,
  and `help`.

## How it works

1. On Unix, `main` keeps Rust's ignored `SIGPIPE` disposition so socket writes can return
   errors. A broken stdout or stderr pipe exits quietly with code 1. It initializes `env_logger` on stderr at `warn` by
   default, reads `std::env::args_os`, rejects non-Unicode arguments with exit 2, and matches the
   first argument.
2. The parser for that command builds the runtime's argument struct, such as
   `sitecmd_runtime::cli::scan::ScanArgs`. The shared `cli::arguments::unexpected_argument`
   diagnostic omits positional values and displays only a valid option name before `=`.
   The shared value reader rejects a following long option. Validation errors name the option
   and expected input. Unknown commands and unexpected arguments point to `--help`.
   `--help` and `-h` print help and exit 0.
3. Asynchronous commands run on one Tokio runtime from `build_runtime` in `src/main.rs`.
4. Results print to stdout. A failed local scan prints `Scan failed: ...` to stderr. In JSON
   mode, hosted scans include the error code in the stdout document, alongside the fresh
   report if a new scan finished and its comparison failed.
5. On Unix, `audit` handles SIGINT, SIGTERM, and SIGHUP cooperatively, then raises the original
   signal after the audit has unwound.

Exit codes:

- 0: success.
- 1: a severity or regression gate failed; or, in `login` and `connect`,
  the approval was denied or expired (and in `login`, the account already holds its maximum of
  personal tokens). The `failure_exit_code` functions in `../../src/cli/login.rs` and
  `../../src/cli/connect.rs` decide this.
- 2: a usage error or a refused command.
- 130: Ctrl-C during `audit` or an interrupted `login`.

## Invariants

- The package stays free of desktop and Tauri dependencies, depends on `sitecmd-runtime` by path,
  and never depends on `headless_chrome` or `hickory-resolver`:
  `/tools/scripts/lib/guardrail-cli-surface-rules.mjs`.
- README.md documents every dispatched command, and every command and flag it documents exists
  in the parsers: `/tools/scripts/lib/cli-documentation.mjs`, tested in
  `/tools/scripts/cli-documentation.test.mjs`. A new command or flag needs a README.md entry.
- Errors go through `print_error` in `src/main.rs`, which cleans them for terminals and CI logs. See
  `errors_from_a_project_config_cannot_start_a_runner_command` in `tests/local_scan.rs`.
- The README and the npm package page run `npx @sitecmd/cli`, because another publisher owns the npm
  package named `sitecmd`: `/tools/scripts/lib/cli-documentation.mjs`.
- A message that tells the reader to run `sitecmd <name>` names a dispatched subcommand:
  `/tools/scripts/lib/guardrail-cli-surface-rules.mjs`.
- Tests that save or read a scan set the home folder through `tests/support/saved_scan.rs`, so they
  never write to the real one (convention, not checked).
- `scan --help` says that `--json` skips the saved files only for local sites, and `gate --help` names
  every key that `--outputs` writes: `src/help.rs`.
- A change to help text updates its snapshots in `/tools/scripts/cli-smoke.mjs`:
  `/tools/scripts/lib/guardrail-cli-surface-rules.mjs`.
- `scan` has no `--type` option; categories go through `--categories` with the ten category keys:
  `src/tests.rs`.
- Connected command help describes the standalone CLI flow and the Git repository root
  default for gate and submission: `tests/no_desktop_handoff.rs`.
- A gate that cannot run exits 2 through the command dispatcher. See
  `gate_runtime_error_exits_two` in `tests/connected.rs`.
- A release binary never prints `+unpinned`, and `engine info --json` reports the digest in
  `/engine.lock`: `/tools/scripts/verify-engine-pin.mjs`, tested by `/tools/scripts/engine-pin.test.mjs`.
  `/.github/workflows/release.yml` runs it on every release target.

## Testing

From `/apps/desktop/src-tauri`, with the stand-in built and the environment from
`../../AGENTS.md`:

```bash
cargo test --locked -p sitecmd-cli
cargo clippy --locked --manifest-path crates/cli/Cargo.toml --all-targets -- -D warnings
```

The integration tests find the binary through `CARGO_BIN_EXE_sitecmd_cli` or
`NEXTEST_BIN_EXE_sitecmd_cli`. From the repository root, `node tools/scripts/cli-smoke.mjs
--standin` smoke-tests a built debug binary.

## Boundaries

- Depends on `sitecmd-runtime` (`../runtime/Cargo.toml`) for every command.
- README.md, `/tools/scripts/sitecmd.mjs`, the installers, and the Actions in `/.github/actions/`
  call this binary. `/.github/workflows/release.yml` builds and packages it as `sitecmd`.
- `sitecmd gate`, `sitecmd connect`, and `sitecmd connected --submit` build snapshots in memory.
  Connected commands can read the export from `SITECMD_CONNECTION`, a variable named by
  `--connection-env`, or a file named by `--connection-export`. Credential flags validate
  variable names and refuse inline connection JSON without echoing the supplied input.
- `/packaging/npm/cli/bin/sitecmd.js` launches the binary from the platform npm package.

## Guide triggers

- `Cargo.toml`
- `src/main.rs`
- `src/audit_dispatch.rs`
- `src/*_dispatch.rs`
- `src/help.rs`
- `src/validators.rs`
