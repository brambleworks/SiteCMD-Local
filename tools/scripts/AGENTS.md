# Repository tooling

Node scripts that keep this public repository honest: the static guardrails, the publication and
public-tree checks, engine module tooling, local verification, release preparation, and their
vitest suites. Maintainers and CI run them; nothing here ships in the CLI.

## Code map

- `check-repo-guardrails.mjs`: the guardrail runner behind `pnpm guardrails:repo`. It collects
  every failure from the rule modules and exits non-zero.
- `lib/guardrail-*.mjs`: the rule modules, one family each. `lib/guardrail-script-budgets.mjs`
  holds line budgets for these scripts. `lib/guardrail-sitecmd-artifact-rules.mjs` pins CLI artifact
  I/O to the shared helpers. `lib/guardrail-text-utils.mjs` and
  `lib/guardrail-workflow-yaml.mjs` hold shared parsers. They read workflows by their text, so
  `lib/guardrail-workflow-layout-rules.mjs` keeps every workflow to plain YAML and lists the jobs
  that may hold write access.
- `*.test.mjs`: vitest suites. `repo-guardrail-*.test.mjs` plant regressions to prove each rule
  fails; `guardrail-test-support.mjs` holds their shared fixture helpers.
- `release-workflow-*.test.mjs` and `cli-release-*.test.mjs`: release workflow wiring, engine
  provisioning, runner compatibility, and verification.
- `audit/`: standalone checks CI runs directly, such as `audit/check-agents-md.mjs`,
  `audit/forbid-adhoc-rust-patterns.sh`, `audit/check-rust-toolchain.mjs`, and
  `audit/check-rust-dependency-policy.mjs`.
- `check-publication-hygiene.mjs` with `lib/publication-hygiene-rules.mjs` and
  `lib/publication-root-files.mjs`: what the public snapshot may contain. Every file is searched for a
  person's home folder, and links, submodules, and unlisted root folders are refused.
- `check-publication-history.mjs` with `lib/publication-history-rules.mjs`: before a push to a
  public remote (`--pre-push`) and on pull requests (`--pull-request`), refuses engine paths and
  engine crate names in the outgoing commits. In its other modes (`--all`, the default;
  `--candidate-main`; or one ref), it checks the paths in history and scans the reachable commits
  with Gitleaks, merge commits included. `run-public-tree-check.mjs`
  runs the base commit's copy of it in CI. `published-engine-moves.json` lists files approved to
  match a blob that once lived in the engine.
- `prepare-public-history.mjs`: the backup-first helper for the public history rewrite.
- `fetch-engine.mjs`, `verify-engine-pin.mjs`, `build-standin.mjs`, `lib/build-wasm-artifact.mjs`,
  `lib/wasm-build-settings.mjs`: fetch and pin the engine module, verify a binary's embedded pin,
  and build the stand-in module with a small item count per report page for test coverage.
- `verify-push.mjs` and `verify-push-lib.mjs`: optional local verification in tiers.
- `sitecmd.mjs`: the checkout wrapper behind `pnpm sitecmd`. It builds the CLI from the workspace
  folder and runs it in the caller's, because Cargo obeys the config of the folder it starts in. `cli-smoke.mjs`: the CLI smoke test.
- `release.mjs`, `tag-release.mjs`, `check-release-bump.mjs`, `check-changelog-notes.mjs`,
  `lib/version-files.mjs`: release preparation, signed tags, and changelog notes.
- `check-commit-message.mjs`, `check-budget-ratchet.mjs`, `pr-title.mjs`: commit message, budget
  ratchet, and pull request title checks. `lib/change-message.mjs` exports the shared
  commit-message and override reader for Git checks, including consumers of this repository as a submodule.
- `check-workflows.mjs`, `check-repository-labels.mjs`, `check-repository-protection.mjs`: workflow
  syntax and the repository settings contracts in `/.github/`, including live release environment checks.
- `generate-third-party-artifacts.mjs` with `lib/license-files.mjs`, `audit-regex.mjs`, `audit-rust-deps.mjs`,
  `check-knip-export-budget.mjs`: legal artifacts, regex safety, Rust advisories for every lockfile,
  and the knip export budget. An accepted advisory goes in `audit-rust-deps.mjs`, never in an audit.toml.
- `testdata/`: fixtures, including the `testdata/deny-wasi/` crates the WASI ban must reject.

## Entry points

The root `/package.json` scripts: `guardrails:repo`, `guardrails:repo:test`,
`guardrails:publication`, `guardrails:publication:history`, `engine:fetch`, `verify:push`,
`release`, `release:tag`, `sitecmd`, `legal:check`, `audit:regex`, `audit:deps`, `workflows:check`,
`labels:check`, `protection:check`, and `publication:prepare`. Lefthook (`/lefthook.yml`) runs
`check-commit-message.mjs` and `check-budget-ratchet.mjs`. Before a push, `/.lefthook/rc.sh` runs the
history check, before Lefthook starts, so that Lefthook can't skip it.

## How it works

Each rule module exports `<name>Failures(...)` that returns failure strings, and the runner
concatenates them. Rules read the tree through an I/O view, so tests can run them against an
overlaid fixture tree. The public tree check reads the guard from the pull request's base commit,
so a pull request cannot weaken the guard that judges it.

## Invariants

- A rule lands with a test that fails on a planted regression, in a `repo-guardrail-*.test.mjs`
  or `guardrail-*.test.mjs` suite, which `pnpm guardrails:repo:test` runs (convention, not
  checked).
- Release preflight uses the `release-real` filter and a full stand-in replay. Rust tests that
  reference stand-in fixture identifiers or call `standin_` helpers use that test-name prefix:
  `lib/guardrail-nextest-profile-rules.mjs` and `lib/guardrail-standin-test-rules.mjs`.
- These scripts stay within their line budgets: `lib/guardrail-script-budgets.mjs`. Budgets only
  go down; a raise needs a `[budget-raised: <reason> (#123)]` line in the commit message, naming
  a tracked issue or pull request (`check-budget-ratchet.mjs`).
- ESLint covers every `.mjs` script here with js.configs.recommended and Node globals:
  `check-repo-guardrails.mjs` checks `/eslint.config.js`.
- `lib/guardrail-code-scan-host-boundary.mjs` rejects `fs::read`, `fs::read_to_string`, their direct and grouped imports,
  and `File::open` in init, fix-template metadata readers, and Code Scan host readers. Rust tests cover
  reader behavior and scoped SQLite inspection. See `/apps/desktop/src-tauri/src/core/AGENTS.md`.
- `lib/guardrail-public-face-rules.mjs` checks site wording in docs and npm package copy.
- The public tree guard's files must exist together in the base and head commits:
  `run-public-tree-check.mjs`.
- `AGENTS.md` files cite only existing paths and pnpm scripts: `audit/check-agents-md.mjs`.
  Its guide trigger check skips a workflow or Action file that changes only the pinned commit and
  version of the actions it uses, because Dependabot can't update a guide.

## Testing

From the repository root on the Node version in `/.nvmrc`:

```bash
pnpm guardrails:repo:test
pnpm exec vitest run tools/scripts/<name>.test.mjs
pnpm guardrails:repo
pnpm guardrails:publication
```

Some suites need `cargo`, `git` history, or `minisign`. CI installs the pinned minisign with
`/.github/scripts/install-minisign.sh`. The Windows signer fixture requires PowerShell in CI.
Local runs skip that fixture when PowerShell is unavailable. `pnpm guardrails:publication:history`
needs the Gitleaks CLI.

Use the individual rule for planted mutations and keep full-runner cases for integration coverage.
Give subprocess-heavy tests a scoped timeout with a one-line reason. The CLI notarization suite
builds its unsigned input once and stages a separate copy for each signing case.

## Boundaries

- These checks read the whole tree: the Rust workspace, `/docs/`, `/.github/`, `/packaging/npm/`,
  and the root files.
- `fetch-engine.mjs` downloads the module that `/engine.lock` pins from releases.sitecmd.com, with
  a GitHub release fallback, and verifies its SHA-256. A digest mismatch preserves any cached
  module that matches the lock and reports any cache check error as secondary. The `--bump`
  command also verifies the download's signature.
- CI runs these scripts from `/.github/workflows/ci.yml`; `/.github/ci-inventory.json` records which
  job runs each check.
- `/.github/workflows/release.yml` runs the repository guardrails in preflight and runs
  `verify-engine-pin.mjs` on the extracted CLI binaries before publication.

## Guide triggers

- `check-repo-guardrails.mjs`
- `lib/guardrail-script-budgets.mjs`
- `check-publication-hygiene.mjs`
- `check-publication-history.mjs`
- `run-public-tree-check.mjs`
- `lib/publication-*.mjs`
- `verify-push.mjs`
- `fetch-engine.mjs`
- `build-standin.mjs`
- `audit/check-agents-md.mjs`
- `lib/guardrail-agent-guidance-rules.mjs`
- `../../package.json`
- `../../lefthook.yml`
