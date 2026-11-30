# Contributing to SiteCMD

## Current contribution policy

Issues and discussion are welcome. Unsolicited code contributions are not accepted yet, and pull requests are limited to invited collaborators while the public maintenance process is established.

Before opening an issue, search for an existing report and include the smallest reproducible example you can share safely. Do not include source code, credentials, private URLs, scan findings, or customer data that you are not authorized to publish.

Report security vulnerabilities privately according to [SECURITY.md](SECURITY.md), not in a public issue.

## What lives here, and what does not

This repository is the part of SiteCMD that runs on a user's machine and touches their files and network: the CLI, and the host that runs SiteCMD's engine module. That's the part the privacy claims are about, so it's the part that's open. The checks are compiled into the module from SiteCMD's private source, so changes to checks aren't accepted here. A report against a check is still the most useful issue you can file: use the [False positive](https://github.com/brambleworks/SiteCMD-Local/issues/new?template=false_positive.yml) form so it carries the check id, scan type, and sanitized evidence.

Two things are deliberately elsewhere and are not accepted here:

- **The maintained intelligence catalog.** Fix-guide content is separately licensed commercial content and is authored privately, not in this one.
- **Connected-service internals.** The hosted scanner, the connected API, and the delivery workers run on SiteCMD infrastructure, and their code is private. Their implementation specifications are public in `docs/engineering/connected-service/` so the wire contract a client speaks can be reviewed; the service code that fulfills them is not accepted here. The payload builder that decides what a connected client sends belongs on this side of the line on purpose, so what leaves the machine stays reviewable.

## Repo layout

The root contains CI, shared tooling, and repository documentation.

```txt
apps/
  desktop/src-tauri/ Rust workspace for the CLI
.github/actions/
  setup-sitecmd/      GitHub Action: verify and install an exact CLI release
  sitecmd-gate/       GitHub Action: fail a PR on findings new against the
                      connected baseline
docs/                 Current engineering, product, QA, and operations docs
packaging/npm/        The @sitecmd/cli npm package and its per-platform binaries
tools/                Repository tooling and guardrail scripts
install.sh            The installer sitecmd.com/install.sh serves
```

The marketing and documentation site, the public scanner page, and the delivery workers live outside this repository.

## Local setup

Start with [the engine boundary](docs/engineering/engine-boundary.md), which follows one audit from the file walk through the engine module's answers to the report.

### Prerequisites

Toolchain versions are pinned in files rather than repeated here. External
utilities link to their installation instructions:

- Rust, on the toolchain `apps/desktop/src-tauri/rust-toolchain.toml` pins.
  rustup applies it automatically to any cargo work under that directory;
  local dev, `verify:push`, and the release build all read the same pin.
- Rust 1.95.0, installed with `rustup toolchain install 1.95.0`, for the MSRV
  checks mirrored by `verify:push` and CI.
- Node.js, on the version `.nvmrc` pins. CI workflows read the same file via
  `node-version-file`.
- pnpm, on the version the `packageManager` field in `package.json` pins
  (`corepack enable` makes that automatic).
- The [Gitleaks CLI](https://github.com/gitleaks/gitleaks#installing), required
  for local verification and publication-history secret scans.
- [cargo-audit](https://github.com/rustsec/rustsec/tree/master/cargo-audit),
  [cargo-deny](https://embarkstudios.github.io/cargo-deny/cli/index.html), and
  [cargo-nextest](https://nexte.st/docs/installation/pre-built-binaries/),
  required by the dependency and Rust test tiers in `verify:push`.
- [actionlint](https://github.com/rhysd/actionlint), installed with
  `go install github.com/rhysd/actionlint/cmd/actionlint@v1.7.12`, for the
  workflow syntax tier in `verify:push`.

### Install and run

From the repository root:

- `pnpm install` - install workspace dependencies and hooks.

`pnpm sitecmd -- <arguments>` runs the shipped Rust CLI from this checkout, with
the pinned toolchain and the caller's working directory. For example:

```bash
pnpm sitecmd -- --version
pnpm sitecmd -- scan --url https://example.com
pnpm sitecmd -- audit . --format json
```

## Quality gates

- `pnpm test` - repository guardrail tests.
- `pnpm lint` - ESLint across the workspace.
- `pnpm format:check` - repository formatting.
- `pnpm guardrails:repo` - architecture, publication, and repository policy checks.
- `pnpm verify:push` - optional local verification. Run after committing to check commit and Rust toolchain policy.
- Lefthook runs the relevant subset on `pre-commit` and checks history sent to public remotes on `pre-push`.

The Rust tests embed the stand-in engine module. Build it from the repository root, then run the Rust checks from the native workspace so rustup selects its pinned toolchain:

```bash
fnm exec --using="$(cat .nvmrc)" node tools/scripts/build-standin.mjs
cd apps/desktop/src-tauri
export SITECMD_ENGINE_WASM="$PWD/target/standin/sitecmd_engine_standin.wasm"
export SITECMD_ENGINE_UNPINNED=1
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

## Branch + commit conventions

- Invited collaborators work from short-lived branches using `feature/`,
  `bugfix/`, `hotfix/`, `release/`, or `docs/` plus a short kebab-case name.
- Commit subjects use a capitalized imperative verb and a specific object, such
  as `Add verified site baselines` or `Update GitHub Actions dependencies`.
  Keep them to 10 words and 60 characters, with no type prefix, scope, ticket
  prefix, or ending punctuation. Bodies are optional and reserved for short,
  non-obvious reasoning rather than file lists or test output.
- Open a pull request against `main` in `brambleworks/SiteCMD-Local`. GitHub runs the required checks on the pull request. Approved pull requests merge by squash.

## What CI checks

- Repository tooling: ESLint, Vitest, and Knip.
- Rust: cargo fmt, clippy `-D warnings`, cargo test. Coverage snapshots are available on demand.
- Repository guardrails: `pnpm guardrails:repo`, which is where most conventions in this file are actually enforced.
- Releases: `.github/workflows/release.yml` publishes signed CLI archives to releases.sitecmd.com, GitHub Releases, and npm; see [Releasing the CLI](docs/operations/releasing.md).
- This repository's CI does not run Code Scan on its own source. The merge queue smoke tests run `sitecmd audit` on a small fixture with the stand-in engine module.

## Architecture rules (the ones that bite if forgotten)

- All HTTP goes through the shared clients in `apps/desktop/src-tauri/src/http_client.rs`, never `reqwest::Client::new()`. `tools/scripts/audit/forbid-adhoc-rust-patterns.sh` enforces this in `src/cli` and `src/core`.
- DB access through `db.execute(move |conn| ...)`. Never hold a Mutex across `.await`.
- The complete local workbench has no feature gate. Subscription tiers remain
  visible for connected-service and catalog entitlement, which the service
  enforces server-side.

## Where to find more

- `AGENTS.md` (root) - repository guidance, with an index of every area guide. Each `CLAUDE.md` contains only `@AGENTS.md`, which imports the guide beside it.
- `docs/README.md` - maintained engineering, product, QA, and operations documentation.

See [GOVERNANCE.md](GOVERNANCE.md) for decision-making and maintainer responsibilities.
