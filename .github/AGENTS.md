# CI, Actions, and release scripts

GitHub configuration for this repository: the required `CI` workflow, the public composite
Actions that install the CLI and run the merge gate, the Bash steps of the release workflow, and
the settings contracts that tooling checks against the live repository.

## Code map

- `workflows/ci.yml`: the `CI` workflow. Its final `CI` job is the one required check; it passes
  only when every other job passed or was allowed to skip.
- `workflows/cache.yml`: warms the Rust and pnpm caches, including those used by the engine pin
  check, on `main` when dependency lockfiles or toolchains change. The Linux engine pin caches
  match the musl targets and prefixes in `workflows/module-pin.yml`.
- `workflows/module-pin.yml`: builds the CLI with the public engine module, verifies its embedded
  pin, and reports the module load time on all four runner platforms. On macOS it also signs
  the Apple silicon CLI ad hoc with hardened runtime, checks the signed entitlement, and runs
  the engine smoke. On x86_64 Linux it also runs nextest's `release-real` profile, the Rust
  tests that release preflight runs with the pinned module. A new revision cancels its pull
  request's superseded builds.
- `workflows/manual.yml`: an on-demand Rust coverage report.
- `workflows/weekly-advisories.yml`: the weekly dependency advisory audit.
- `workflows/release.yml`: verifies signed release tags, builds and signs the CLI in separate jobs, checks the
  embedded engine pin, and publishes the verified payload.
- `actions/setup-sitecmd/`: installs an exact CLI release after verifying its updater-key
  signature (`actions/setup-sitecmd/install.sh`, `actions/setup-sitecmd/updater-public-key.pub`).
- `actions/sitecmd-gate/`: fails a pull request on code findings that are new against the
  connected baseline, by running `sitecmd gate`. Its `fail-on` input sets the severity that
  fails, `high` by default; there is no score threshold. Its `strict` input accepts only `true`,
  `false`, or an empty value, tested in `/tools/scripts/actions-inputs.test.mjs`.
- `scripts/release/`: the build, signing, and verification steps the release workflow calls.
- `scripts/install-minisign.sh`, `scripts/report-advisory-failure.sh`: CI helpers.
- `updater-signer/` and `updater-verifier/`: the pinned updater signer package and the secretless
  verifier crate used in releases.
- `ci-inventory.json`: which job and stage runs each check.
- `repository-protection.json` and `repository-labels.json`: the ruleset, release environment, squash
  commit, and label contracts. Squash commits carry the pull request body, so its override lines reach
  the merge queue's checks.
- `allowed-signers`: the public mirror of the release tag signer list. The tag gate ignores entries
  with `valid-before`, because a retired key's holder can choose the date in a tag:
  `/tools/scripts/release-tag-gate.test.mjs`.
- `CODEOWNERS`, `dependabot.yml`, `actionlint.yaml`, `ISSUE_TEMPLATE/`,
  `pull_request_template.md`, `security-contact-key.asc`: ownership, Action updates, lint
  settings, issue forms, the pull request template, and the security contact key.

## Entry points

- `workflows/ci.yml` runs on `pull_request`, `merge_group`, and `workflow_dispatch`. The static,
  workflow lint, dependency path, and CodeQL jobs run on every event, and the dependency advisory
  job runs when dependencies change or on manual dispatch. The PR title and public tree jobs
  run only on pull requests. The CLI builds and smoke tests, guardrail tests, Rust tests and
  Clippy, doctests, and the 1.95 MSRV check run only in the merge queue and on manual dispatch.
  Analyzing Rust runs dependencies' build scripts, so the CodeQL job has a read-only token and a
  separate job uploads its results.
- `workflows/module-pin.yml` runs on same-repository pull requests and pushes to `main` that
  change `/engine.lock`, the engine host, the macOS signing script, the entitlements plist,
  the entitlement checker, or the workflow itself. It is a non-required check.
- `workflows/release.yml` runs on pushes of signed version tags from the protected default branch.
  See `/docs/operations/releasing.md` for environment setup, approval, and recovery.
- Users call the Actions from their own workflows with
  `uses: brambleworks/SiteCMD-Local/.github/actions/<name>@<full-release-commit-sha>`.
  Each Action's README shows the usage.

## How it works

Rust jobs build the stand-in with `node tools/scripts/build-standin.mjs` and set
`SITECMD_ENGINE_WASM` and `SITECMD_ENGINE_UNPINNED`, so CI never needs the engine module. The
Linux CLI smoke jobs and public engine pin workflow build the shipped musl targets before release.
Both merge-queue Linux CLI jobs run the audit smoke in digest-pinned Alpine without network
access. The Linux cache warmer builds the same x86_64 musl debug target as the merge queue.
The Rust test job also compiles the runtime with `test-support` for downstream crates. The public tree
job runs only for pull requests in brambleworks/SiteCMD-Local and uses the base commit's copy of the
history guard to check the pull request's commits. The gate Action installs the
CLI with `actions/setup-sitecmd/install.sh` and passes `SITECMD_CONNECTION` and the CI token
to `sitecmd gate` as environment variables.
Both composite Actions use `scripts/install-minisign.sh` when the verifier is missing. The script
checks the pinned upstream archive's SHA-256 before extracting the verifier for the runner. Its
download uses the same timeout and retry limits as the CLI installers.
When the version input is omitted, the installer uses the version in the CLI crate's manifest.
The gate builds its scan candidate in memory.

Release preflight and platform builds fetch the module pinned by `/engine.lock` with
`/tools/scripts/fetch-engine.mjs`. Platform builds install no npm package, so no dev tool runs
where the shipped binary is compiled. Preflight runs nextest's `release-real` profile with the pinned module,
excluding `standin_` tests. It then runs the full workspace with the stand-in and the `ci`
profile. The Linux legs install `musl-tools` and build static musl binaries on their native
Ubuntu runners. The build checks `--version` without signing credentials. The separate platform
signing job verifies the artifact digest and signs and packages the binaries without
executing them. One workflow concurrency group serializes releases across all tags. The tag
verification environment runs without review, and the four signing and publishing environments
require approval. Downstream release artifacts are retained for seven days. Each platform verifier
checks the signed archive and embedded pin before publication. The Linux verifier checks the ELF
headers for dynamic linking and smoke tests `--version`, `engine info`, and a fixture audit in
digest-pinned Alpine without network access. It parses the audit JSON and checks for an issues
array. The Windows verifier matches the embedded Authenticode signer's subject and durable Azure
profile EKU to the probe.
[Azure certificate profile EKU](https://learn.microsoft.com/en-us/azure/artifact-signing/concept-certificate-management#certificate-profile-eku)

The macOS signer checks out `scripts/release/macos-entitlements.plist` beside
`scripts/release/sign-cli.sh` from the reviewed source commit. The plist grants one hardened
runtime exception, unsigned executable memory, for the whole process. The engine's native code
needs it. The macOS verifier and engine pin smoke call
`scripts/release/check-macos-entitlements.sh` with their expected architectures before executing
the CLI. Release verification then loads the engine on the universal binary and the thinned Intel
slice.

The checkout-free publisher creates R2 objects conditionally. On an AWS CLI `PreconditionFailed`
or `412` error it downloads the existing object and verifies its digest. It advances the release
manifest with GitHub OIDC, unless clients already get a newer version, and creates the GitHub Release. On retry it verifies the digest of
each existing GitHub checksum asset and attaches missing assets. The `publish-npm` job uses
npm trusted publishing and skips an existing version only when its registry integrity matches
the local pack.

## Invariants

- Every third-party action is pinned to a commit SHA with an exact version comment (vX.Y.Z), and Rust is
  installed with rustup: `/tools/scripts/lib/ci-step-pins.mjs`.
- The `install-action` step runs with `fallback: none`, so it installs only tools it has a checksum for.
  The release builds `cargo-license` from crates.io instead: `/tools/scripts/lib/ci-step-pins.mjs`.
- Runner labels are literal and versioned, never `-latest`: `/tools/scripts/lib/guardrail-workflow-pins.mjs`.
- Linux release targets use musl and the Alpine smoke image pins its tag and SHA-256 digest.
  CI passes the x86_64 musl binary to the smoke script and runs the arm64 musl binary with
  `--version`: `/tools/scripts/lib/guardrail-engine-pin-workflow-rules.mjs`.
- Every CI check in `ci-inventory.json` names a real job, once:
  `/tools/scripts/lib/ci-inventory-rules.mjs`.
- Workflows and Actions use plain YAML, never `continue-on-error`, and only listed jobs may hold write
  access: `/tools/scripts/lib/guardrail-workflow-layout-rules.mjs`.
- The secret scan reads what a merge commit adds: the Gitleaks step in `workflows/ci.yml` passes `-m`.
- Workflow permissions, triggers, and step rules: `/tools/scripts/lib/guardrail-workflow-rules.mjs`
  and `/tools/scripts/lib/guardrail-ci-workflow-rules.mjs`; syntax: `pnpm workflows:check`;
  security audit: the zizmor step in the workflow lint job.
- The gate Action's `ci-token` description names everything the token can do:
  `/tools/scripts/lib/guardrail-ci-credential-disclosure-rules.mjs`.
- No stored npm token or static release publishing key appears anywhere here; publishing uses
  OIDC: `/tools/scripts/lib/guardrail-release-rules.mjs`.
- Windows release verification requires trusted embedded Authenticode and matches the signer
  subject and Public Trust profile EKU before execution:
  `/tools/scripts/lib/guardrail-release-pipeline-rules.mjs`.
- The macOS signer puts its temporary keychain on the user search list before `codesign`, which
  finds a signing identity only there: `/tools/scripts/release-workflow-scripts.test.mjs`.
- The engine pin workflow runs the `release-real` Rust tests with the pinned module on x86_64
  Linux, so a test that passes only with the stand-in fails on its pull request:
  `/tools/scripts/lib/guardrail-engine-pin-workflow-rules.mjs`.
- The macOS signer uses the same entitlement plist as the engine pin smoke:
  `/tools/scripts/lib/guardrail-macos-signing-rules.mjs` and
  `/tools/scripts/lib/guardrail-engine-pin-workflow-rules.mjs`.
- Every expected macOS slice carries exactly the unsigned executable memory entitlement:
  `/tools/scripts/release-macos-entitlements.test.mjs`.
- The release preflight test steps use the pinned-module filter and the full stand-in replay:
  `/tools/scripts/lib/guardrail-nextest-profile-rules.mjs`.
- `CODEOWNERS` covers release, dependency, network, and privacy boundaries, including the engine
  lock, cargo-deny policy, and Rust toolchain pin:
  `/tools/scripts/lib/guardrail-codeowners-rules.mjs`.
- The release build job installs no npm package:
  `/tools/scripts/lib/guardrail-release-pipeline-rules.mjs`.
- The installers bound stalled downloads and pass `pnpm installer:check`.
- The live protection and labels match the contracts: `pnpm protection:check:live` and
  `pnpm labels:check:live`, which a maintainer runs by hand; CI runs only the offline
  `pnpm protection:check` and `pnpm labels:check`.

## Testing

From the repository root:

```bash
pnpm workflows:check
pnpm guardrails:repo
pnpm installer:check
pnpm exec vitest run tools/scripts/actions-inputs.test.mjs tools/scripts/release-payload-scripts.test.mjs
pnpm exec vitest run tools/scripts/release-workflow-scripts.test.mjs
```

`pnpm workflows:check` needs actionlint; see `/README.md` for the pinned version.

## Boundaries

- The Actions install releases from releases.sitecmd.com, signed with the updater key in
  `actions/setup-sitecmd/updater-public-key.pub`, the same key `/install.sh` uses.
- The gate Action calls the connected service through `sitecmd gate`, using the site ID,
  fingerprint key, and key version in the connection export. The person adds the export
  and CI token as repository secrets during `sitecmd connect`.
- The release workflow calls `scripts/release/` and publishes
  `/packaging/npm/` through npm trusted publishing.
- `/tools/scripts/` holds every script these workflows run.

## Guide triggers

- `workflows/*.yml`
- `actions/*/action.yml`
- `actions/setup-sitecmd/install.sh`
- `scripts/release/*.sh`
- `scripts/release/*.ps1`
- `scripts/release/*.plist`
- `ci-inventory.json`
- `repository-protection.json`
- `CODEOWNERS`
- `repository-labels.json`
- `allowed-signers`
- `dependabot.yml`
