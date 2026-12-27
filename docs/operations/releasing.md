# Releasing the CLI

Prepare the CLI release through a protected pull request, then push a signed
tag on the merged commit to start the public repository's
[`release.yml`](../../.github/workflows/release.yml).

## One-time release trust setup

The workflow uses five GitHub environments. For the full tag-signing setup, the local proof steps, and
troubleshooting, follow
[release-tag-signing.md](../engineering/release-tag-signing.md); the summary
below is the short version.

Create a release-only SSH signing key outside the repository and commit only its
public key. Append, never overwrite: `>` silently drops whichever key is already
trusted, and every tag that key signed stops verifying.

```bash
ssh-keygen -t ed25519 -f ~/.ssh/sitecmd_release_signing
git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/sitecmd_release_signing.pub
printf '%s %s\n' "$(git config user.email)" \
  "$(cat ~/.ssh/sitecmd_release_signing.pub)" >> .github/allowed-signers
```

The principal in `.github/allowed-signers` must match the tagger email. Protect
and back up the private key separately. A release tag signed by any other key is
rejected.

### Publishing the trust list to CI

CI does not use `.github/allowed-signers` as its trust authority. The file is
the public review mirror; the tag gate normalizes it, requires it to match the
protected environment variable, and verifies the tag with the protected copy.

The reason is that the tag gate authenticates a commit, and it used to read the
signer list out of that commit's own checkout. Anyone able to land a commit on
`main` could append a key, sign a tag with it, and pass verification, which
made the gate prove only that a tag agreed with itself. A variable scoped to a
deployment environment is not editable by a commit, and a workflow edited to
drop the `environment:` line loses the value and fails closed. A workflow edited
to drop the whole check does not, because GitHub runs the file from the tagged
commit. The `restrict-release-tag-creation` ruleset covers that case: only an
organization owner can create a `v*` tag.

One-time setup, and again after any key rotation:

1. Create a `release-tag-trust` environment on the repository. It holds this one
   variable and no secrets, so it grants nothing beyond the signer list.
2. Publish the file's contents into it:

```bash
gh variable set RELEASE_ALLOWED_SIGNERS \
  --env release-tag-trust -R brambleworks/SiteCMD-Local \
  --body "$(cat .github/allowed-signers)"
```

Skipping this fails the tag gate with `RELEASE_ALLOWED_SIGNERS is not set` or a
trust-list mismatch before any billable build work starts.

### Rotating the signing key

Replacing the key is the same append, plus one edit: bound the outgoing key with
`valid-before` instead of deleting its line.

```txt
admin@brambleworks.com valid-before="YYYYMMDD" ssh-ed25519 AAAA...outgoing...
admin@brambleworks.com ssh-ed25519 AAAA...current...
```

Git checks `valid-before` against the signature's own timestamp, not the clock,
so the retired key keeps verifying the tags it already signed. Use the rotation
date; tags predate it, the new key does not. Whoever holds the key chooses that
timestamp, so the tag gate ignores every entry with `valid-before`. If the key was
exposed, delete its line instead.

If the outgoing public key is no longer on disk, recover it from a tag it
signed. The SSHSIG blob carries the signer's public key:

```bash
git cat-file tag vX.Y.Z | awk '/BEGIN SSH SIGNATURE/,/END SSH SIGNATURE/' |
  grep -v -- '-----' | base64 -d |
  python3 -c 'import sys,struct,base64
b=sys.stdin.buffer.read(); o=10
n=struct.unpack(">I",b[o:o+4])[0]; k=b[o+4:o+4+n]
t=struct.unpack(">I",k[0:4])[0]
print(k[4:4+t].decode(), base64.b64encode(k).decode())'
```

Confirm the result before trusting it: every signed tag must verify, and a
signature made now must still verify.

```bash
for t in $(git tag --list 'v*'); do
  git cat-file tag "$t" 2>/dev/null | grep -q 'BEGIN SSH SIGNATURE' &&
    { git verify-tag "$t" >/dev/null 2>&1 && echo "$t OK" || echo "$t FAIL"; }
done
```

Disable administrator bypass and allow only tags matching `v*` in all five
release environments. Require the maintainer's approval in the four environments
that protect signing or publication. The `release-tag-trust` environment has
no required reviewers and holds only the `RELEASE_ALLOWED_SIGNERS` variable.
Keep that variable protected from workflow-authenticated writes. Run
`pnpm protection:check:live` to verify the environment settings.

| Environment               | Values                                                                                                          |
| ------------------------- | --------------------------------------------------------------------------------------------------------------- |
| `release-tag-trust`       | `RELEASE_ALLOWED_SIGNERS`, matching `.github/allowed-signers`                                                   |
| `release-signing`         | Eight Apple secrets, three Azure secrets, and three Azure variables                                             |
| `release-updater-signing` | `TAURI_SIGNING_PRIVATE_KEY` and its optional password                                                           |
| `release-publish`         | `R2_ACCOUNT_ID`, `R2_ACCESS_KEY_ID`, and `R2_SECRET_ACCESS_KEY`. The releases worker uses the job's OIDC token. |
| `npm-publish`             | The `publish-npm` job uses its OIDC token ([npm credential](#npm-credential)).                                  |

The owner keeps only the secrets and variables listed in the
[macOS signing runbook](../engineering/macos-code-signing.md) and
[Windows signing runbook](../engineering/windows-code-signing.md) in
`release-signing` and removes leftover entries. Move the listed secrets out
of repository scope after the environments work. Duplicate repository secrets
defeat the intended boundary.

While there is one maintainer, leave "prevent self-review" disabled on the
environments that require approval so that maintainer can approve the release.
Add a second reviewer and enable non-author review when a second qualified
maintainer exists.

Confirm the environment protections, signing credentials, and npm trusted
publishers before pushing the first release tag. Treat every `v*` tag,
including prerelease versions, as a production publish.

## Verify release readiness

Confirm that `pnpm engine:fetch` can download the module pinned by `engine.lock`
without credentials. For the first CLI release after the split, follow
[Bump the pinned engine](#bump-the-pinned-engine) once the module is public.
After bumping the pin, run the `release-real` workspace profile locally with the
fetched module and `cargo-nextest` installed. This matches preflight's first
pass, which runs the embedded module's host and ABI checks and excludes
`standin_` tests that require synthetic module responses.

```bash
pnpm engine:fetch
(
  unset SITECMD_ENGINE_WASM SITECMD_ENGINE_UNPINNED
  cd apps/desktop/src-tauri
  cargo nextest run --locked --no-fail-fast --workspace --profile release-real
)
```

To reproduce preflight's second pass, build the stand-in from the repository
root and run the full workspace with the `ci` profile. The required public
`CI` workflow also runs the full stand-in suite.

```bash
node tools/scripts/build-standin.mjs
(
  cd apps/desktop/src-tauri
  export SITECMD_ENGINE_WASM="$PWD/target/standin/sitecmd_engine_standin.wasm"
  export SITECMD_ENGINE_UNPINNED=1
  cargo nextest run --locked --no-fail-fast --workspace --profile ci
)
```

Run `pnpm verify:push` on the release commit and merge through the queue with
the required `CI` check.

## Cut a release

```bash
git switch -c release/vX-y-z
pnpm release <patch|minor|major|X.Y.Z>
git diff --check
git add CHANGELOG.md apps/desktop/src-tauri/crates/cli/Cargo.toml \
  apps/desktop/src-tauri/crates/runtime/Cargo.toml \
  apps/desktop/src-tauri/Cargo.lock
git commit -S -m "Prepare vX.Y.Z"
# Push the branch, open a pull request, and queue it for squash merge.
git switch main
git pull --ff-only origin main
pnpm release:tag
git tag --verify vX.Y.Z
# This explicit tag push starts the production release workflow.
git push origin vX.Y.Z
```

`pnpm release` (`tools/scripts/release.mjs`):

- Requires a clean working tree on a `release/*` branch and refuses `main`.
- Bumps every release version carrier: the runtime and CLI Cargo manifests
  and the Cargo lockfile.
- Freezes the `Unreleased` changelog entries into `## [X.Y.Z] - YYYY-MM-DD`
  and leaves a new empty `Unreleased` section for the next release.
- Stops with an unstaged, reviewable version-and-changelog diff. It never
  commits, tags, or pushes. Commit that diff on the release branch and merge it
  through the protected pull-request path.

Flags: `--dry-run` (preview, writes nothing) and `--force-patch "<reason>"`
(override the patch veto below). There is no main-branch or direct-commit
override. `patch`/`minor`/`major` bump the current version; or pass an exact
`X.Y.Z` (prerelease suffixes like `1.2.0-rc.1` are allowed).

`pnpm release:tag` (`tools/scripts/tag-release.mjs`) is the separate post-merge
step. It requires a clean local `main` whose `HEAD` exactly equals the locally
known `origin/main`, verifies that all version files agree and the versioned
changelog section exists, then creates a signed annotated `vX.Y.Z` tag carrying
those notes. It never commits, fetches, pulls, or pushes. This separation makes
it impossible for the preparation helper to tag the pre-review branch commit.

## Choosing patch vs minor

Ask one question: **would you write a release note about it?**

- **patch** - the app looks and behaves the same, it just works correctly. Bug
  fixes, perf, dependency patches, internal refactors. Every changelog line
  reads "fixed X."
- **minor** - the user sees something new or different, but nothing they relied
  on broke. Any line reads "now does Z" or "Z changed."
- **major** - something they depended on is gone or works incompatibly.

A change to a user-facing number warrants at least a minor release.

`pnpm release patch` runs `tools/scripts/check-release-bump.mjs`, which passes the
range since the last `v*` tag to any configured private release checks for
changes to the module's severity and product contracts.

The check is deliberately one-directional. A release signal proves a release is
_at least_ a minor. A one-line change inside an analyzer can alter every user's
results without triggering a signal. So it is a veto on `patch`, never an
automatic bump picker: it removes the unrecoverable mistake (shipping a behavior
change as a patch, which the never-retag rule means you cannot walk back) and
leaves "is this really only fixes?" to you.

If the veto is genuinely wrong, override it on the record:

```bash
pnpm release patch --force-patch "why this is genuinely only fixes"
```

The reason is validated (placeholders and one-word answers are rejected),
printed with the prepared diff, and must be copied into the release pull
request so the reviewed record explains the classification.

The command requires local SSH signing configuration that matches
`.github/allowed-signers`. The release commit is signed through the ordinary
review workflow, and `pnpm release:tag` stops before pushing if signed-tag
creation fails. Inspect `git status` and the tag list, then verify the tag with
`git tag --verify vX.Y.Z` before the explicit tag push.

Before the first approval of a release run, check that it runs the tag you
pushed. Its commit must be the one that `git rev-parse 'vX.Y.Z^{commit}'` prints.

## Bump the pinned engine

Once the module, licenses, and signatures are published on releases.sitecmd.com,
run these commands from the repository root with `minisign` installed and the
Node version in `.nvmrc` active.

```bash
pnpm engine:fetch -- --bump <version>
pnpm legal:generate
(cd apps/desktop/src-tauri && cargo build --locked --release --manifest-path crates/cli/Cargo.toml)
node tools/scripts/verify-engine-pin.mjs apps/desktop/src-tauri/target/release/sitecmd_cli
```

The bump verifies signatures for the module and its licenses, updates
`engine.lock` and `engine/local-engine.wasm.LICENSES.txt`, and stages the
module locally. Include the lock, license sidecar, and regenerated legal
artifacts in the pin change. On Windows, pass the `sitecmd_cli.exe` path to the
verifier. The release workflow checks the pin and reports the module load time
on every release runner.

## What the signed tag triggers

Pushing a `v*` tag runs `.github/workflows/release.yml`. Releases run one at a
time. GitHub keeps one pending run, so a newer tag cancels a run still waiting
to start. That canceled tag stays unpublished. Cut the next version for those
changes. An active run paused for approval holds the release slot and blocks
later tags until the run finishes. [GitHub Actions concurrency](https://docs.github.com/en/actions/concepts/workflows-and-actions/concurrency)

1. **Tag verification** checks the version format, annotated tag signature,
   trusted signer, and ancestry from the repository default branch. It runs in
   `release-tag-trust` without a reviewer.
2. **Preflight** uses `pnpm engine:fetch` to download and verify the module pinned
   in `engine.lock`. It runs dependency audits, repository guardrails, legal artifact
   checks, Rust tests, clippy, and formatting. It runs the `release-real` test
   profile with the pinned module and the full workspace with the stand-in. When its
   **Updater signer dependency audit** step has passed, approve
   `release-updater-signing` for the updater-key probe and `release-publish` for
   the Worker OIDC probe. Platform builds wait for both probes to pass.
3. **Candidate preparation** verifies the source version and binds the source
   commit, workflow hash, lockfile hashes, engine version and digest, changelog
   notes, and publication date into an immutable manifest.
4. **Platform builds** install no npm package. They fetch the pinned module, build the CLI for macOS
   universal, Linux x86_64, Linux arm64, and Windows x86_64, and run the
   binaries with `--version` on credential-free runners. Both Linux runners
   install `musl-tools` and build statically linked binaries for
   `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`, respectively.
5. **Platform signing** pauses for approval in the `release-signing`
   environment. Check the candidate manifest hash, source commit, and engine
   pin before approval. Fresh runners verify the artifact digest, sign and
   notarize for macOS or sign for Windows, and package the CLI without
   executing it.
6. **Archive signing** pauses for a second `release-updater-signing` approval.
   The job validates and stages the allowlisted payload before passing the
   production key to the isolated signer. It signs each CLI archive
   and one release-wide `SHA256SUMS`. The decoded `SHA256SUMS.minisig` is
   the detached signature read by `minisign -V`.
7. **Secretless verification** checks payload hashes, each archive's own checksum
   file, provenance, archive signatures, CLI versions, platform signatures, and
   the embedded engine pin in every archive. It checks the Apple team and the pin
   for both macOS architectures. The Linux jobs check
   the ELF headers for dynamic linking, then run `--version`, `engine info`,
   and `audit` against a small fixture in a digest-pinned Alpine container.
8. **Publication** pauses for a second `release-publish` approval after every
   verifier passes. A checkout-free job hash-compares existing objects before
   uploading to R2, advances the release manifest with an OIDC token unless
   clients already get a newer version, and
   creates the GitHub Release with
   changelog notes, the engine version and digest, and the signed checksum
   manifest. It attests build provenance and checks every public object and
   the advertised latest version.
9. **npm publication** pauses for `npm-publish` approval. The job publishes the
   verified binaries as platform packages, then publishes `@sitecmd/cli` through
   npm trusted publishing. On retry it skips an existing version only when
   the registry's `dist.integrity` matches the locally packed integrity. A
   mismatch fails the job and identifies the package and version. The job refuses
   an archive that holds a link or anything else that isn't a file or a folder.

Each release artifact used downstream expires seven days after upload. The
approval windows share those deadlines.

- Approve both probes before platform builds need the `release-candidate`
  artifact. Preflight and candidate preparation can finish while the probes wait.
- Approve platform signing while all `built-cli-*` artifacts are available.
- Approve archive signing while `release-candidate` and every
  `unsigned-platform-*` artifact are available.
- Approve publication while `release-candidate` and `signed-release-payload`
  are available.
- Approve npm publication before `signed-release-payload` expires. A later
  approval leaves that version off npm for good. A full rerun can produce
  different bytes, and publication refuses to replace existing immutable
  objects in R2. Cut a new version to publish to npm.

Use the earliest expiration among a job's inputs and leave time for the job
to download them. [GitHub Actions artifact retention](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/remove-workflow-artifacts)

The candidate check now forces the tag, source files, and protected commit to
agree. The version-sync guardrail separately prevents any release version
carrier from drifting.

Signing approval covers the candidate manifest and source commit after platform
builds complete. The signing runner checks the downloaded artifact against the
digest GitHub recorded at upload. Isolating signing credentials limits their
exposure. It does not prove a compromised build produced safe bytes. The
post-publication reproducible-build milestone in the
[repository and release security specification](../engineering/repository-release-security-spec.md)
addresses that remaining source-to-bytes gap.

Cost: the repository is public, and every release job runs on a standard
GitHub-hosted runner, so a release bills no Actions minutes. Re-run failed
jobs while their inputs are still available. Signing runbooks live in
[macos-code-signing.md](../engineering/macos-code-signing.md) and
[windows-code-signing.md](../engineering/windows-code-signing.md); key rotation
in [release-signing-key-rotation.md](../engineering/release-signing-key-rotation.md).

### Public CLI installer

The repository-root `install.sh` is the canonical source for
`https://sitecmd.com/install.sh`. It embeds the public release verification key from
`.github/actions/setup-sitecmd/updater-public-key.pub` and verifies the archive signature, checksum, and CLI
version before installation. The repository guardrails hold those checks and
the public key in sync.

Before publication or after changing the installer, deploy that exact file and
verify endpoint parity without executing it:

```bash
curl -fsSL https://sitecmd.com/install.sh | diff -u install.sh -
```

Any diff blocks the release. After a release is published, set `MINIMUM_VERSION` in
`install.sh` to its version and deploy the file again. The installer refuses an
unpinned answer that names an older release, so never set a version that isn't
published yet. The convenience one-liner in the README is only as
trustworthy as the script served at that endpoint.

### Publish credential

Two jobs call the releases worker's admin endpoint,
`https://releases.sitecmd.com/api/releases-admin`: the `validate-publish-key`
probe before any build, and the manifest advance in `publish-release`. Neither
holds a stored key. Each has `permissions: id-token: write`, asks GitHub for an
Actions OIDC token with the audience `https://releases.sitecmd.com`, and sends
it as the bearer. The worker verifies the token against GitHub's published keys
and accepts it only when the repository is `brambleworks/SiteCMD-Local`, the
workflow is `.github/workflows/release.yml`, the environment is
`release-publish`, and the ref is a `v*` tag. Membership of
`release-publish` is therefore the publish credential, and a repository
guardrail scans every workflow in `.github/workflows`, since any of them could be
dispatched against a tag, and allows only the probe and `publish-release` in
`release.yml` to use that environment.

The publisher requires a successful manifest advance before creating the
GitHub Release.

The probe posts an empty manifest and expects `400`: the worker accepted the
token and refused the body, so nothing was published. Any other status fails
the run before the platform builds, and the step prints the worker's answer. A
`401` means the worker refused the token: either the job no longer runs in
`release-publish` on a `v*` tag, or the deployed worker expects another audience
or claim. Fix whichever side moved, then use **Re-run failed jobs**.

There is no manual publish path. When the manifest advance fails, fix the cause
and re-run the failed `publish-release` job the same way. It rebuilds nothing,
skips R2 objects that already hold the verified bytes, and must run within the
retention windows of both `release-candidate` and `signed-release-payload`, as
[Verify the release](#verify-the-release) describes.

Nothing reads `RELEASE_ADMIN_KEY` any more. Once the releases worker that
verifies OIDC tokens is deployed, delete the `RELEASE_ADMIN_KEY` secret from the
`release-publish` environment. A repository guardrail refuses the name anywhere
under `.github/`.

### npm credential

`publish-npm` runs in its own `npm-publish` environment and holds no npm token.
It publishes through npm trusted publishing: with `permissions: id-token: write`,
npm exchanges the job's GitHub Actions OIDC token for a short-lived publish
token and attests provenance. npm accepts the token only when each package's
trusted publisher matches: GitHub Actions, organization `brambleworks`,
repository `SiteCMD-Local`, workflow `release.yml`, environment `npm-publish`.
Trusted publishing needs npm 11.5.1 or later, which the Node in `.nvmrc` ships.
A repository guardrail allows only `publish-npm` in `npm-publish`, keeps it out
of `release-publish`, and refuses `NPM_TOKEN` and `NODE_AUTH_TOKEN` anywhere
under `.github/`.

Set up once, before the first tag that carries this workflow:

1. Create the `npm-publish` environment with a required reviewer, admin bypass
   disabled, and deployment tags limited to `v*`.
2. Add the trusted publisher above to each of `@sitecmd/cli`,
   `@sitecmd/cli-darwin-universal`, `@sitecmd/cli-linux-arm64`,
   `@sitecmd/cli-linux-x64` and `@sitecmd/cli-win32-x64`, either on npmjs.com
   under each package's **Settings > Trusted Publisher**, or with npm 11.15.0
   or later from an account with two-factor authentication:

   ```bash
   for pkg in cli cli-darwin-universal cli-linux-arm64 cli-linux-x64 cli-win32-x64; do
     npm trust github "@sitecmd/$pkg" --file release.yml \
       --repo brambleworks/SiteCMD-Local --env npm-publish --allow-publish
   done
   ```

3. On npmjs.com, set each package's **Publishing access** to **Require
   two-factor authentication and disallow tokens**.
4. Revoke the granular npm token and delete `NPM_TOKEN` from the
   `release-publish` environment.

npm cannot create a package through trusted publishing, so a platform package
added later is published by hand once, then given the same trusted publisher.
If a tag runs before step 2, only `publish-npm` fails: the release is already
live, and **Re-run failed jobs** publishes to npm once the trusted publishers
exist, within the seven-day retention of the `signed-release-payload` artifact.
After it expires, cut the next version for npm.

## Verify the release

Once the workflow is green, work through [launch-smoke.md](launch-smoke.md)
with the exact signed artifacts. The public distribution service and download
page have their own production pass maintained privately beside that service.

Run `npx @sitecmd/cli@<version> engine info` and compare the reported SHA-256
with `engine.lock`. Confirm it reports `imports: 0`. Install the exact release
with `SITECMD_VERSION=<version> sh install.sh` and check that
`sitecmd --version` prints the release version without `+unpinned`.

Confirm the two public verification surfaces exist for the version:
`https://releases.sitecmd.com/v<version>/SHA256SUMS` and
`https://releases.sitecmd.com/v<version>/SHA256SUMS.minisig` return 200, and
`gh release view v<version> --repo brambleworks/SiteCMD-Local` lists both as assets.

If the attestation step fails, R2, the release manifest, and the Release are
already live and correct; only the attestation is missing. Re-running
`publish-release` recovers it while both `release-candidate` and
`signed-release-payload` are within their seven-day retention windows. If an
input expires after publication, cut a new version instead of trying to
recreate the immutable payload.

A failed or asset-less Release recovers the same way, and is more urgent. The
release manifest advances before the Release is created, so from that step on
the new version is already offered to every client while the Release they are
pointed at may not exist or may carry no checksums. Re-run `publish-release`
while its inputs are available. It creates the Release when there is none and
attaches a missing `SHA256SUMS` or `SHA256SUMS.minisig` to one that already
exists. It downloads both existing checksum assets and checks their SHA-256
against the signed payload. A mismatch fails publication and identifies the
asset for investigation. A draft Release also fails the step. Publish or
delete the draft, then re-run.

Download and active-install analytics are operated with the release service and
documented privately beside that service. This repository's release procedure
ends at signed artifact publication and the public smoke pass; it carries no
Cloudflare account query or operator credential.
