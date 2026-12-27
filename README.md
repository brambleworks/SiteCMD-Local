# SiteCMD CLI

[![Latest release](https://img.shields.io/github/v/release/brambleworks/SiteCMD-Local)](https://github.com/brambleworks/SiteCMD-Local/releases)
[![npm](https://img.shields.io/npm/v/@sitecmd/cli)](https://www.npmjs.com/package/@sitecmd/cli)
[![Source license](https://img.shields.io/badge/source%20license-Apache--2.0-blue)](LICENSE)

SiteCMD scans websites and source code for security, performance, SEO,
accessibility, compliance, and configuration issues. This repository is the
open-source `sitecmd` command-line tool, for your terminal, your git hooks and
your CI.

## What ships

| Surface           | Purpose                                                                                                                                      | Account required                                         |
| ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------- |
| `sitecmd` CLI     | Code Scan and checks of a site on your own computer, hosted scans of your sites, machine-readable reports, git hooks, and connected CI gates | No for code audits and local sites; yes for public sites |
| Connected service | Hosted scheduled scans, deploy verification, alerts, shared reports, and baseline-aware CI decisions                                         | Yes                                                      |

The CLI in this repository audits code and checks a site on your own computer with no account.
Scans of public sites run on SiteCMD's hosted scanner, which the CLI calls when you're signed in.

## Install and try it

npm carries the platform binary for macOS, Windows, and Linux x86_64 and
arm64. The Linux binaries are statically linked with musl and run on both
Alpine and glibc-based distributions.

```bash
npx @sitecmd/cli audit .
npx @sitecmd/cli login
npx @sitecmd/cli scan --url https://example.com
```

`npx` uses the `node_modules` folder and the `.npmrc` file of the folder you run it in, so a
checkout can choose which program runs. To audit code you don't trust, use the standalone binary,
or run `npx` from another folder and pass the path of the checkout.

`audit` runs Code Scan on a source checkout. Local Code Scan is free and needs
no account, license, local database, or connected-service credential. Public
sites use SiteCMD's hosted scanner: run `sitecmd login`, or set
`SITECMD_TOKEN` in CI, then scan a site in your account. Add `--latest` to read
the last finished hosted scan.

### Standalone binary

On macOS or Linux, the installer is
[maintained in this repository](install.sh). It authenticates the archive with
the public updater key, and verifies its SHA-256 checksum and reported version:

```bash
curl -fsSL https://sitecmd.com/install.sh | sh
```

To inspect it before running it:

```bash
curl -fsSLo sitecmd-install.sh https://sitecmd.com/install.sh
less sitecmd-install.sh
sh sitecmd-install.sh
```

The installer requires [Minisign](https://jedisct1.github.io/minisign/) and
accepts `SITECMD_VERSION` for a pinned release. It prints where it placed the
binary; if that directory isn't on your `PATH`, run the `export` command it
prints. A signed Windows zip is linked from the
[CLI documentation](https://sitecmd.com/docs/cli).

## Commands

| Command                 | What it does                                             |
| ----------------------- | -------------------------------------------------------- |
| `sitecmd audit <path>`  | Run Code Scan against a source checkout                  |
| `sitecmd scan`          | Run a scan and export the results to `.sitecmd/`         |
| `sitecmd watch`         | Follow hosted scans, or rescan a local site              |
| `sitecmd fix`           | Print fix prompts from the last scan                     |
| `sitecmd autofix`       | Apply template fixes and locate code findings            |
| `sitecmd check`         | Run a regression check from a git hook                   |
| `sitecmd gate`          | Fail a build on findings new against the site's baseline |
| `sitecmd init [url]`    | Set up a project's `.sitecmd/` configuration             |
| `sitecmd rules`         | List every Code Scan rule                                |
| `sitecmd engine info`   | Inspect or save the embedded engine module               |
| `sitecmd login`         | Sign in to SiteCMD on this computer                      |
| `sitecmd logout`        | Sign out and revoke this computer's token                |
| `sitecmd connect <url>` | Connect a site's GitHub repository to SiteCMD            |
| `sitecmd connected`     | Preview or submit a connected-service payload            |
| `sitecmd deploy`        | Tell the connected service a deployment happened         |

Add `--help` to any command for its options, for example `sitecmd rules --help`
or `sitecmd rules -h`. `sitecmd rules --format json` prints the rule list as
JSON. The [CLI documentation](https://sitecmd.com/docs/cli) covers installing
and the main commands in depth, and the
[Code Scan reference](docs/product/code-scan.md) covers rules, suppressions,
fingerprints and grading.

Web Scan shows open issues by severity. Use `sitecmd scan --fail-on high`
or `sitecmd check --fail-on high` to exit with code 1 when an open issue is
high or critical. To set a default for `sitecmd check`, add
`"fail_on": "high"` to `.sitecmd/config.json`. Local `sitecmd watch` reports
when the open issue set or any severity count changes.

## Use it in CI

Pin the CLI as a dev dependency so CI and git hooks run the exact version your
lockfile names:

```bash
npm install --save-dev @sitecmd/cli
npx @sitecmd/cli audit . --format github --fail-on high
```

Two GitHub Actions ship in this repository:

- [`setup-sitecmd`](.github/actions/setup-sitecmd/action.yml) verifies and
  installs an exact CLI release.
- [`sitecmd-gate`](.github/actions/sitecmd-gate/README.md) fails a pull request
  on findings new against the connected baseline.

`sitecmd gate` audits the checkout in front of it and asks the connected service
which findings are new against the site's baseline, and only those: a repository
that has carried a finding for a year doesn't start failing because someone
touched an unrelated file. Both need a site connected to the connected service.

For `sitecmd deploy` and `sitecmd connected --submit`, identify the deployment
with the provider-issued `--deployment-id` and the source revision with its
`--commit` SHA. In GitHub Actions, pass the full SHA with
`--commit "$GITHUB_SHA"` or use a short SHA that Git can resolve in the checkout.
Set `--target` to `production`, `preview`, `staging`, or
`development` when the pipeline has a deployment target.

### Example GitHub Actions workflow

Save this example in `.github/workflows/sitecmd.yml` and change `main` if
your default branch has a different name. Run `sitecmd connect <url>` in a
terminal from the checkout and approve the repository in SiteCMD. Use
`--branch <NAME>` or `--workflow <PATH>` to select the branch or workflow
without a prompt. Add `SITECMD_CI_TOKEN` and `SITECMD_CONNECTION` in the
repository's Actions secrets, or answer `y` if the CLI offers to add them
with your signed-in GitHub CLI.

```yaml
name: SiteCMD
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  id-token: write

concurrency:
  group: sitecmd-${{ github.ref }}
  cancel-in-progress: true

jobs:
  sitecmd:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: brambleworks/SiteCMD-Local/.github/actions/setup-sitecmd@02710ea860eb85a232ea2c11432e4bbd7a152283 # v2.3.0
        id: install
        with:
          version: "2.4.0"
      - name: Check the baseline
        if: ${{ github.event_name == 'push' || github.event.pull_request.head.repo.full_name == github.repository }}
        env:
          SITECMD_CI_TOKEN: ${{ secrets.SITECMD_CI_TOKEN }}
          SITECMD_CONNECTION: ${{ secrets.SITECMD_CONNECTION }}
        run: sitecmd gate
      - name: Audit a fork
        if: ${{ github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name != github.repository }}
        run: sitecmd audit . --format github --fail-on high
      - name: Submit findings
        if: ${{ !cancelled() && github.event_name == 'push' && steps.install.outcome == 'success' }}
        env:
          SITECMD_CI_TOKEN: ${{ secrets.SITECMD_CI_TOKEN }}
          SITECMD_CONNECTION: ${{ secrets.SITECMD_CONNECTION }}
        run: sitecmd connected --submit --deployment-id "github-${GITHUB_RUN_ID}" --commit "$GITHUB_SHA"
```

The `concurrency` group stops the run for an older commit when you push a newer
one. Otherwise, the older run could finish last and replace the newer findings. Don't
re-run an old run on your default branch, for the same reason.

GitHub doesn't give a pull request from a fork your secrets, so the gate can't
compare it with your baseline. The workflow audits it instead, and fails on every
finding of high severity or above, including the ones your project already had.

A pull request can change what checks it. The gate and the audit read suppressions
from the pull request's own `.sitecmd/config.json`, and a pull request from your
repository also runs its own copy of the workflow. If you rely on this check,
list `/.sitecmd/`, `/.github/` and, if you install the CLI from npm,
`package.json` and its lockfile in a
[CODEOWNERS file](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners)
and require review from code owners on your default branch.

## Where your data lives

Source-processing code in this repository runs on the execution host: your
machine for the CLI, or the CI runner executing an action. SiteCMD does not
upload source code or raw file paths from that host to its connected service, with
one exception: `sitecmd connect` sends the site's address, the repository's name,
its default branch, and the path of the workflow file you choose.
CLI reports contain file and line
metadata without source text or source-derived digests. Human CLI summaries
also omit excerpts. Code findings return the rule, file, and line with
SiteCMD's guidance. Report output published by a CI workflow is handled by that
CI provider. SiteCMD does not transmit scan findings to its connected service
unless you explicitly connect a site, which is off until you set it up.

Ordinary audits do not read local dotenv values or open database files or
connections. `--inspect-local-databases` opts that run into local dotenv target
discovery and read-only inspection of schema and migration metadata, never
application table rows. SQLite targets must be inside the audited project;
every PostgreSQL host must be `localhost`, `127.0.0.1`, `::1` or a local Unix
socket. Remote targets are rejected.

That claim is checkable rather than asserted, which is the reason this
repository is public:

- The filesystem and network boundaries are in this source. Every file the
  code audit reads, every request the CLI makes and every byte it can send are
  decided by code here. SiteCMD's checks run in a compiled engine module with
  no imports, so it can't reach the network, your files or anything else on
  your machine; it sees only what this code hands it.
  [docs/engineering/engine-boundary.md](docs/engineering/engine-boundary.md)
  shows how to check that yourself.
- `sitecmd connected --submit --dry-run` audits the checkout and prints the CI
  submission JSON without contacting SiteCMD. It reads the connection export
  from `SITECMD_CONNECTION` by default. Use `--connection-env <NAME>` to name a
  different variable or `--connection-export <PATH>` to read a file. Pass
  `--deployment-id` and `--commit` to identify the deployment. Supply explicit
  publish ordering flags to preview ordering that a submission would derive
  from the site.
- Site operators reading SiteCMD's identity out of an access log get the same
  treatment at [sitecmd.com/scanner](https://sitecmd.com/scanner): every kind
  of request, why some look hostile, and how to block them.

## What is sold, and what is not

The paid product is the connected service: hosted scans between deploys,
deploy-anchored verification, baseline-aware regression alerting, and the CI
merge gate's server side. The line is not how much of the local product you
get; it is whether SiteCMD's servers have to exist for the capability to exist
at all. The code that reads your files and makes network requests is here
under Apache-2.0. SiteCMD's checks aren't: on your machine they run inside a
sandboxed engine module compiled from SiteCMD's private source, and site scans
run on SiteCMD's infrastructure.

## Verify your download

Every release attaches `SHA256SUMS` and its detached signature
`SHA256SUMS.minisig`, made with the SiteCMD updater key. It is the same key
[install.sh](install.sh) uses to authenticate what it installs:

```txt
RWTtzNh0gmMU/8O1AJBbQbUEy9oD5lpqL/dV0qRqlpsCldfWNWgxr5kE
```

Verify the manifest signature first, on macOS, Windows, or Linux:

```bash
minisign -Vm SHA256SUMS -x SHA256SUMS.minisig -P RWTtzNh0gmMU/8O1AJBbQbUEy9oD5lpqL/dV0qRqlpsCldfWNWgxr5kE
```

Then check the file you downloaded against the manifest you just trusted.

On macOS:

```bash
shasum -a 256 -c --ignore-missing SHA256SUMS
```

On Linux:

```bash
sha256sum -c --ignore-missing SHA256SUMS
```

Releases published by the release workflow carry a Sigstore build-provenance
attestation. Name the release workflow and the release's tag, so that no other
workflow's attestation counts:

```bash
gh attestation verify <file> --repo brambleworks/SiteCMD-Local \
  --signer-workflow brambleworks/SiteCMD-Local/.github/workflows/release.yml \
  --source-ref refs/tags/vX.Y.Z
```

Releases back-filled by hand before the workflow change carry none.

## Documentation

- [CLI documentation](https://sitecmd.com/docs/cli)
- [Code Scan reference](docs/product/code-scan.md)
- [Documentation index](docs/README.md)
- [Changelog](CHANGELOG.md)
- [Security policy](SECURITY.md)
- [Support](SUPPORT.md)

Repository documentation describes current behavior and accepted decisions.
How AI coding agents are directed here, and what automated review does and
does not stand in for, is documented in
[AI-assisted development](docs/engineering/ai-assisted-development.md). The
SiteCMD website and hosted services live outside this repository.

## Contributing

Issues and discussion are open. Unsolicited code contributions are not accepted
yet, and pull requests are limited to invited collaborators while the public
maintenance process is established. The CLI's Rust workspace is in
`apps/desktop/src-tauri/`, and [CONTRIBUTING](CONTRIBUTING.md) maps the rest of
the repository, with the current policy, the local setup and the quality
checks. See also the
[code of conduct](CODE_OF_CONDUCT.md) and [governance](GOVERNANCE.md).

## License

Brambleworks-authored source in this repository is licensed under the
[Apache License 2.0](LICENSE). Release builds embed SiteCMD's engine module,
which isn't in this repository and is licensed under the SiteCMD Engine
Module License; see LICENSE. Bundled third-party material retains its own
license; see [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).

SiteCMD names and logos are trademarks of Brambleworks LLC. The software
license does not grant trademark rights.
