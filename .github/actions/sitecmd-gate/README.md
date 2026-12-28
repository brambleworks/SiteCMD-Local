# SiteCMD gate action

Fails a pull request on code findings that are **new against the connected
baseline**, and only those. A repository that has carried a finding for a year
does not start failing because someone touched an unrelated file; a branch that
introduces one does.

```yaml
name: SiteCMD
on: pull_request

jobs:
  gate:
    permissions:
      contents: read
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<full-actions-checkout-commit-sha>
      - uses: brambleworks/SiteCMD-Local/.github/actions/sitecmd-gate@<full-release-commit-sha>
        with:
          version: <version>
          connection: ${{ secrets.SITECMD_CONNECTION }}
          ci-token: ${{ secrets.SITECMD_CI_TOKEN }}
          fail-on: high
```

Use the full commit behind the signed SiteCMD release tag, not `main` or a
moving major tag. The action installs that exact CLI version and verifies the
archive with SiteCMD's updater signing key before it runs any product code.

## Repository secrets

Run `sitecmd connect <url>` from the repository checkout with the site's URL,
then approve the connection in the SiteCMD dashboard. Add both secrets using
the CLI's instructions, or choose to add them with your signed-in GitHub CLI.

| Action input | GitHub Actions secret | Contents                                              |
| ------------ | --------------------- | ----------------------------------------------------- |
| `connection` | `SITECMD_CONNECTION`  | The site identifier, fingerprint key, and key version |
| `ci-token`   | `SITECMD_CI_TOKEN`    | The CI token for this site                            |

The Action passes the versioned connection export in its environment. The
fingerprint key gives code locations a stable identity without sending their
paths to the service. The CI token authorizes the request.

## One command, not a pipeline

The action installs the CLI and runs `sitecmd gate`. There is no separate scan
step, because the connection export already names the site being graded
and a second step would be a second chance to grade the wrong one. The gate
audits the checkout in front of it, every time.

Add `.sitecmd/config.json` to CODEOWNERS and require code owner review before merging changes.

## What the gate can and cannot do

The gate compares this checkout's findings to the site's baseline and returns a
verdict. The same site-scoped CI token also authorizes reading the deployment
cursor, recording deployments, and submitting CI findings.

Because nothing is persisted, running the gate on every branch of every pull
request is safe. A branch full of new findings is a build failure, never a
change to what the site is known to be.

## Thresholds and the two warnings

`fail-on` names the least severe NEW finding that fails the build, and
defaults to `high`. Findings below it are still reported, just not fatal.

Two conditions warn instead of failing, and both are deliberate:

- **`instrument_changed`** - the candidate was scanned by a different engine
  build than the one that established the baseline, so a finding that looks new
  may be a check that did not exist before. Pass `strict: true` to fail on
  these anyway. The step stops with an error if `strict` is anything other than
  `true` or `false`.
- **`coverage_incomplete`** - the candidate scan did not finish everything it
  claimed. The repository decides whether that is acceptable to merge on; the
  service does not decide it for you. To fail on it, give the gate step an `id`,
  here `gate`, and add a step after it:

  ```yaml
  - if: steps.gate.outputs.coverage == 'incomplete'
    run: exit 1
  ```

## Exit codes

`0` passes, or, on an inactive account, grades nothing; `1` blocks the merge;
and anything else means the gate could not run at all. The third case is not
reported as a pass, because a gate that cannot reach the service is not
evidence that a branch is clean.

When SiteCMD answers `account_inactive`, the account is inactive and
the gate grades nothing. It exits `0`, so pull requests are not blocked, but it
is not reported as a pass either: the `verdict` output is `inactive`, `new` is
`0`, `coverage` is empty, and the step summary says the gate graded nothing.

The action reads `verdict`, `new` and `coverage` from a file the CLI writes
(`sitecmd gate --outputs <FILE>`), never from the summary it prints.
