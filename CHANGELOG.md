# Changelog

Notable user-facing changes to SiteCMD will be recorded here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
releases use [Semantic Versioning](https://semver.org/).

This changelog begins with SiteCMD's first public release. Private development
tags and their generated artifacts are intentionally not carried into the
public repository history.

## [Unreleased]

### Security

- Updated Wasmtime, which runs the engine module, to 48.0.12, past
  RUSTSEC-2026-0691 through RUSTSEC-2026-0693, under which a WebAssembly
  module could crash its host or corrupt host memory.
- Updated zbus, which reaches the Linux keyring, to 6.9.0. With earlier versions,
  another local program could cut the CLI off from the keyring.
- Git commands that the CLI runs no longer use a transport, a bundle address or a
  credential helper from a repository's own config. The CLI looks for `git` and `gh`
  only in the absolute folders of `PATH`, never in the project.
- The installer refuses an unpinned answer that names a release older than the
  newest one it knows of, and doesn't print a malformed answer.
- On macOS and Linux, the CLI ignores a `.sitecmd` folder that belongs to
  another user, and hosted scans don't save to it. On Windows, the CLI looks for
  `.sitecmd` no higher than the repository's top folder.
- The CLI doesn't run Git in a checkout whose own Git files name a network path or
  can't be read. Windows would send your credentials to that server.
- `sitecmd audit --inspect-local-databases` passes only the host, port, user,
  password, database and TLS mode of a project's PostgreSQL URL to the server, and
  accepts only `localhost`, `127.0.0.1`, `::1` or a real local socket. It runs no
  row security policy and reads no view in place of a migration table. The password
  goes only to the first server that answers.
- Inspection of a local database stops after 30 seconds or at the audit's
  deadline. SQLite inspection has a memory limit and reads no view or virtual
  table.
- `sitecmd check`, `sitecmd fix`, and `sitecmd scan --diff` use a saved scan only
  in the folder and on the computer where the CLI saved it. A `last-scan.json`
  that came with a repository is ignored. Run `sitecmd scan` once to replace a
  scan that an earlier version saved.
- The CLI strips terminal controls from project files' text and SiteCMD's
  answers, and breaks up GitHub Actions and Azure Pipelines commands in them. This
  covers error messages and JSON output too. In Markdown reports, a file name
  can't break out of its code formatting.
- The commands in `issues.md` and `issues.json` that verify a fix no longer
  contain text that the scanned site chose.
- Every Code Scan report and the gate summary name the committed folders and links
  that Code Scan doesn't read, such as `vendor` or `build`.
- Code Scan reports incomplete coverage when a project has more than 5,000 source
  files, when Git can't read its index, when the checkout has a Git LFS pointer in
  place of a file, or when it can't read a dotenv file as text.
- Code Scan reports incomplete coverage when a NUL byte keeps it from reading a
  file, and for a source file over 1,000,000 bytes. Every report and the gate
  summary name the files that Code Scan skips because they look like a bundled
  library or minified code. Before, one long line could hide a file without a word.
- A Code Scan baseline no longer accepts a finding that is more severe than the
  one it lists.
- A Code Scan suppression accepts the least severe findings that it matches, so a
  new and worse finding no longer takes the place of the one you reviewed.
- Code Scan stops if `.sitecmd/config.json` has suppressions and Git holds another
  spelling of that file, such as `.SITECMD/config.json` or the Windows short name
  `SITECM~1/config.json`, or of a folder above it.
  They also stop if Git can't list the repository's files on a disk that ignores
  letter case, as on most Macs and Windows computers.
- `sitecmd check --strict` stops if the scan it compares against was replaced or
  removed, or is of another site or page. It also stops if it can't save the new
  scan. Before, each of these could pass as a first run.
- `sitecmd audit --output`, `sitecmd gate --outputs`, and
  `sitecmd engine info --save` don't write through a symbolic link in the
  checkout, even if the path reaches the checkout through a link from outside.
- `sitecmd autofix` refuses a `--path` that goes through a symbolic link in a
  checkout, and `sitecmd init` and `sitecmd connect` follow no link in the project.
- The CLI ignores an empty or relative `HOME`, `XDG_DATA_HOME`, `LOCALAPPDATA` or
  `APPDATA`. Before, such a value put its credentials file in the current folder.
- The CLI ignores a repository that is hidden in an ordinary folder of another
  repository. `sitecmd connect`, `sitecmd gate`, `sitecmd connected --submit`, and
  `sitecmd check --install` refuse a repository whose config names a different
  folder as its root.
- An audit stops at its deadline or when you interrupt it, even while it's still
  listing files.
- Code Scan no longer reads `.local` dotenv files such as `.env.production.local`,
  or Git's own files through a link.
- Reports and error messages mask a password in a URL that has no user name or has an
  `@` in the password.
- Error messages mask SiteCMD's own tokens and AWS temporary access keys. They
  and `sitecmd scan` leave out the query of a local URL.
- The README and the npm page now say `npx @sitecmd/cli`. The npm package named
  `sitecmd` belongs to another publisher.
- A `.gitignore` rule no longer hides a file that is in Git's index from Code
  Scan.
- Code Scan no longer follows a project's links to dependency files outside the
  project.
- `sitecmd connect` stops if the approval is for a different site than the one
  you asked to connect.
- `sitecmd gate`, `sitecmd connected --submit`, and `sitecmd deploy` stop if
  `SITECMD_CONNECT_ORIGIN` names a service other than the one built into the CLI.

### Added

- A Code Scan suppression can set `match.severity`, so it doesn't accept a finding
  that is more severe than the one you reviewed.
- JSON reports list the source files that no rule analyzed, in
  `skippedScopes.libraryFiles` and `skippedScopes.sourcesSkippedByName`.
- The text report counts the suppressions that don't set `match.severity`.
- `sitecmd gate --outputs` and the gate Action have a `coverage` output, `complete`
  or `incomplete`, so a workflow can fail when Code Scan couldn't read every file.
- `sitecmd audit` prints a notice when it skips files that a `.gitignore` rule
  matches in a folder outside a Git repository.

### Changed

- `sitecmd connect` tells you that SiteCMD receives the workflow's path, the default
  branch and the repository's name.
- Code Scan fingerprints count a rule's findings in a file from the least severe
  to the worst. If a `--baseline` report has findings of different severities for
  one rule in one file, save that report again.
- After a Code Scan suppression expires, `--fail-on` counts its findings again,
  even if the `--baseline` report lists them.
- `sitecmd check --strict` names every new issue, even when `--fail-on` already
  fails the check.
- `sitecmd audit` refuses an `--output` path that is also the `--baseline` file.
- `sitecmd scan` and `sitecmd watch` refuse `--url` together with `--env`.
- `sitecmd check --install` stops if the top folder of the repository has no
  `.sitecmd` folder, because the hook would skip every push.
- The gate Action stops with an error if its `strict` input is anything other
  than `true` or `false`.

## [2.4.0] - 2026-12-13

### Changed

- `sitecmd connect` guides you through adding `SITECMD_CI_TOKEN` and
  `SITECMD_CONNECTION` yourself or adds both with your signed-in GitHub CLI
  if you choose. Select your workflow and default branch with `--workflow`
  and `--branch`.
- When you rotate the connection, the new keys take effect the first time
  CI uses the replacement token.
- Ordered `sitecmd deploy` writes require a GitHub Actions job with
  `permissions: id-token: write`.
- GitHub Actions deployment and findings uploads use the full 40-character
  commit SHA. Pass `--commit "$GITHUB_SHA"` or give a short SHA that Git can
  resolve to a single commit in the checkout.
- On macOS, the engine module now runs as native code, as it does on Linux and
  Windows, so Code Scan takes much less time there. The signed macOS binary
  carries one hardened runtime entitlement for this,
  `com.apple.security.cs.allow-unsigned-executable-memory`.
- Code Scan's finding for a sensitive handler with no authorization decision
  clears for a route only when Code Scan can prove the route checks the caller,
  hands the request to the configured upstream, or serves a public or gated
  asset. When it can't finish the proof, the finding stays.
- A role check in a Remix or React Router layout no longer clears that finding
  for the pages under it.

### Removed

- Removed the `prepare-job`, `build-job`, and `publish-job` autofix commands.
  Use `sitecmd autofix apply` for local template fixes and
  `sitecmd autofix locate` to look up findings.

## [2.3.1] - 2026-12-09

### Fixed

- 2.3.0 was tagged but never published, because its release stopped before
  building. 2.3.1 is the first release with the changes listed under 2.3.0.
- The npm release stops when the registry reports an existing version without
  an integrity value, instead of treating that version as already published.

## [2.3.0] - 2026-12-09

### Changed

- `sitecmd connect` writes one GitHub Actions secret, `SITECMD_CONNECTION`,
  in place of `SITECMD_CONNECTION_EXPORT` and `SITECMD_CONNECTION_PASSPHRASE`.
  It holds the connection export itself, with no passphrase. A repository
  connected with 2.2.x needs a new secret: run `sitecmd connect <url> --rotate`
  from the checkout. An export the CLI can't read says the same.
- `sitecmd gate`, `sitecmd deploy`, `sitecmd connected --submit`, and
  `sitecmd autofix` read the connection from `SITECMD_CONNECTION` by default.
  Use `--connection-env <NAME>` to name another variable or
  `--connection-export <PATH>` to read a file. `sitecmd deploy` takes the site
  from the connection when `--site` isn't given. When `SITECMD_CONNECTION` is
  missing or empty, these commands say to map the secret into the step, or to
  run `sitecmd connect <url>` from the checkout if the repository has none.
- `sitecmd gate` and `sitecmd connected --submit` audit the Git repository
  root by default, as `sitecmd connect` does, and refuse a `--path` that isn't
  the repository root.
- `--target` accepts only `production`, `preview`, `staging`, or `development`.
  `--deployment-id` and `--predecessor-deployment-id` refuse `@`, and
  `--ordering-authority` must be the `github:<repository id>:<hash>` authority
  SiteCMD named for the site.
- `sitecmd connect --rotate` keeps the old key active until GitHub has saved
  the new `SITECMD_CONNECTION` and SiteCMD has confirmed it, so CI keeps
  working if the save fails. When a rotation can't finish, the message says
  which key is still active, keeps any GitHub permission problem behind it, and
  says when to run `sitecmd connect <url> --rotate` again.
- `sitecmd connect` warns when Code Scan couldn't cover the whole project,
  lists the skipped files and why, and continues. Nothing in a skipped file
  counts as fixed or clean. After a rotation, issues found only in skipped
  files stop showing as open until a later connected scan finds them again.
- Code Scan stops after 30 minutes by default. Set
  `SITECMD_CODE_SCAN_TIMEOUT_SECS` to a positive whole number of seconds to
  allow longer; any other value is refused.
- `sitecmd gate`, `sitecmd deploy`, and `sitecmd connected --submit` retry a
  request that fails with a dropped connection, a rate limit, or a server
  error, waiting for `Retry-After` when SiteCMD sends one. `sitecmd connect`
  does the same for the steps that save its secret to GitHub. Refusals aren't
  retried. Hosted scan and connection approval waits keep polling through
  these failures until their usual deadline.
- Requests to SiteCMD, the GitHub API, and GitHub Actions OIDC go through the
  proxy set in `HTTPS_PROXY` or `ALL_PROXY`, and honor `NO_PROXY`.
- Linux binaries are statically linked with musl and run on Alpine as well as
  glibc-based distributions.
- CI refusals say what to do next, such as running `sitecmd connect <url>`
  from the checkout when the site has no code baseline, or creating a CI token
  on the site's Tokens page for a pipeline outside SiteCMD's workflow.

### Removed

- Removed `--ref` from `sitecmd deploy` and `sitecmd connected --submit`.
  Deployments no longer carry a Git ref.
- Removed the local SQLite store, `--db`, and `SITECMD_DB_PATH`.
  `sitecmd gate`, `sitecmd connect`, and `sitecmd connected --submit` build
  what they send in memory.
- Removed `sitecmd connected` without `--submit`. Use
  `sitecmd connected --submit --dry-run` to preview a submission.
- Removed the connection passphrase, `--passphrase-env`, and
  `SITECMD_CONNECTION_PASSPHRASE`.
- Removed `--connection-export-env` from `sitecmd autofix`. Use
  `--connection-env`.
- Removed the gate Action's `connection-export` and `passphrase` inputs. Pass
  `connection: ${{ secrets.SITECMD_CONNECTION }}` instead.

### Fixed

- On macOS, Code Scan and other commands that run the engine module no longer
  stop with a code signature error. The module runs on Wasmtime's Pulley
  interpreter on macOS, so Code Scan takes longer there than on Linux and
  Windows.
- `sitecmd gate` exits 2 without writing `--outputs` when SiteCMD answers with
  a verdict other than pass or fail, instead of passing the build.
- Code Scan evidence from `sitecmd gate`, `sitecmd connect`, and
  `sitecmd connected --submit` is marked incomplete when the scan skipped files
  or rules constructs. `gate` and `connected --submit` print how many files
  were skipped and why.
- `sitecmd scan --diff` for a public site stops with an error when SiteCMD
  can't read the site's scan history, instead of reporting no earlier scan. If
  a new scan finished before the comparison failed, its report is still
  printed and saved.
- Local `sitecmd scan --diff` compares only against a saved scan of the same
  page, and `--diff --json` prints JSON without replacing the saved baseline.
- A checkout with untracked files counts as changed even when Git's
  `status.showUntrackedFiles` setting hides them.
- DNS lookups for SiteCMD requests, hosted report paging, and PostgreSQL
  schema inspection stop with an error instead of waiting indefinitely.
- `install.sh`, the setup Action, and the gate Action give up on a download
  that can't connect or stalls and retry it, instead of waiting indefinitely.
- The installer's downgrade check orders prerelease versions by SemVer
  precedence, so `2.2.1-rc.10` is newer than `2.2.1-rc.2`.
- Commands exit 1 without a panic message when their output closes early, such
  as when piped to `head`.
- A command-line argument that isn't valid Unicode is a usage error with exit
  code 2 instead of a crash.
- `sitecmd init` stops with a message when input ends before a URL is given,
  instead of asking again.
- `sitecmd logout` revokes and removes a token in the credentials file even
  when the keychain is locked, then reports the keychain.
- Signing in to two SiteCMD origins at the same time keeps both saved tokens.
- Template fixes from `sitecmd autofix` replace each file in one step and keep
  its permissions.
- SQLite schema inspection no longer stops at a virtual table.

### Security

- Refusal messages, gate summaries, hosted scan reports, and local scan output
  strip terminal control characters and bidirectional formatting characters.
  Refusal messages also redact recognized secrets and break up GitHub Actions
  workflow command markers.
- Command-line errors name the option, or say an argument or command wasn't
  recognized, without repeating the value you passed.
- With `--inspect-local-databases`, Code Scan opens each SQLite database and
  its WAL without following links, inspects a copy in a private temporary
  directory, and removes the copy when inspection ends, including when the
  audit is interrupted or receives SIGTERM or SIGHUP. The next inspection
  removes copies left by an audit that was killed. On Unix, inspection is
  skipped with a notice when other users can write to the temporary directory
  and its sticky bit is unset.

## [2.2.0] - 2026-12-07

### Changed

- Web Scan terminal output shows open issues by severity. Local watch reports
  changes to the open issue set or its severity counts.
- `sitecmd check --fail-on <severity>` exits 1 for an open issue at or above the
  chosen severity. Use `fail_on` in `.sitecmd/config.json` to set the default.
- This release requires a results-only engine module. Update `engine.lock`,
  `ENGINE_ABI_VERSION`, and the ABI version in `tools/scripts/fetch-engine.mjs`
  together when pinning that module.

### Removed

- Removed the SiteCMD Score and fix points from Web Scan output, saved artifacts,
  and local storage.
- Removed the `--fail-under` and `--threshold` flags and the `fail_under` config key.
- Removed the gate Action's `threshold` input. Use `fail-on` to set the severity; it defaults to `high`.

### Fixed

- Keep the SQLite schema snapshot available when a local database has an expression index.
- Record PostgreSQL and SQLite expression keys and partial indexes in local schema snapshots.
- Count applied Drizzle migrations using the configured history table and PostgreSQL schema.
- Surface remote MySQL and PostgreSQL targets in Code Scan using fixed host classifications.

### Security

- Updated Wasmtime, which runs the engine module, to 48.0.11, past
  RUSTSEC-2026-0633 through RUSTSEC-2026-0643 and RUSTSEC-2026-0646 through
  RUSTSEC-2026-0648, under which a WebAssembly module could crash its host or
  corrupt host memory.
- Updated serde_json to 1.0.157, past RUSTSEC-2026-0649 and RUSTSEC-2026-0650,
  under which parsing untrusted JSON could overflow the stack.

## [2.1.1] - 2026-11-30

### Fixed

- Release builds sign and notarize the macOS binary again. 2.1.0 stopped
  before it was published, so 2.1.1 is the first release with its changes.

## [2.1.0] - 2026-11-30

### Added

- `sitecmd rules` lists every Code Scan rule with its producer rule ID,
  canonical check ID, category, and `severitySource`. Fixed rules include their
  normalized `defaultSeverity`; rules whose detector sets the grade have a
  null `defaultSeverity` and `severitySource: "per_finding"`. `--format json`
  prints a deterministic inventory with the CLI version for integrations.
- Polish checks now report gradient fills clipped to text.
- Polish checks now report placeholder copy, social links without a profile, and
  repeated short labels above headings.
- Web Scan recognizes Stripe restricted live keys, GitHub fine-grained tokens,
  GitLab tokens, npm tokens, and PEM private-key blocks in served pages.
- Web Scan and Code Scan detect exposed Hugging Face tokens.
- Web Scan checks whether the site serves the source maps of its own scripts, in place of the signal that only counted source map references.
- Web Scan grades real-visit Core Web Vitals independently when the runtime supplies a Chrome UX Report reading. The CLI does not gather field data.
- Hosted scans grade page layout and tap target size at a phone's width when the browser supplies a phone reading.
- Code Scan flags local Firestore and Cloud Storage rules that grant public or root-wide signed-in access, and files whose test-mode grants have all expired.
- Code Scan flags local Realtime Database rules, including files with comments, that grant public writes, root-wide public or signed-in access, and child denials that can't revoke an unconditional ancestor grant.
- Code Scan JSON reports can include optional `skippedScopes.ruleBlocksSkipped` and `skippedScopes.ruleSamples` fields; other formats show an incomplete analysis note for recorded skipped rules constructs.
- Code Scan JSON reports can include a `coverage` array of affected paths and
  refusal reasons. Other formats show an incomplete coverage warning with counts
  by reason.
- The engine's evaluation response can carry a closed reason beside each verdict, such as why a security.txt check failed.

### Changed

- Autofix uses `prepare-job`, `build-job`, and `publish-job` on separate
  runners. Template publication verifies the Git tree checked by the build.
- Public-site scans require sign-in. `sitecmd scan` uses the hosted scanner
  for public sites in your SiteCMD account. Hosted scans create `.sitecmd/`
  if needed. `--latest` reads the last finished scan.
- Local sites run 8 checks. Local scans still run without an account.
- `sitecmd fix` prints SiteCMD's fix guide for hosted findings, with the steps
  for the site owner before the details.
- A local scan cache from an older CLI with extra rows for website summary
  checks needs a fresh `sitecmd scan` before `sitecmd fix` or `sitecmd scan --diff`.
- **Breaking:** `sitecmd scan --type` is removed. Use `--categories` with
  comma-separated keys: `security`, `domain_https`, `email`, `seo`,
  `ai_visibility`, `performance`, `accessibility`, `privacy`, `polish`,
  `reliability`. `sitecmd fix --category` accepts one of these keys.
- **Breaking:** Web Scan output from `sitecmd scan --json`,
  `.sitecmd/last-scan.json`, and `issues.json` now uses the ten category keys;
  finding categories can be `null` for unknown checks. SPF uses `email`,
  HSTS and SSL use `domain_https`, and `config.*` findings use their assigned
  categories. The terminal table shows the new category labels. `issues.json`
  category rows add `key`. For local scans, issue `points` show the score gain
  when fixes are applied in rank order. `sitecmd fix` ranks findings by severity.
- **Breaking:** `sitecmd scan --diff` refuses `--categories`. Category-filtered
  scans leave `.sitecmd/` artifacts untouched so the full baseline is preserved.
  `sitecmd fix`, `sitecmd scan --diff`, and `sitecmd check --strict` refuse
  incompatible old `last-scan.json` files. Run `sitecmd scan` to refresh them.
  `.sitecmd/config.json` no longer has `scan_type`; `sitecmd check` always
  runs a full scan when it refreshes the baseline.
- **Breaking:** Code Scan terminal, Markdown, review, GitHub, SARIF, audit JSON,
  and JSON report output now name findings by one of the ten categories in
  place of the domain. JSON findings and SARIF rule properties carry the
  category key in `category` and no longer carry `domain`; `sitecmd rules`
  text and JSON also use `category` in place of `domain`. Version 2.0.0
  shipped the old shape, so integrations must update their field names and
  expected category values.
- **Breaking:** Code Scan fingerprints now use `sitecmd/v3:sha256:` identities.
  Old baselines and suppression fingerprints are refused with exit code 2.
  Remove old fingerprint suppressions from `.sitecmd/config.json`, rerun
  `sitecmd audit <path> --format json --output baseline.json` without the old
  baseline to regenerate it, then recreate suppressions from the new findings'
  fingerprints.
- Live provider-format keys are graded Critical in tracked code and on live
  pages, excluding placeholders and documented examples.
- Code findings return no code lines. The connected service receives
  ids, codes, counts, timestamps, measurements and page routes, never source
  text or free text.
- Inactive-account notices, the `sitecmd gate` and `sitecmd autofix` help, and the gate
  action name the hosted service SiteCMD instead of SiteCMD Connect.
- Gradient background checks now count only gradients that blend different hues.
- Polish checks now read their word lists from a file that names a public source
  for every entry. The buzzword and headline checks now match a narrower set of
  marketing terms and headline patterns. The hype list now also reads AI writing
  studies and drops words with an ordinary technical sense. The title, favicon,
  starter-text, error-page and hosting-domain checks now match their recorded entries, so
  some older matches, such as an "Untitled" title, no longer report; the CSS
  architecture check no longer treats `emotion-` classes as CSS-in-JS evidence.
- Web Scan no longer reports a credential placeholder as an exposed key: a token
  whose segments after its prefix each repeat one character, or a PEM block
  whose key material repeats one character.
- Web Scan grades HTTP/2 support on a scan's first page alone.
- Web Scan grades the six stylesheet-reading polish signals (`gradient-backgrounds`,
  `glassmorphism`, `excessive-border-radius`, `glow-shadows`,
  `floating-blobs`, and `gradient-text`) on a scan's first page alone, from that page
  and its linked stylesheets. Later pages' inline styles and utility classes
  are not graded for these signals. Stylesheets are counted independently,
  so a declaration split across files does not count. Tailwind utility class
  names, including gradient utilities, count only where the page uses them,
  not where a stylesheet defines them.
- Web Scan's directory listing check no longer passes when a directory it requested
  did not answer. It reads inconclusive and says how many did not answer.

### Removed

- `--cwv` and `--no-browser` are gone.
- The desktop app and the MCP server are retired. This repository ships the CLI.
- **Breaking:** Published Code Scan output no longer includes source text.
  JSON findings omit `sourceExcerpt` and carry `evidence` as `null`; published
  titles and guidance use SiteCMD rule wording.
- The `polish.source-maps-production` signal, replaced by `security.served_source_maps`.
- The `polish.utility-to-custom-ratio` signal, which never reported a finding.

### Fixed

- CLI local database findings now use paths relative to the audit root in every
  report format, and absolute audit targets display as `.` in report titles.
  Databases outside the audit root display a relative path with `..` segments.
- The runtime end-of-life check now uses each line's official end-of-life
  date. Seven Node.js lines carried their last release date instead, and
  Python 3.10 carried October 31, 2026 instead of October 1, 2026.
- Code Scan no longer asks `.env.example` to list `CARGO_HOME`, `CARGO_TARGET_DIR`, `RUSTUP_HOME` or `RUSTUP_TOOLCHAIN`, which configure the Rust toolchain, not the app.
- Web Scan no longer counts disabled task-list checkboxes that are hidden from
  assistive technology as unlabeled form inputs. It also excludes syntax-highlighted
  code blocks from inline-style density.
- Code Scan recognizes complete two-segment SendGrid keys and ignores
  single-segment fragments.

## [2.0.0] - 2026-10-29

### Added

- `sitecmd gate --outputs <FILE>` writes its verdict and the number of new
  findings to a file for a workflow to read. The verdict is `pass`, `fail`, or
  `inactive`, so automation can distinguish an account that was not graded
  from a passing gate.

### Changed

- `sitecmd init`, `sitecmd scan`, including `--diff`, and `sitecmd watch` no
  longer import project data into a desktop database or launch the desktop
  app. Initialization writes the project configuration, and scans and watch
  runs keep exporting their results into `.sitecmd/`.
- `sitecmd gate`, `sitecmd submit`, `sitecmd deploy`, and the hosted autofix
  job commands exit successfully with a notice when SiteCMD Connect reports
  an inactive account. The gate says it graded nothing, and an autofix run
  leaves nothing to publish. If work already happened before the refusal,
  the notice says its result was not recorded.
- The macOS `sitecmd` binary is now notarized by Apple as well as signed.
  Release packaging requires an accepted notarization, and artifact checks
  verify the binary's online notarization ticket.

### Fixed

- `sitecmd audit` no longer reports environment names that only tests read, or
  that the project's own Cargo build script sets at compile time, as missing
  from `.env.example`. Code Scan now also checks Rust code that follows an
  inline test module or a `'"'` character literal, and no longer reports a
  missing test for a Rust route file with inline tests.
- Code Scan no longer mistakes Cloudflare Worker fetch handlers or asset
  bindings for outbound HTTP calls, raw-HTML sink names in regular
  expressions for executable sinks, or a private-key header without key
  material for a committed secret. ESLint configuration files are no longer
  flagged just for their size.
- Code Scan recognizes Cloudflare rate-limiter binding calls and `logEvent`
  helpers that serialize an event object before writing it. Reading
  an upstream rate-limit response header no longer counts as protecting the
  route with its own rate limit.
- Open-redirect checks in JavaScript and TypeScript pair request fields with
  redirects in the same route handler. A request field in one handler no
  longer implicates an unrelated redirect in another, template destinations
  built from recognized safe values are accepted, and bare `success` or
  `cancel` flags no longer count as redirect destinations.
- Code Scan reads peer requirements from a workspace's covering lockfile,
  so a dependency used as a peer of an imported package is no longer reported
  as unused just because the lockfile is at the workspace root.
- Web Scan reads repeated cache, compression, and security policy header
  lines together. Content Security Policy values containing comma-separated
  policies are evaluated as separate enforced policies, and compression or
  cache directives on later header lines are no longer missed.
- Asset weight, heavy-image, and asset-caching checks report that they could
  not measure the sample when none of the relevant requests received a
  response. Pages with many asset references also use less memory during
  sampling.
- A `robots.txt` response with a server error now fails the check at High
  severity. Rate limiting and bot challenges remain inconclusive. Readable
  rules served as `text/html` are evaluated and produce a warning about the
  content type, and the AI crawler check reports a pass when no recognized
  crawler has a root-wide block.
- The sitemap check rejects bodies that are not valid UTF-8 instead of
  accepting XML whose invalid bytes were replaced during decoding.
- The HTTP/2 check is skipped when the negotiated protocol was not observed,
  instead of treating an unknown protocol as evidence of missing support.
- The missing-page check no longer calls an unread HTTP 404 response body
  minimal. It reports the confirmed status and says the body was not read.
- Hosted autofix briefs keep source excerpts containing carriage returns
  inside their code blocks and encode backticks and line endings in file
  paths, so those values cannot introduce new Markdown sections in the brief.
- Connected commands read the service's problem details and show its refusal
  code and recovery guidance. Submission and deployment errors include the
  server's retry delay when a request is still in progress or rate limited.

### Removed

- `sitecmd init --no-deep-link` has been removed because initialization no
  longer opens the desktop app. Remove the option from scripts; passing it
  now produces an unknown-option error.

### Security

- Updated rustls-webpki and its bundled root certificates past
  RUSTSEC-2026-0381, RUSTSEC-2026-0382 and RUSTSEC-2026-0383, under which
  certificate verification could accept distrusted intermediate certificates.
- The MCP server moves to patched releases of its SDK and of zod, past the
  advisories published against them.

## [1.5.0] - 2026-09-21

### Added

- The `sitecmd` CLI can write template fixes into a checkout.
  `sitecmd autofix apply` sets `X-Content-Type-Options: nosniff` in a Vercel
  project's `vercel.json`, `--only <CHECK_ID>` narrows the run to one check,
  and `--dry-run` prints what it would write without touching the working
  tree. A config that already sets the header for every route is reported as
  satisfied, and one that sets a different value is reported as unsupported
  rather than overwritten.
- `sitecmd autofix locate` prints the identity hash, path, and line of the
  Code Scan findings in a checkout, so a coding agent can name the exact
  occurrence it is fixing. It reads the connection export the site was
  connected with, and `--check <SLUG>` limits the output to one rule.
- `sitecmd autofix run-job` and `sitecmd autofix publish-job` run the two
  halves of a hosted fix job inside GitHub Actions. The first applies the fix,
  installs dependencies, and runs the project's build, leaving a patch and a
  manifest behind; the second reads those on a fresh runner and opens the pull
  request. They are separate commands so the half that runs the project's own
  build never holds a token that can write to the repository.

## [1.4.0] - 2026-09-16

### Added

- The `sitecmd` CLI ships for Linux arm64. `@sitecmd/cli` installs
  `@sitecmd/cli-linux-arm64` on arm64 machines, the standalone installer and
  the GitHub Actions setup action pick the `linux-aarch64` archive, and each
  release publishes it beside the other signed archives.
- Coding agents can aim `start_fix` at one Code Scan finding. The MCP tool
  accepts the `relative_path` and `line` that `get_issue` reports, and when
  that location is missing, ambiguous, resolved, or suppressed it returns an
  error instead of choosing a different occurrence. Leaving both out keeps
  the old behavior, where SiteCMD picks the occurrence.
- Code Scan recognizes FastAPI's `CORSMiddleware` allowing every origin while
  also allowing credentials, including when the wildcard or the credential
  flag comes from a configuration default or a helper that returns `["*"]`.
  A setting guarded so the two can never combine stays quiet.
- Code Scan reports Python code that turns off certificate verification for
  the whole process by replacing `ssl._create_default_https_context` with the
  unverified context.

### Changed

- A fix handed to a coding agent from one Code Scan finding is now about that
  finding alone. The brief names its file and line and says only that
  occurrence has to clear, and verifying it no longer marks every other open
  occurrence of the same check as verified. Each location keeps its own
  attempt, so two findings from one check in the same file can be in progress
  at once, and a finding's "Fix with" button shows the attempt for that
  finding rather than the latest one anywhere under its check.
- Raw-HTML findings are reported per sink, each at its own line. A sanitizer
  now clears only the sink whose value it cleans, where one sanitizer anywhere
  in a file used to excuse every sink in it, and an `innerHTML` assignment of
  any computed value is reported while a complete string literal is not.
  Files with several sinks will show more findings, each pointing at one line.
- An open redirect in a JavaScript or TypeScript route counts as guarded only
  when the guard applies to that redirect's destination: a literal path, an
  allowlist helper, a URL built against a trusted base, or an origin check
  before the redirect. Any `.origin`, `.host`, or `startsWith("/")` elsewhere
  in the file used to silence the finding, so some redirects that were
  excused before are now reported.
- `spawn` and `execFile` calls are reported as shell injection only when they
  pass `shell: true`. Without a shell, arguments reach the program as separate
  values and are never read as shell syntax.

### Fixed

- Code Scan findings that shared a check, a file, and a line, such as two
  unused dependencies reported on the same `package.json` line, were saved as
  a single issue. Each now has its own.
- A database export could leave out recent changes. The export copied the
  database file after asking SQLite to fold in its write-ahead log, which
  cannot finish while another part of the app is reading, so changes still in
  the log were missing from the backup. Exports now use SQLite's backup
  interface, which includes every committed change.
- A `robots.txt` line whose first eight bytes split a multi-byte character
  crashed the sitemap check.
- A coding agent could start a fix through MCP for an issue you had dismissed
  or snoozed. The desktop app now refuses the request and tells the agent to
  read the current issue list.
- `get_fix_prompts` could return an unbounded response: asking for one check
  ignored `limit`, and long prompts had no overall size cap. Responses now stop
  at a fixed size and say when they were shortened.
- Long sessions did more background work than they needed to. The events feed
  kept every event it polled for as long as the page stayed open and now keeps
  one page, and the check that watches project folders for changes could start
  a new pass while the previous one was still reading a large project.

### Security

- Updated rustls, the TLS library behind every HTTPS request the app and the
  CLI make, past RUSTSEC-2026-0285, under which it accepted TLS 1.3 handshake
  messages sent at the wrong encryption level.
- A scan of `localhost` skipped certificate verification for every host it
  contacted, including public sites a local page redirected to or loaded
  assets from. The exception for self-signed certificates now covers loopback
  addresses only.
- The secret that authorizes deleting your uploaded telemetry now lives in the
  OS keychain beside the license key and never enters the app's webview, and
  the short-lived upload token stays in memory. Both used to sit in the
  webview's local storage.
- The MCP server marks project URLs, framework names, and fix prompt metadata
  as untrusted scan data, as it already did for project names and paths, so
  text a scanned site controls cannot pass for instructions to a coding agent.
  A `.sitecmd/config.json` whose site URL is not plain `http` or `https` is
  ignored.

## [1.3.0] - 2026-09-04

### Added

- Scans can target a development server on your own network, such as
  `http://192.168.1.40:8080/`, a container by its service name in CI, or a
  machine on a tailnet. SiteCMD runs as you, on your machine, with your
  network, so a target you name reaches what you can already reach. Only the
  target you name gains that reach: a redirect, a stylesheet, a sitemap entry,
  or any other URL a fetched page chooses still reaches no further than the
  origin you asked for, and link-local addresses stay refused everywhere
  because cloud metadata answers there. The hidden browser keeps the narrower
  loopback boundary, so a private-network scan reports its browser measurements
  as unavailable.

### Changed

- The scan category labeled "Legal" is now "Privacy & Policies". Its checks
  observe what a page shows: whether a privacy notice, terms, accessibility
  statement, consent banner, or tracker is present, and how long a cookie
  lives. They do not determine whether a site meets a legal obligation, and
  every one of those findings already said so in its own words. The label now
  agrees with them, and the scales-of-justice icon that made the same claim
  without words is now a fingerprint. The category id is unchanged, so saved
  scans and issue history carry over untouched.
- Confirmation dialogs for protected actions now name the action in the title
  bar, and the warning icon is reserved for actions that destroy data, revoke
  access, or disclose a secret. Saving an integration used to raise a warning
  triangle headed "Allow Protected Action"; it now reads "Save Integration"
  and asks the same question in the same words. The confirmation itself is
  unchanged, so storing a credential, configuring a webhook, or syncing a
  connected site still needs a native dialog that nothing inside the app can
  answer on your behalf.

### Fixed

- Web links, including Bing setup, open without an extra confirmation dialog.
- Google integration setup stays on the selected service and no longer defaults
  to an unrelated Analytics property or Search Console site.
- Google Analytics and Search Console connections include Google's required
  desktop client credential during sign-in and token refresh.
- A Web Scan's score charged one defect more than once. Open Graph tags, form
  labels, the document language, heading structure, and page-level SEO markers
  are each graded by a Web Scan check and again by a polish signal, and both
  deductions landed even though the issue list already showed them as a single
  finding. A check that reports one row per occurrence, such as one per
  malformed `Set-Cookie` header, also deducted once per row while the dashboard
  score deducted once for the group. Both now charge a defect once, under the
  identity the issue list files it under, so a scan's score and the dashboard's
  agree. Category bars still report what each category observed, and scores on
  affected pages will read a little higher.
- The app and the CLI disagreed about what could be scanned. The app refused a
  private address outright, while the CLI never checked a bare address at all
  and would scan one, yet refused the same machine named by hostname. Both now
  answer the same way, because the scanner validates its target itself rather
  than trusting each entry point to have done it.
- A development server reached by its address on the local network was graded
  as a public production site. It earned a High "served over HTTP" finding
  measured against whatever answered port 443 at that address, and the custom
  404 page and CORS reflection checks had the same gap. Private network
  addresses now count as local, the way a `localhost` or `.test` hostname
  already did.
- Web scans of pages that embed third-party iframes graded the wrong
  document. The hidden browser followed the iframe and measured that page
  instead, producing an accessibility failure, a load time, and a JavaScript
  error that belonged to somebody else's page. It now verifies which document
  it measured and reports the browser layer as unavailable rather than
  reporting a verdict about a different page. Every scan also reported one
  JavaScript error that was SiteCMD's own permission request, not the site's.
- Half the open-redirect probes went unanswered on some sites, taking the
  redirect walk and the www check down with them, because the scan opened all
  of them at once and tripped its own HTTP/2 client's protection. Probes to a
  single origin are now bounded.
- Time to first byte was measured while the scanner's own requests were in
  flight, so a server that accepts connections slowly was blamed for the
  scanner's retries.
- A check that cannot reach a verdict now reports as skipped with the reason
  instead of guessing a warning. A rate-limited 404 probe, an unresolved www
  host, and a partial sitemap read all say what happened.
- A site served only over HTTP now fails the HTTPS check instead of skipping
  it, so an unencrypted site no longer scores well on security.
- Cross-page checks compared pages the scan never really reached: an error
  page could be reported as a duplicate title, and one page reached through
  two URLs was reported as a duplicate of itself.
- Checks matched words inside comments and scripts. A commented-out heading
  counted as a heading, and the words "skip to" in a sentence passed for a
  skip link.
- Sitemap dates written in the shorter standard form were all reported
  invalid, one site had all 1385 flagged. Cloudflare's email-protection link
  was counted as a broken link, and mail signing was reported missing on
  domains that sign through a provider the check never probed.
- A published contact address in structured data was read as a leaked
  password, a form posting to the site's own subdomain was graded by neither
  of the two checks that cover it, and a site whose only analytics is
  cookieless was told it needs a cookie banner.
- Code Scan reported findings for code that was not there: one rule matched
  the words "import" and "export" anywhere in a file, dependencies installed
  from GitHub were called registry mismatches, files a framework installs
  itself were graded as the project's own, and a structured-data block
  excused every raw-HTML sink in its file.
- Coding agents reading SiteCMD through its MCP server could not see
  dependency findings that the score counts, and asking about one was refused
  even though the app itself accepts it.

### Changed

- Cancelling a scan now stops it. The code scan checks for cancellation
  before every file and between stages, the browser analysis abandons its
  wait and releases the hidden browser window, and a cancelled run saves
  nothing and reports nothing. Cancelling and starting again no longer leaves
  the old scan running underneath the new one.
- Ordinary requests ask servers for compressed responses and cap the
  decompressed size, so registry metadata and other large downloads move less
  data. The measurement probes behind the performance checks still fetch raw
  bytes, so transfer sizes and compression headers stay true. Time to first
  byte is now measured the way a browser would see it, with compression
  negotiated, so that number can shift once for origins that compress on the
  fly.
- The "Fix with" handoff to a coding agent no longer shows the system's Allow
  Protected Action dialog. It only opens the agent's app with the prompt
  staged in its composer; nothing runs until you send it there.
- Web scans on Linux no longer run the browser layer, so Core Web Vitals and
  accessibility analysis report as unavailable there. The Linux webview gives
  SiteCMD no private-network subresource filter, and the app now refuses to
  load a page in it rather than expose the local network. Every other check
  still runs.

### Fixed

- Long scans no longer reload every open finding for the whole site after
  each page. The projection asks only for the routes the page covered.
- Sitemap imports run in one transaction. A refused row keeps the previous
  list instead of leaving a partial or empty one, and the refresh reports the
  error instead of claiming success.
- The code scan compiled its request-variable matchers once per evaluation
  instead of once per file, which took a 40 KB route file tens of seconds. It
  now takes milliseconds.
- Multi-page scans download each shared stylesheet once per scan instead of
  once per page. A stylesheet that timed out is still retried on the next
  page; only a definite refusal is remembered for the rest of the scan.
- Opening one scan's details fetches only that run's findings instead of
  every run in the execution.
- The MCP server matched suppression patterns with a regex that a short
  pattern could stall for seconds. Matching now takes time linear in the
  pattern and path, and scan comparison loads history once instead of three
  times.
- The dashboard kept one full code scan report per project in memory for the
  life of the app, including deleted projects. The cache is bounded and
  clears on deletion and when a newer scan lands.
- The scan-scope picker, sitemap settings, and issue Locations lists page
  their rows the way the Issues list does, so a site with thousands of pages
  no longer mounts every row at once.
- The startup bundle gate missed part of the eager graph and reported a false
  pass. It now walks every static import, including the boot stylesheet, and
  the page guide panel, command palette, scan summary, add-project, and
  telemetry consent overlays, and the scan completion handlers load on
  demand to keep startup under budget.
- The scan progress percent no longer sprints, freezes, and leaps. It was
  mapped straight onto check counts, so ninety in-memory checks filled half
  the ring in the first second, the network-bound origin checks then held it
  flat for anything from one to thirteen seconds, then leapt to the end. One
  time-aware model now owns the number for the overlay ring, the jobs tray,
  and the system tray: every event sets a floor, the estimate drifts toward
  the end of the current phase between events, each step of a full scan fills
  its own ring, and the number never moves backward within a step.
- The scan form offers accessibility analysis again. The axe-core pass is on
  by default for web scans, with a switch to skip it for a quicker run, and
  the first baseline scan of a new project includes it so later runs compare
  like for like. The option had been wired to a paid gate that no longer
  existed, so no desktop scan could run it.
- Browser analysis now delivers Core Web Vitals, the browser build, and axe
  results again. The analyzer read every result back through the window
  title, which Tauri only updates from the page when asked, so each read
  silently timed out and every scan recorded the browser layer as having run
  with nothing to show for it.
- Accessibility results and Core Web Vitals now cross from the scanned page in
  chunks. The platform truncates a document title to 1000 characters, so a
  full axe report written into one title never parsed and the pass timed out
  after 20 seconds; a Web Vitals payload carrying several JavaScript errors
  was lost the same way.
- Accessibility analysis no longer takes fifteen seconds a page. The hidden
  analyzer window was timer-throttled as a background tab, on macOS by WebKit
  and on Windows by Chromium, and axe-core schedules its rule batches through
  timers. The analyzer now switches the throttle off before the page loads,
  so axe finishes in well under a second and the page under measurement runs
  at its normal speed.

### Security

- The hidden analyzer webview removes the WebRTC and WebTransport interfaces
  from every frame before a scanned page's scripts run, closing the one path a
  page had around the private-network subresource rules on macOS and Windows.
- The PageSpeed API key is no longer captured as a tracing span field. No
  shipped build wrote it to a log file, because span fields are only forwarded
  at trace level and the app never logs at that level.

## [1.2.0] - 2026-09-01

### Added

- The web scan now flags meta refresh redirects and timed reloads, and asks
  for review when a single page carries more than a thousand links.
- Code Scan reports a test suite that exists but never runs automatically, when
  CI or a commit hook runs other quality commands and skips the tests.
- Code Scan reports a checked-in git hook that was never installed in the
  scanned clone, so the hook config promises a guardrail it does not provide.

### Changed

- Project hygiene checks (tests, linter, CI workflow, commit hooks, and
  .gitignore) now cover static sites, single-page apps, and Composer-based PHP
  projects that have no server routes, instead of only apps with API routes.
  A static site with no tests is reported as Low rather than Medium.
- A missing or decorative commit hook is now Medium when no CI workflow runs
  the project's build, lint, or tests, since the hook would be the only
  automated gate. It stays Low when CI already enforces those checks.
- npm's default `echo "Error: no test specified"` script, and any script that
  only echoes or exits, no longer counts as a test, lint, or build command.
- CI and hook commands for PHP (Pint, PHPStan, PHPUnit, Pest, `composer test`),
  Python (tox, nox, pyright), and task runners are recognized as quality gates.
- A page with several H1 headings, or none, is now reported as an SEO issue,
  matching how search consoles classify it. The accessibility check keeps
  reviewing heading order.
- The Issues list drops the web/code scan filter. One category filter now covers
  findings from both scanners, a search box narrows the list by title, and the
  list pages twenty issues at a time.
- The Issues list and Code Scan results share one pager with numbered page links.
  Previous and Next sit beside the numbers and are hidden at the ends rather than
  shown as dead controls.

### Fixed

- Adding a project folder that runs on DDEV, Lando, Docksal, or a `.test`
  hostname now labels the detected URL as Local instead of listing it as
  another production site.
- Code findings in the Issues list now name their category, such as Database or
  Architecture, instead of every row reading "Code".
- Issue history no longer claims an issue regressed after a deploy when the
  issue had never passed. A regression now requires an earlier verified pass.

## [1.1.1] - 2026-08-31

### Changed

- Fix guides and MCP scan comparisons now use plain words instead of
  emoji, so status and severity read the same everywhere they are quoted.
- The hosted service is now named SiteCMD Connect, replacing the retired
  "Founder Beta" branding in the app and documentation.
- New and resolved counts in scan summaries now come from exact issue
  lifecycle tracking across the whole run, instead of per-check estimates.

### Fixed

- A scan that cannot finish everything it was asked to run now reports as
  partially complete and names what fell short, instead of presenting a partial
  run as a clean one. New, resolved, and regression counts are withheld from a
  partial run rather than compared against full history.
- Scheduled scan notifications no longer report a regression when the two runs
  did not cover the same ground. A run whose in-app browser or accessibility
  layer did not execute is compared only against runs with the same coverage.
- The scan history limit set in Settings now applies to scans started from the
  app, which previously kept the built-in default instead.
- Automatic dependency refreshes no longer record an update as applied when
  verification did not observe it, and previously recorded inferred entries
  are removed.
- The MCP server now reports a clear health error when the desktop database
  schema is newer than it supports, instead of failing unpredictably.

## [1.1.0] - 2026-08-25

### Added

- The MCP server can now drive the whole fix loop: `start_fix` opens a fix
  attempt, `run_scan` triggers a scan, and a desktop heartbeat tells the agent
  whether the app is running. `request_scan` is now `how_to_rescan` (the old
  name still works).
- The CLI gained unified gate flags across `audit`, `scan`, `check`, and
  `gate`, SARIF output for code-scanning integrations, and audit baselines.
- A false-positive report form and accuracy labels, so a wrong finding can be
  reported from the issue itself.
- Every release now publishes signed checksums and build provenance: a
  minisign-signed `SHA256SUMS` beside the artifacts and on the GitHub
  Release, with verification steps in the README.
- The first run walks through connecting an AI editor, with manual MCP setup
  instructions for every supported editor.
- The Issues page explains how each issue affects the SiteCMD Score.

### Changed

- Backend errors shown in the app are now plain-language messages with a next
  step, instead of raw error text.
- Fix guides and first screens open with plain-English leads.
- Dialogs, toasts, and navigation follow accessibility expectations: correct
  focus handling, screen-reader announcements, visible focus rings, and
  reduced-motion support across the app.

### Fixed

- The installer script refuses truncated downloads and version downgrades,
  and compares release versions strictly.
- Scan traffic is harder to abuse: the analyzer blocks private-network
  subresources, API responses are size-bounded, git metadata is read with
  hostile repository configuration neutralized, and credentials that never
  migrated to the OS keychain are refused instead of silently used.

## [1.0.0] - 2026-08-21

### Added

- Initial public release of SiteCMD. The desktop app scans websites and linked
  codebases for security, performance, SEO, accessibility, compliance, and
  configuration issues, ranks them by real risk, and hands the fix to the
  editor or coding agent you already work in.
- The complete local workbench is free: scanning, scan history, issue
  correlation, reports, and fix guidance all run on this machine, and nothing
  leaves it unless a site is explicitly connected.
- The connected service enters founder beta: hosted scheduled scans, alert
  email and webhooks, and shareable reports for connected sites, comped for
  the beta cohort.
- An MCP server so AI editors can read scan results and fix briefs directly.
- A CLI (`sitecmd`) for scanning and CI quality gates.
