# Runtime commands

The runtime's `cli` module holds what each `sitecmd` command does. The binary in
`../../crates/cli/` parses arguments and calls these functions; this module reads and writes
the scanned project's .sitecmd folder, talks to the connected service, and prints reports.

## Code map

- `mod.rs`: project .sitecmd/config.json reads and writes, quiet exit on a broken Unix standard stream,
  and `ConnectStop`, which turns a Connect refusal into a command result.
- `scan.rs`, `lane.rs`, `local_redirects.rs`: `sitecmd scan`. `lane.rs` picks the local or hosted
  lane and confines local fetches to loopback. Local text output strips control characters from
  issue titles and stack summaries.
- `hosted/`: the account, request, polling, and report flow for public sites on the hosted scanner.
- `arguments.rs`: shared option value reading and diagnostics. A long option can't supply the
  preceding option's value. Diagnostics omit supplied values, and command usage errors point to
  `--help`.
- `audit.rs`, `audit_suppressions.rs`, `audit_interrupt.rs`: `sitecmd audit`, its report formats,
  baselines, the suppressions in the project's .sitecmd/config.json, and cooperative handling of
  SIGINT, SIGTERM, and SIGHUP in Unix audits. It preserves inherited ignored signals.
- `rules.rs`: `sitecmd rules`. `engine.rs`: `sitecmd engine info`.
- `autofix/`: `sitecmd autofix apply` and the `prepare-job`, `build-job`, and `publish-job` stages
  used by GitHub Actions. `autofix/staged_build.rs`
  defines the staged tree and result formats. `autofix/github_api.rs` calls api.github.com;
  `autofix/exit_check.rs` checks the text sent to GitHub against the file answers.
- `login.rs`, `login/`, `credential_store.rs`, `credential_store/`: `sitecmd login` and `logout`,
  and per-origin token storage in the keyring or a private file.
- `connect.rs`, `connect_repo.rs`, `connect_seal.rs`: `sitecmd connect`, which warns about
  incomplete coverage before requesting approval and writes `SITECMD_CONNECTION` to GitHub
  Actions secrets after dashboard approval.
- `connected.rs`: checkout audits and `sitecmd gate`. `connected_submit.rs` runs
  `sitecmd connected --submit`, its `--dry-run` preview, and `sitecmd deploy`. A governing
  submission without an OIDC witness stops at the first deployment head read, before the audit.
- `init.rs`, `fix.rs`, `watch.rs`, `check.rs`: `sitecmd init`, `fix`, `watch`, and `check`.
- `export.rs` and `export/`: the artifacts a full local scan writes to the project's .sitecmd
  folder, including last-scan.json, issues.md, issues.json, and rules.md.
- `impact.rs`, `output.rs`: impact classification and terminal-only suppression details.

## Entry points

`pub` functions called from `../../crates/cli/src/main.rs` and its dispatch files, such as
`scan::run`, `audit::run_audit_with_output`, `autofix::run`, `connected::run_gate`,
`connected_submit::run_submit`, `connected_submit::run_deploy`, `fix::run`, `watch::run`,
`check::run`, and `init::run`.

## How it works

- **Init.** The URL prompt returns a usage error at end of input and directs the caller to
  `sitecmd init <url> --yes`.
- **Scan.** `lane::Target::resolve` resolves the URL. A local-development origin whose addresses
  are all loopback takes the local lane: the page is fetched through the loopback client and the
  engine module evaluates it. Anything else takes the hosted lane, which needs a signed-in token
  and reads or requests a scan through the connected service. Local diffs require a baseline
  for the requested URL. Local JSON diffs use the hosted report shape. A full local scan
  outside JSON mode writes the .sitecmd artifacts. Hosted diffs read the latest report before
  starting a new scan. If comparison fails after a new report is read, the command still
  prints and exports that report and exits with the comparison error. A read-only diff requires
  a cached report for the confirmed predecessor.
- **Audit.** `audit.rs` validates an optional baseline before `crate::core::audit`, applies
  suppressions, renders the chosen format, and reports whether `--fail-on` was crossed. Baseline
  reads use the engine answer size limit. Baseline reads and absolute report paths may follow
  parent directory links. Relative report paths stay below the working directory and refuse
  linked parents. Both baseline reads and report writes refuse a linked file name.
- **Check.** Installed pre-push hooks run when the work-tree root has a .sitecmd directory. Strict
  local checks start a new baseline when a native artifact has no matching URL digest.
  The severity gate uses `--fail-on` or the project config’s `fail_on` value.
- **Fix.** For a local finding, `fix.rs` prints the engine module's prompt. For a hosted finding,
  it reads that one check's guide from the connected service when it runs; hosted reports save
  issues without guides.
- **Watch.** Hosted polling tracks waiting and running scans. An unfinished scan holds the
  pagination cutoff for up to 24 hours from its request time. Local polling reports changes
  to the open check IDs or their severity counts.
- **Connected and gate.** Submit, connect, and gate build snapshots from checkout audits in
  memory. Submit and gate default to the Git repository root and require an explicit
  `--path` to resolve to that root. Submit resolves the root before contacting Connect.
  `sitecmd connected --submit --dry-run` prints the CI payload without contacting Connect.
  CI commands read `SITECMD_CONNECTION` by default or use `--connection-env` or
  `--connection-export`.
  Submit and deploy reject a selected publish authority with neither a current deployment
  nor a publish watermark. An authority mismatch points to the workflow selected for this site.
  The gate sends its candidate to Connect for comparison against the site's baseline.
  Submit and gate report incomplete coverage to stderr before sending a snapshot.
- **Login.** A device code is approved in the dashboard and the token is stored for that origin.
  Interrupted saves remove only the bearer that the interrupted login revoked.
- **Logout.** Revoke the tokens from every readable store and remove each matching local copy
  under the credential lock when a storage directory is configured. Report signed-out copies,
  concurrent replacements, and stores that still need attention.
- **Connection setup.** `connect` builds a candidate before requesting a code. On incomplete
  coverage, it warns on stderr with reasons and up to 20 skipped file paths, then requests the
  code. After approval, the server's `rotation` decision sets the coverage outcome and the
  recovery and success messages. Unread files don't establish absence. On rotation, groups
  with only previous-version occurrences stop appearing as open when the key takes effect.
  It reports a nonzero withheld-route count from the baseline receipt to stderr before
  provisioning the connection secret. Secrets token requests,
  GitHub public key reads, and secret writes retry transient failures. The old key stays active until the
  provisioning report commits. The failed-write and unconfirmed-report messages explain the CI
  impact and ask users to retry once the staged attempt expires. GitHub refusals keep their
  recovery messages. A pending CI token write leaves setup successful and prints that SiteCMD
  will write `SITECMD_CI_TOKEN` automatically.

## Invariants

- Command errors are sanitized; production code here never uses `.map_err(|e| e.to_string())`,
  and never constructs a reqwest client: `/tools/scripts/audit/forbid-adhoc-rust-patterns.sh`.
- Gate summaries strip control and bidirectional formatting characters from server text before
  collapsing backtick runs. See `gate_summary_strips_controls_and_collapses_split_backtick_runs`
  in `connected.rs`.
- Scan artifacts use the shared bounded readers and atomic writer:
  `/tools/scripts/lib/guardrail-sitecmd-artifact-rules.mjs`.
  `fix_refuses_a_linked_scan_cache` in `fix.rs` checks linked reads.
  `artifact_writer_refuses_a_linked_config_directory` and
  `artifact_writer_replaces_the_link_without_changing_its_target` in `export/artifacts.rs`
  check linked writes.
- Local scans cap HTTP response bodies with and without a declared length. See
  `local_fetch_rejects_an_oversized_response_body` and
  `local_fetch_rejects_an_oversized_close_delimited_body` in `lane_tests.rs`.
- Init refuses linked and oversized project metadata. See
  `init_refuses_linked_and_oversized_package_metadata` in
  `../../crates/cli/tests/no_desktop_handoff.rs`.
  The bounded-reader lint guards init's metadata reads in
  `/tools/scripts/lib/guardrail-code-scan-host-boundary.mjs`.
- A URL passed to init becomes the URL prompt's default. End of input at the URL prompt suggests
  `--yes`. End of input at the name prompt uses the detected name. See
  `../../crates/cli/tests/process_exit.rs`.
- Local checks reuse fresh caches keyed by the SHA-256 digest of the normalized requested URL,
  including scans that were redirected. Local diffs use the same digest to select a baseline.
  Text and JSON diffs compare actionable findings through the shared view in `hosted/report.rs`.
  Caches with the old plaintext `requestedUrl` field need a fresh scan. The tests
  `fresh_scan_cache_is_reused_for_the_requested_url_and_same_origin_redirect`,
  `cache_for_a_different_page_on_the_same_origin_requires_a_scan`, and
  `cache_without_a_requested_url_requires_a_scan` in `check.rs` pin the cache contract.
- Autofix brief publication checks the audited location against the project fingerprint key:
  `standin_brief_refuses_a_different_file_for_the_claimed_identity` in
  `autofix/brief_publish.rs` and
  `missing_export_rejects_the_brief_without_requesting_an_issue_token` in
  `autofix/publish_job_tests.rs`.
- Autofix reports structured outcomes to Connect and keeps diagnostics in the caller's logs:
  `artifact_rejection_sends_structured_result_without_manifest_diagnostics` in
  `autofix/publish_job_tests.rs`.
- Prepare claims the job and writes a source-free description of the staged Git tree. Build
  verifies its SHA-256 from the prepare job output, reconstructs it from a clean base checkout,
  and verifies the Git tree ID before install or build. Only that runner runs repository code.
  Publish consumes the build job output as data and verifies the regenerated Git tree against
  the prepared candidate before committing or requesting an installation token. See the staged
  job tests in `autofix/prepare_job_tests.rs` and `../../crates/cli/tests/autofix_stages.rs`.
- Code Scan wire issues and reports omit source excerpts and code lines. See
  `code_issue_wire_output_omits_source_excerpts` and
  `code_scan_report_wire_output_omits_source_excerpts` in `../../crates/protocol/src/code_scan.rs`.
- Autofix uses only the public engine host and protocol APIs:
  `/tools/scripts/lib/guardrail-code-scan-host-boundary.mjs`.
- Autofix stages replacements with the original file mode in the verified parent directory.
  It flushes each replacement and rechecks the target's base hash before renaming it.
- Submit previews audit the checkout without opening a local database.
  `submit_creates_no_local_database` in `connected_submit_snapshot_tests.rs` tests this behavior.
- `SITECMD_TOKEN` never applies to an origin read from repository configuration:
  `credential_store/tests.rs`.
- Connection exports carry the site metadata and fingerprint key without an installation token.
  See `connection_secret_round_trips_without_an_unused_environment_scope` in `../connected_export.rs`.
- Messages that tell the reader to run `sitecmd <name>` name a real subcommand:
  `/tools/scripts/lib/guardrail-cli-surface-rules.mjs`.

## Testing

From `/apps/desktop/src-tauri`, with the stand-in built and the environment from `../../AGENTS.md`:

```bash
cargo test --locked -p sitecmd-runtime cli::
cargo test --locked -p sitecmd-cli
```

Hosted and connected tests use loopback doubles; no account or external network is needed.

## Boundaries

- The connected service: every call goes through `../connected_service.rs`, specified in
  `/docs/engineering/connected-service/connected-protocol-spec.md`.
- GitHub: `connect` and `autofix` call api.github.com, and CI submissions and fix jobs request
  GitHub Actions OIDC tokens. Both use the shared credentialed HTTPS transport and system
  proxy matcher. `connect` seals the export to the repository public key. Autofix publication sends
  patches and issues only to the site's own repository.
- `/.github/actions/sitecmd-gate/` runs `sitecmd gate`; `/README.md` documents every command here.

## Guide triggers

- `mod.rs`
- `scan.rs`
- `lane.rs`
- `audit.rs`
- `audit_interrupt.rs`
- `arguments.rs`
- `connected.rs`
- `connected_submit.rs`
- `credential_store.rs`
- `connect.rs`
- `connect_test_support.rs`
- `login.rs`
- `export.rs`
- `autofix/mod.rs`
- `hosted/mod.rs`
