# Runtime commands

The runtime's `cli` module holds what each `sitecmd` command does. The binary in
`../../crates/cli/` parses arguments and calls these functions; this module reads and writes
the scanned project's .sitecmd folder, talks to the connected service, and prints reports.

## Code map

- `mod.rs`: project .sitecmd/config.json reads and writes, the site that `--url`, `--env` or the
  config names for `scan` and `watch`, quiet exit on a broken Unix standard stream,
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
- `autofix/`: `sitecmd autofix apply` for local templates and `sitecmd autofix locate` for finding identities.
- `login.rs`, `login/`, `credential_store.rs`, `credential_store/`: `sitecmd login` and `logout`,
  and per-origin token storage in the keyring or a private file.
- `connect.rs`, `connect_repo.rs`, `connect_workflow.rs`, `connect_secrets.rs`:
  interactive repository approval, baseline, CI token issuance, and secret provisioning.
- `export.rs` and `export/`: the artifacts a full local scan writes to the project's .sitecmd
  folder. last-scan.json, the baseline, comes first, then issues.md, issues.json, and rules.md.
- `saved_scan.rs`: reads and writes last-scan.json, and records its digest in the user's storage
  folder.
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
  reads use the engine answer size limit. Baseline reads may follow parent directory links. Report
  writes follow links only above the project and the working directory. Both refuse a linked file
  name. The report can't replace the baseline file. `gate --outputs` and `engine info --save` use
  the same writer.
- **Check.** Installed pre-push hooks run when the work-tree root has a .sitecmd directory, and
  `--install` refuses a work tree without one. A strict check passes as a first run only where this CLI
  saved no scan. It stops when the saved scan is of another site or page, was replaced or removed, or
  when the new baseline can't be saved. It names every new issue, even when the severity gate fails.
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
  nor a publish watermark. Both resolve an abbreviated commit to a single full SHA before
  requesting a GitHub Actions witness. An authority mismatch points to the chosen workflow.
  The gate sends its candidate to Connect for comparison against the site's baseline.
  Submit and gate report incomplete coverage to stderr before sending a snapshot. Both name the
  committed paths and the library-like files that Code Scan skipped, the gate in its summary.
  `gate --outputs` also says whether coverage was complete.
- **Login.** A device code is approved in the dashboard and the token is stored for that origin.
  Interrupted saves remove only the bearer that the interrupted login revoked.
- **Logout.** Revoke the tokens from every readable store and remove each matching local copy
  under the credential lock when a storage directory is configured. Report signed-out copies,
  concurrent replacements, and stores that still need attention.
- **Connection setup.** `connect` confirms the workflow, shows it with the default branch, and says that
  SiteCMD receives both and the repository's name before
  requesting a code. On incomplete coverage, it warns with reasons and up to 20 skipped file paths. The approved
  `rotation` decision sets the coverage outcome and the success message. It reports withheld routes
  from the baseline receipt. Both secret values go through the person's GitHub CLI on stdin after
  express consent or are displayed once for manual setup. GitHub CLI calls have deadlines and
  can fall back to manual setup. The CLI reports provisioning after both
  writes or manual confirmation. A rotation takes effect on the first CI request authenticated by
  the replacement token.

## Invariants

- Command errors are sanitized; production code here never uses `.map_err(|e| e.to_string())`,
  and never constructs a reqwest client: `/tools/scripts/audit/forbid-adhoc-rust-patterns.sh`.
- Gate summaries, submit and deploy receipts, and refusals pass service text through
  `clean_service_text` in `../terminal_text.rs`, which strips control and bidirectional formatting
  characters and breaks up CI workflow commands. Gate summaries also collapse backtick runs. See
  `gate_summary_strips_controls_and_collapses_split_backtick_runs` in `connected.rs` and
  `service_receipts_cannot_inject_workflow_commands_or_terminal_controls` in
  `connected_submit_tests.rs`.
- Text from the project's own files is cleaned before it is printed: parse errors, environment names,
  package.json values, saved findings, fix prompts, and file names. See
  `config_errors_do_not_print_terminal_controls` in `mod.rs` and
  `a_saved_finding_cannot_drive_the_terminal` in `fix.rs`.
- The audit reads the project's .sitecmd/config.json without following links. See
  `a_linked_config_is_refused_without_following_the_link` in `audit_suppressions.rs`.
- Scan artifacts use the shared bounded readers and atomic writer:
  `/tools/scripts/lib/guardrail-sitecmd-artifact-rules.mjs`.
  `fix_refuses_a_linked_scan_cache` in `fix.rs` checks linked reads.
  `artifact_writer_refuses_a_linked_config_directory` and
  `artifact_writer_replaces_the_link_without_changing_its_target` in `export/artifacts.rs`
  check linked writes.
- On Unix, the search for .sitecmd in parent folders skips a folder that belongs to neither the
  current user nor the owner of the working directory. On Windows, it ends at the top folder of a
  repository that Git accepts, or else at the working directory. See
  `a_search_without_owners_stays_in_the_repository` in `mod.rs`. When it finds no folder, a hosted scan
  creates .sitecmd in the working directory, or saves nothing if that name is already taken. It
  checks the owner again when it saves. See `config_folder_of_another_user_is_not_trusted` in
  `mod.rs`, `a_hosted_scan_never_falls_back_to_a_folder_the_search_refused` in `hosted/tests.rs`,
  and `a_folder_that_another_user_created_during_the_scan_is_refused` in `hosted/report.rs`.
- The saved scan counts only where this user's CLI wrote it: `saved_scan.rs` compares its digest with
  the record kept outside the project, so a last-scan.json from a clone counts as no scan. See
  `a_scan_that_arrived_with_a_clone_is_not_used` in `saved_scan.rs` and
  `check_ignores_a_scan_that_came_with_the_repository` in `../../crates/cli/tests/local_scan.rs`.
- `connect` refuses an approval for another site than the one it asked for. See
  `connect_approval_fields_cannot_inject_terminal_output_or_invalid_keys` in `connect_tests.rs`.
- A baseline and a suppression that matches a `severity` accept nothing more severe than they name,
  because a fingerprint counts findings and a new one can take an accepted one's place. See
  `a_baseline_does_not_accept_a_more_severe_finding` in `publication_regressions.rs` and
  `a_suppression_with_a_severity_does_not_accept_a_worse_finding` in `audit_suppressions.rs`.
- Suppressions stop the audit when Git's index holds another spelling of .sitecmd/config.json or of a
  folder above it, which a disk that ignores case would open instead, or a submodule in its place. A
  Windows short name such as `SITECM~1` counts as another spelling. On a disk that ignores case, they also
  stop it when Git can't read the index. See
  `suppressions_stop_when_git_holds_another_spelling_of_their_file` and
  `suppressions_stop_when_git_holds_another_spelling_of_their_folder` in `audit_suppressions.rs`.
- `autofix` refuses a `--path` that goes through a link inside a checkout. See
  `a_link_in_the_checkout_does_not_choose_the_folder` in `autofix/mod.rs`.
- `init` follows no link in the folder, a dangling one included. See
  `init_refuses_linked_and_oversized_package_metadata` in `../../crates/cli/tests/no_desktop_handoff.rs`.
- A verify command never contains a check ID, because a site chooses part of some IDs. See
  `a_verify_hint_carries_no_shell_text_from_the_site` in `export.rs`.
- The repository root that `connect`, `gate`, and `connected --submit` use must contain the folder
  they started from and be its nearest folder with a `.git` entry. `check --install` applies the same
  rule. See `a_repository_cannot_name_another_folder_as_its_root` in `connect_repo.rs`.
- The text report counts the suppressions that match no `severity`. See
  `a_suppression_without_a_severity_is_pointed_out` in `audit_tests.rs`.
- A report path that enters the checkout through a link from outside gets the same checks as any other.
  See `an_absolute_audit_output_inside_the_project_refuses_a_linked_parent` in `audit_tests.rs`.
- An expired suppression outranks the audit baseline, so `--fail-on` counts its findings again. See
  `standin_an_expired_suppression_fails_the_threshold_despite_the_baseline` in `audit_tests.rs`.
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
- GitHub CLI output is discarded during secret provisioning. The fake GitHub CLI tests check
  the arguments, environment, stdin, and both confirmation paths.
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
- Connection exports carry the site metadata and fingerprint key without service credentials.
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
- GitHub Actions OIDC uses the shared credentialed HTTPS transport. The person's GitHub CLI
  handles repository secret writes when invited by `sitecmd connect`.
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
