# Code Scan host and scan core

The runtime's `core` module is the host side of Code Scan: it walks a project within budgets,
gathers the facts the engine module may ask for, answers the module's wants from the project,
and turns the module's report into source-free output. It also holds fix-template support, Git
access, and the Web Scan vocabulary.

## Code map

- `audit/`: Code Scan entry points. `audit/mod.rs` runs an audit; `audit/audit_session.rs` drives
  the module session; `audit/session_host.rs` and `audit/session_host/` answer wants and build the
  report; `audit/fingerprints.rs` holds versioned occurrence fingerprints; `audit/publication.rs`
  holds the source-free projections for output that leaves the terminal; `audit/report_format.rs`
  and `audit/report_views.rs` render the formats.
- `project_listing.rs` and `project_listing/`: the bounded inventory of a project tree.
  Root and directory-read errors describe the operation and OS error without the path.
- `scan_scope.rs`: ignore and scope decisions for the walker.
- `safe_fs.rs`, `filesystem.rs`: scoped file access and bounded reads.
- `atomic_write.rs`: atomic replacement for scan artifacts and autofix.
- `engine_facts/`: host facts offered to the session: file inventory, npm manifests and
  lockfiles, Git hook activation, path presence, and local database offers. A remote database
  target is described only by a fixed host class, never its host, name or credentials.
- `engine_io.rs`: `ProjectIo`, the `HostIo` implementation that answers wants from the project.
- `database_targets.rs` and `database_targets/`: local database discovery from dotenv files,
  used only with `--inspect-local-databases`.
- `database_snapshot/`: read-only SQLite and PostgreSQL schema snapshots for offered targets.
  SQLite inspects tables with a root b-tree page and refuses virtual tables and views, so no module or
  expression of the file's own runs outside a generated column.
- `fix_templates/`: host support for template fixes: host detection, file writers, the
  package manifest reader, and symlink checks. `fixes.rs` adapts fix text and template requests
  to the module.
- `git.rs`: hardened Git commands for tracked-file checks and checkout provenance, and the hook and
  top folders that `check --install` uses.
- `git_reach.rs`: whether a checkout's own Git files would send Git to a network path. Git doesn't run in
  such a checkout, or in one whose Git files can't be read. Git's own parser reads each config file, with
  includes off, so this can't read a file differently than Git does. A relative path in a setting counts
  from the Git folder and from the checkout's top folder, because Git uses both. On Windows, a link counts
  as a network path.
- `code_provenance.rs`: checkout identity at the audit boundary.
- `scan_types.rs`: Web Scan results; it re-exports the protocol vocabulary.
- `normalized_scan/code.rs`: builds the Code Scan coverage manifest from the rule inventory and the audit's coverage gaps.
- `localhost.rs`: local environment helpers.
- `test_support.rs`, `postgres_test_support.rs`: fixtures behind the `test-support` feature.

## Entry points

- `audit/mod.rs`: `audit_project(root, options)` runs a Code Scan. The CLI supplies its
  interrupt and evaluation time through `audit_with_interrupt_at`. Connected snapshots also
  receive the wire report through `connected_audit_at`, and the audit budget tests can observe engine file reads.
- `project_listing::list_project`: the validated project walk.
- `engine_io::ProjectIo`: passed to `sitecmd_engine_host::wants::answer`.

## How it works

1. `list_project` walks the root, skipping the directories in the engine host's
   `walker_pruning`, and charges every visited entry against the traversal budget before applying
   scope, byte, and depth limits. It records unlisted file indices once for inventory and dependency
   discovery. It keeps the pruned folders, nested repositories, and links that are in Git's index,
   so reports can name them. An audit stops the walk at its deadline or on an interrupt.
2. `engine_facts::session_request` builds the `SessionBegin` request and the file offers. With
   `--inspect-local-databases` it charges dotenv bytes and 64 bytes per retained key against the
   shared text budget and offers local database targets. The engine reads example env files
   through its own file requests. Framework probes share a separate entry limit for directories
   omitted by the walker. Reaching the probe limit stops the scan with an incomplete coverage
   error.
3. `audit/audit_session.rs` begins an `Audit` task and loops: each want is answered through
   `ProjectIo`, and `AnalyzeFiles` wants go to the module's per-file workers, until `Done`.
   An oversized single-file worker answer returns a scan error with the file's coverage entry. The
   module drops source files past `AUDIT_MAX_FILES` without reporting them, so the session records
   them as coverage gaps.
4. `audit/session_host/report.rs` checks the report against the module's rule inventory and builds the
   `CodeScanReport`, resolving coverage refusals to project-relative paths. JSON lists affected
   paths and refusal reasons, and the other report formats summarize the reasons. Formats and
   published projections carry the rule, file, and line, never source text.

## Invariants

- Host reads go through the shared bounded readers, fact imports follow an explicit allowlist,
  and autofix uses only public engine host and protocol APIs:
  `/tools/scripts/lib/guardrail-code-scan-host-boundary.mjs`.
- File collection caps directory entries, bytes, and depth. See
  `traversal_budget_counts_directories_and_skipped_entries` and
  `list_project_passes_the_configured_file_and_depth_limits_to_the_walker` in
  `project_listing_tests.rs`. The tests in `audit/budget_tests.rs` check the configured
  text budget across local, connected, and file-observing audits, and the remaining allowance
  after preflight.
- Project detection uses scoped, bounded metadata reads. The host boundary lint covers the
  fix-template readers and Code Scan inventory. See
  `metadata_offers_do_not_read_past_the_byte_limit` in `audit/metadata_offer_tests.rs`,
  `package_json_refuses_linked_and_oversized_manifests` in `fix_templates/package_manifest.rs`,
  and `host_detection_refuses_linked_and_oversized_vercel_configs` in `fix_templates/hosts.rs`.
- Dependency manifests and lockfiles share a byte allowance. See
  `npm_lockfile_offers_obey_the_dependency_byte_limit` in `engine_io_tests.rs` and
  `listed_and_offered_dependencies_share_a_cumulative_read_budget` in
  `../../crates/engine-host/src/wants_tests.rs`.
- Code Scan wire issues and reports omit source excerpts. See
  `code_issue_wire_output_omits_source_excerpts` and
  `code_scan_report_wire_output_omits_source_excerpts` in `../../crates/protocol/src/code_scan.rs`.
- `core` never references `crate::commands`: `/tools/scripts/lib/guardrail-core-layering-rules.mjs`.
- No reqwest client is constructed here: `/tools/scripts/audit/forbid-adhoc-rust-patterns.sh`.
- PostgreSQL inspection reaches only loopback hosts or local sockets, and remote targets are
  refused: the tests in `database_targets.rs` and `engine_io_tests.rs`. A host is compared exactly as
  the driver gets it, `localhost` never reaches the resolver, and a socket can't be a link. Only the
  host, port, user, password, database and TLS mode of a project's URL reach the server, without
  control characters. See `a_connection_keeps_only_the_settings_it_needs`. The password goes only to
  the first address that answers: `a_password_goes_only_to_the_first_server_that_answers` in
  `database_snapshot/postgres.rs`.
- Migration tables are read through `TABLESAMPLE`, which PostgreSQL refuses for a view, so no function
  of another role runs: `postgres_live_runs_no_view_named_like_the_migration_table` in
  `engine_io_tests.rs`.
- Row security is off for PostgreSQL inspection, so a table with another role's policy ends the
  inspection instead of running it: `postgres_live_runs_no_policy_of_another_role` in
  `engine_io_tests.rs`.
- One database's inspection ends after `DATABASE_INSPECTION_TIMEOUT` (30 seconds) or the remaining
  audit time, whichever is shorter. `a_silent_postgres_server_times_out` in
  `database_snapshot/postgres.rs` checks that expiry closes the socket, and
  `a_query_stops_at_the_deadline` in `database_snapshot/sqlite_tests.rs` checks a running query.
- SQLite resolves scoped paths through the opened project directory after refusing network and
  device prefixes. Discovery includes ignored databases beneath the project root and refuses
  oversized databases. Inspection opens the database and any adjacent WAL without following links,
  copies both into a private directory under one byte limit, and inspects the copy read-only.
  It checks the size and modification time of the opened database around the copy and compares
  the WAL generation before copying and after staging. It retries once when either input
  changes and skips inspection if the retry is unstable. It removes the copies when inspection
  ends. Snapshot directories start with `sitecmd-sqlite-v1-`. The next SQLite inspection uses the
  owner marker and exclusive lease to reclaim abandoned copies. Unix audits print one notice when
  other users can write to the temporary directory and the sticky bit is unset. See
  `sqlite_discovery_does_not_offer_an_oversized_database` in `engine_io_tests.rs`.
  The inspection keeps at most `SQLITE_INSPECTION_MAX_TEXT_BYTES` of text.
  Tests in `database_snapshot/sqlite_tests.rs` cover that limit, the combined WAL budget, growth compared
  with pre-copy metadata, and refusal of writes through the inspection connection. Path scope
  tests live in `database_targets.rs`.
- Path-kind probes and metadata offers resolve links through the opened project directory. The
  `path_classification_refuses_absolute_symlink_targets` test in `project_listing_tests.rs` and
  `a_metadata_link_with_an_absolute_target_is_not_offered` in `audit/metadata_offer_tests.rs`
  pin this boundary. A link target must be spelled as on disk, because another spelling, such as a
  Windows short name, can hide a private dotenv file.
- An ignore rule applies only to files outside Git's index, as in Git. The walker enters an ignored
  directory that holds tracked files and lists only those. The comparison ignores letter case and
  Unicode form, as case-insensitive disks do. The index is read once, when something first asks for
  it, and also answers the module's tracking requests. It's also read in a checkout that another user
  owns. If Git can't read it, a notice says that every ignore rule applies, and the report has a
  coverage gap for Git's index. Outside a Git repository, a notice says that matching files are
  skipped. See `an_ignore_rule_does_not_hide_a_tracked_file`,
  `an_index_with_another_spelling_still_counts_as_tracked`, and
  `an_unreadable_index_is_a_coverage_gap` in `project_listing_tests.rs`.
- Committed paths that the walk skips are named in every report format, folders and unfetched
  submodules before links. JSON lists all of them in `committedPaths`, and the other formats name the
  first 12. They leave coverage
  complete, because an incomplete scan can't confirm a fix and many projects commit such a folder.
  See `committed_paths_that_the_walk_skips_are_named` in `project_listing_tests.rs` and
  `each_report_format_names_the_committed_paths_it_skipped` in `audit/report_format.rs`.
- Once the module has asked for as many files as its limit allows, every other file but media is a
  coverage gap. So is a source file that the module left out for its size. See
  `files_past_the_source_limit_are_named` in `audit/unread_sources.rs`.
- A source file that no rule analyzed, because it looks like a library or because of its name, is listed
  in `skippedScopes` and leaves coverage complete. `audit/unread_sources.rs` shares the host's
  source extension list through `sitecmd_engine_host::wants::is_source_file` and keeps the
  list of skipped names. The Wasm stand-in keeps its own copy of the source extensions.
  Keep these lists in sync with the module. See
  `every_source_file_that_the_module_leaves_out_is_in_the_report` in `audit/report_tests.rs`, which runs
  with the stand-in and the pinned module.
- A Git LFS pointer and a dotenv file that can't be read as text are coverage gaps. See
  `a_git_lfs_pointer_is_not_the_file` and `a_dotenv_file_that_no_check_reads_is_a_coverage_gap` in
  `engine_io_tests.rs`.
- A backslash is part of a file's name everywhere but on Windows. See
  `a_backslash_in_a_file_name_is_not_a_folder` in `project_listing_tests.rs`.
- Fingerprints count a rule's findings in a file from the least severe to the worst, so a new and worse
  finding can't take the place of one that a baseline or suppression accepts. See
  `a_suppression_accepts_the_least_severe_findings_first` in `../cli/audit_suppressions.rs`.
- SARIF locations are percent-encoded: `a_sarif_location_names_the_file_that_was_scanned` in
  `audit/report_format.rs`.
- Report formats that a person reads escape control characters and break up CI workflow commands.
  Markdown formats write paths in a code span that the path can't close. See
  `a_file_name_cannot_leave_its_code_span_or_start_a_workflow_command` in `audit/report_format.rs`.
- An unavailable Git index is a host refusal for both path and file-offer tracking requests.
  See `git_index_read_failure_does_not_answer_untracked` in `engine_io_tests.rs`.
- Checkout identity reads only HEAD. Provenance skips `git status` for a checkout that configures a
  Git filter locally, so such a checkout reads as not clean, including LFS checkouts with a
  locally installed filter, nbstripout, and git-crypt. For other checkouts it includes untracked
  files even when local Git config hides them. It ignores submodule worktree changes and still
  reads a moved submodule commit as dirty. See `checkout_with_a_configured_filter_never_requests_status`,
  `untracked_source_is_dirty_when_status_hides_untracked`, and
  `a_clean_checkout_with_a_submodule_stays_clean` in `git_tests.rs`.
- Hardened Git commands permit no transport, bundle address or credential helper, whatever the
  repository's own config allows. A partial
  clone with a missing object reads as not clean, and its tracked files can read as unavailable.
  See `a_repository_cannot_allow_a_transport` in `git_tests.rs`.
- `git` and `gh` are looked up only in the absolute folders of PATH, because they start in the checkout.
  See `a_program_is_never_looked_up_in_the_checkout` in `git_tests.rs`.
- Git uses a bare repository only where a command names it, so files planted in an ordinary folder
  can't stand in for a repository. See `a_planted_bare_repository_is_not_used` in `git_tests.rs`.
  Git before 2.38 doesn't have this setting.

## Testing

From `/apps/desktop/src-tauri`, with the stand-in built and the environment from `../../AGENTS.md`:

```bash
cargo test --locked -p sitecmd-runtime core::
cargo check --locked -p sitecmd-runtime --features test-support
```

The live PostgreSQL test is ignored by default. To run it, point `SITECMD_POSTGRES_TEST_URL` at a
localhost maintenance database and run
`cargo test --locked -p sitecmd-runtime postgres_live -- --ignored`.

## Boundaries

- The engine module, through `sitecmd-engine-host`: the module decides findings, and this module
  decides what the module may read. `/docs/engineering/engine-boundary.md` walks through it.
- The want and fact types come from `../../crates/protocol/src/engine_abi/`.
- `../cli/` calls the audit entry points and builds connected snapshots from the findings.

## Guide triggers

- `audit/mod.rs`
- `audit/audit_session.rs`
- `audit/session_host.rs`
- `audit/publication.rs`
- `project_listing.rs`
- `engine_io.rs`
- `engine_facts/mod.rs`
- `safe_fs.rs`
- `scan_scope.rs`
- `database_targets.rs`
- `database_snapshot/sqlite.rs`
- `database_snapshot/sqlite_scratch.rs`
- `git.rs`
