import { functionBodyContains, rustFunctionBody } from "./guardrail-rust-function.mjs";
import { orderedBefore } from "./guardrail-text-utils.mjs";

export function sqliteInspectionFailures(read) {
  const core = "apps/desktop/src-tauri/src/core";
  const targets = read(`${core}/database_targets.rs`);
  const discovery = read(`${core}/database_targets/discovery.rs`);
  const inspection = read(`${core}/database_snapshot/sqlite.rs`);
  const filesystem = read(`${core}/safe_fs.rs`);
  const tests = read(`${core}/engine_io_tests.rs`);
  const candidate = rustFunctionBody(targets, "sqlite_candidate_path") ?? "";
  const inspect = rustFunctionBody(inspection, "inspect_local_sqlite_file_with_hook") ?? "";
  const snapshot = rustFunctionBody(inspection, "copy_sqlite_snapshot") ?? "";
  const copy = rustFunctionBody(inspection, "copy_sqlite_file") ?? "";

  if (
    targets.includes("project_root.canonicalize()") &&
    targets.includes("open_project_dir(&root)") &&
    !targets.includes("candidate.canonicalize()") &&
    functionBodyContains(targets, "scoped_sqlite_path", ".strip_prefix(project_root)") &&
    functionBodyContains(targets, "scoped_sqlite_path", "directory.canonicalize(relative)") &&
    orderedBefore(candidate, "path_value.as_bytes()", "Path::new(path_value)") &&
    discovery.includes("scoped_sqlite_path(&candidate, audit_root, listing.root(), directory)") &&
    discovery.includes("open_project_file(directory, &path)") &&
    discovery.includes("metadata.len() <= SQLITE_INSPECTION_MAX_BYTES") &&
    functionBodyContains(filesystem, "project_path", ".open_dir_nofollow(component)") &&
    functionBodyContains(filesystem, "open_file_nofollow", ".follow(FollowSymlinks::No)") &&
    functionBodyContains(
      filesystem,
      "open_project_file",
      "open_file_nofollow(&parent, name, false)",
    ) &&
    inspect.includes("open_project_parent(project.directory(), relative)") &&
    orderedBefore(snapshot, "open_project_file(parent, name)", "copy_sqlite_file(&database,") &&
    functionBodyContains(inspection, "open_live_wal", "open_project_file(parent, name)") &&
    orderedBefore(snapshot, "read_wal_generation(&mut wal)", "copy_sqlite_file(&database,") &&
    orderedBefore(snapshot, "copy_sqlite_file(&database,", "let after = database.metadata()?") &&
    orderedBefore(snapshot, "let after = database.metadata()?", "copy_sqlite_file(&wal,") &&
    snapshot.includes("let mut remaining = SQLITE_INSPECTION_MAX_BYTES") &&
    snapshot.includes("before.len() != after.len() || before.modified()? != after.modified()?") &&
    snapshot.includes("copy_sqlite_file(&wal, temporary.path(), &mut remaining)") &&
    snapshot.includes("read_wal_generation(copy.as_file_mut())? != Some(expected)") &&
    snapshot.includes(".persist_noclobber(wal_path(&path))") &&
    snapshot.includes("current_generation != copied_generation") &&
    copy.includes("!metadata.is_file() || metadata.len() > *remaining") &&
    copy.includes("source.take(*remaining + 1)") &&
    copy.includes(".checked_sub(copied)") &&
    copy.includes("tempfile::NamedTempFile::new_in(directory)") &&
    inspect.includes("SQLITE_OPEN_READ_ONLY") &&
    inspect.includes("Connection::open_with_flags(&path, flags)") &&
    targets.includes("rejects_sqlite_network_and_device_prefixes") &&
    targets.includes("dot_root_rejects_unlisted_sqlite") &&
    targets.includes("security_regression_rejects_absolute_sqlite_paths_outside_project") &&
    targets.includes("security_regression_rejects_sqlite_symlinks_that_escape_project") &&
    inspection.includes("sqlite_inspection_sees_schema_committed_only_to_the_wal") &&
    inspection.includes(
      "sqlite_inspection_retries_a_restarted_wal_and_refuses_repeated_restarts",
    ) &&
    inspection.includes(
      "sqlite_inspection_retries_when_the_main_file_changes_without_a_visible_wal",
    ) &&
    tests.includes("sqlite_inspection_reads_the_verified_file_not_a_swapped_link")
  ) {
    return [];
  }
  return [
    "Code Scan local SQLite inspection must stay bounded to the linked project directory and reject symlink escapes.",
  ];
}
