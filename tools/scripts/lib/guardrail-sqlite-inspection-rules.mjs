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
  const inspect = rustFunctionBody(inspection, "inspect_local_sqlite_file") ?? "";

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
    orderedBefore(inspect, "open_project_file(project.directory(), relative)", "std::io::copy(") &&
    inspect.includes("database.take(SQLITE_INSPECTION_MAX_BYTES + 1)") &&
    inspect.includes("tempfile::NamedTempFile::new_in(temporary.path())") &&
    inspect.includes("let path = copy.into_temp_path()") &&
    inspect.includes("SQLITE_OPEN_READ_ONLY") &&
    inspect.includes("Connection::open_with_flags(&path, flags)") &&
    targets.includes("rejects_sqlite_network_and_device_prefixes") &&
    targets.includes("dot_root_rejects_unlisted_sqlite") &&
    targets.includes("security_regression_rejects_absolute_sqlite_paths_outside_project") &&
    targets.includes("security_regression_rejects_sqlite_symlinks_that_escape_project") &&
    tests.includes("sqlite_inspection_reads_the_verified_file_not_a_swapped_link")
  ) {
    return [];
  }
  return [
    "Code Scan local SQLite inspection must stay bounded to the linked project directory and reject symlink escapes.",
  ];
}
