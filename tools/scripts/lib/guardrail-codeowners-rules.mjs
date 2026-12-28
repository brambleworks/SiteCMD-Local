const REQUIRED_PATTERNS = [
  "/.github/",
  "/renovate.json",
  "/pnpm-lock.yaml",
  "/pnpm-workspace.yaml",
  "/LICENSE",
  "/NOTICE",
  "/THIRD_PARTY_NOTICES",
  "/THIRD_PARTY_DEPENDENCIES.json",
  "/THIRD_PARTY_LICENSES.txt",
  "/SECURITY.md",
  "/install.sh",
  "/engine.lock",
  "/tools/scripts/",
  "/apps/desktop/src-tauri/Cargo.toml",
  "/apps/desktop/src-tauri/Cargo.lock",
  "/apps/desktop/src-tauri/deny.toml",
  "/apps/desktop/src-tauri/rust-toolchain.toml",
  "/apps/desktop/src-tauri/build_config.rs",
  "/apps/desktop/src-tauri/crates/runtime/",
  "/apps/desktop/src-tauri/src/runtime.rs",
  "/apps/desktop/src-tauri/src/network_policy.rs",
  "/apps/desktop/src-tauri/crates/protocol/src/network_class.rs",
  "/apps/desktop/src-tauri/crates/protocol/src/database_env.rs",
];

export function codeOwnerSafetyFailures(read) {
  const source = read(".github/CODEOWNERS");
  const entries = source
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#"))
    .map((line) => line.split(/\s+/));
  const ownedPatterns = new Set(entries.map(([pattern]) => pattern));
  const missing = REQUIRED_PATTERNS.filter((pattern) => !ownedPatterns.has(pattern));
  const failures = [];
  if (missing.length > 0) {
    failures.push(
      `CODEOWNERS must protect every release, dependency, network and privacy boundary: ${missing.join(", ")}`,
    );
  }
  // GitHub takes the last line that matches, so one line without this owner can undo the others.
  for (const [pattern, ...owners] of entries) {
    if (owners.join(" ") !== "@brambleworks") {
      failures.push(`CODEOWNERS must give ${pattern} to @brambleworks.`);
    }
  }
  return failures;
}
