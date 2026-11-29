import { rustFunctionBody } from "./guardrail-rust-function.mjs";
import { orderedBefore } from "./guardrail-text-utils.mjs";

// Dependency manifest and lockfile reads can bypass the shared byte limit.
export function nativeUpdateInventoryFailures(read, extraFiles = []) {
  const failures = [];
  const dependencyParserFiles = [
    ...extraFiles,
    // Apply the bounded-read guarantee to lockfile and workspace parsers.
    "apps/desktop/src-tauri/src/core/engine_facts/npm.rs",
  ];
  const unboundedDependencyReaders = dependencyParserFiles.filter((file) =>
    read(file).includes("read_to_string"),
  );
  const host = read("apps/desktop/src-tauri/crates/engine-host/src/wants.rs");
  const answerFile = rustFunctionBody(host, "answer_file") ?? "";
  const readFile = "let bytes = read(limit)";
  if (
    !answerFile.includes("let cap = if dependency {\n        MAX_DEPENDENCY_FILE_BYTES") ||
    !host.includes("dependency_remaining: MAX_DEPENDENCY_READ_BYTES,") ||
    !answerFile.includes(
      "let remaining = if dependency {\n        &mut budget.dependency_remaining",
    ) ||
    !orderedBefore(answerFile, "if size > cap {", readFile) ||
    !orderedBefore(
      answerFile,
      "if *remaining == 0 || size > *remaining {\n        return Err(Refusal::BudgetSpent);",
      readFile,
    ) ||
    !orderedBefore(answerFile, "let limit = cap.min(*remaining);", readFile) ||
    !orderedBefore(answerFile, readFile, "*remaining -= len;") ||
    unboundedDependencyReaders.length > 0
  ) {
    failures.push(
      `Dependency manifests and lockfiles must use the engine host dependency read limit and cumulative allowance: ${unboundedDependencyReaders.join(", ")}`,
    );
  }

  return failures;
}
