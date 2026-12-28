import { sitecmdArtifactFailures } from "./guardrail-sitecmd-artifact-rules.mjs";
import { releaseWorkflowSafetyFailures } from "./guardrail-release-workflow-rules.mjs";
import { stripNonCode } from "./guardrail-source-text.mjs";
import { tracingInstrumentAttributes } from "./guardrail-text-utils.mjs";

export function runtimeBoundaryFailures(
  read,
  listFiles,
  extraRoots = [],
  { releaseWorkflow = true } = {},
) {
  const failures = [];
  const check = (condition, message) => {
    if (!condition) failures.push(message);
  };

  const nativeRustFiles = ["apps/desktop/src-tauri/src", ...extraRoots].flatMap((dir) =>
    listFiles(dir, (file) => file.endsWith(".rs")),
  );
  const unsafeTracingFields = [];
  const unsafeTracingFieldNames = [
    "raw",
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "credential",
    "authorization",
    "database_url",
    "db_url",
    "path",
    "src_path",
    "dest_path",
    "source_path",
    "project_path",
    "project_root",
    "root",
    "env_file_path",
    "working_dir",
    "dir",
    "url",
    "site_url",
    "page_url",
    "env_url",
    "environment_url",
    "monitor_url",
    "sitemap_url",
  ];
  for (const file of nativeRustFiles) {
    for (const attribute of tracingInstrumentAttributes(stripNonCode(read(file), file))) {
      const text = attribute.text.toLowerCase().replace(/\s+/g, "");
      const skipped = /skip\(([^)]*)\)/.exec(text)?.[1].split(",") ?? [];
      const recorded = text.includes("skip_all")
        ? []
        : attribute.parameters.filter((name) => !skipped.includes(name));
      const hasUnsafeTracingField = unsafeTracingFieldNames.some(
        (field) =>
          recorded.includes(field) ||
          new RegExp(`(?:fields\\(|,)[%?]?${field}[=,)]`).test(text.replace(/skip\([^)]*\)/, "")),
      );
      if (hasUnsafeTracingField) unsafeTracingFields.push(`${file}:${attribute.line}`);
    }
  }
  check(
    unsafeTracingFields.length === 0,
    `tracing::instrument fields must not record raw or secret-like values; use skip(...) and log parsed safe metadata instead: ${unsafeTracingFields.join(", ")}`,
  );

  const releaseWorkflowFailures = releaseWorkflowSafetyFailures(read, { releaseWorkflow });
  check(
    releaseWorkflowFailures.length === 0,
    `Release workflow guardrails failed: ${releaseWorkflowFailures.join("; ")}`,
  );
  failures.push(...sitecmdArtifactFailures(read, listFiles));

  const packageJson = JSON.parse(read("package.json"));
  const guardrailTestSweep = packageJson.scripts?.["guardrails:repo:test"] ?? "";
  check(
    packageJson.scripts?.test?.includes("pnpm run guardrails:repo:test") &&
      guardrailTestSweep.startsWith("vitest run ") &&
      guardrailTestSweep.split(/\s+/).includes("tools/scripts"),
    "Repo guardrails must run the full tools/scripts vitest sweep from root pnpm test.",
  );

  return failures;
}
