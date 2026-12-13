const { test } = process.env.VITEST ? await import("vitest") : await import("node:test");
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const rust = "apps/desktop/src-tauri/";
const read = (path) => readFileSync(rust + path, "utf8");

// Both CLI output and the canary must use the format table owned by the enum.
test("the CLI canary and audit share the format table", () => {
  assert.match(read("src/cli/publication_tests.rs"), /CodeScanReportFormat::ALL/);
  assert.match(read("src/cli/audit.rs"), /CodeScanReportFormat::ALL/);
});

// Bug M6: digit-only canaries collide with timestamps and identifiers.
test("source canary markers cannot be a timestamp substring", () => {
  const markers = read("src/cli/publication_tests.rs").split("let markers = [")[1].split("];")[0];
  assert.doesNotMatch(markers, /"\d+"/);
});

const rustCanaryCalls = [
  "fixture-evidence.txt",
  "audit_project(root.path(), Default::default())",
  "format_report(report,",
  "run_with_output(",
  "args.output = Some(",
  "std::fs::read_to_string(file)",
  '"reason": markers[0]',
  "fixes::one_fix_text(",
  "FixTextTarget::Code",
  "issue_fingerprint(",
  "connected::audit_checkout(",
  "connected::build_candidate_snapshot(",
  "serde_json::to_string(&snapshot)",
  "ci_submission_body(",
];

function assertRustPublicationCanary(source) {
  for (const required of rustCanaryCalls) {
    assert.ok(source.includes(required), `Rust publication canary must retain ${required}`);
  }
}

test("Rust source canary covers the public publication surfaces", () => {
  // Removing a canary surface can leave a source disclosure undetected.
  const source = read("src/cli/publication_tests.rs");
  assertRustPublicationCanary(source);
  for (const required of rustCanaryCalls) {
    const mutated = source.replaceAll(required, "removed_canary_contract");
    assert.throws(() => assertRustPublicationCanary(mutated), { name: "AssertionError" });
  }
});
