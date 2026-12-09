import { ENGINE_CRATES } from "./lib/publication-history-rules.mjs";
import { expect, test } from "vitest";
import { realRead, ROOT } from "./guardrail-test-support.mjs";
import { codeScanHostBoundaryFailures } from "./lib/guardrail-code-scan-host-boundary.mjs";
import { overlayIo } from "./lib/repo-overlay-io.mjs";

test.each(ENGINE_CRATES.map((name) => name.replaceAll("-", "_")))(
  "autofix refuses direct imports from %s",
  (crate) => {
    // Bug: Outbound autofix text can rely on a private crate's redaction.
    const file = "apps/desktop/src-tauri/src/cli/autofix/exit_check.rs";
    const message = `Autofix must use public engine host and protocol APIs: ${file}`;
    const original = overlayIo(ROOT, new Map());
    expect(codeScanHostBoundaryFailures(original.read, original.listFiles)).not.toContain(message);
    const io = overlayIo(
      ROOT,
      new Map([[file, `${realRead(file)}\nuse ${crate} as private_crate;`]]),
    );
    expect(codeScanHostBoundaryFailures(io.read, io.listFiles)).toContain(message);
  },
);

test.each([
  ["const id = 'code_scan.rule:src/a.ts';", "must stay rule-level"],
  ["checkId.split(':')", "must not parse or pattern-match canonical Code IDs"],
])("rejects a path in a code check ID (%s)", (source, message) => {
  // Bug: A connected snapshot can carry a source path in a Code Scan check ID.
  const file = "apps/desktop/src-tauri/src/connected_snapshot.rs";
  const io = overlayIo(ROOT, new Map([[file, source]]));
  expect(codeScanHostBoundaryFailures(io.read, io.listFiles).join("\n")).toContain(message);
});

test("allows directory reads through std::fs::read_dir", () => {
  // Bug: The raw-read guardrail can block bounded project directory traversal.
  const file = "apps/desktop/src-tauri/src/cli/init.rs";
  const io = overlayIo(ROOT, new Map([[file, `${realRead(file)}\nuse std::fs::read_dir;`]]));
  expect(codeScanHostBoundaryFailures(io.read, io.listFiles)).toEqual([]);
});

test("PostgreSQL imports stay within the target validator and schema reader", () => {
  // Bug: A PostgreSQL client outside the schema reader can bypass target validation.
  const native = "apps/desktop/src-tauri/src/core";
  const target = `${native}/database_targets.rs`;
  const reader = `${native}/database_snapshot/postgres.rs`;
  const file = `${native}/engine_io.rs`;
  const message = (path) =>
    `Code Scan host fact imports and qualified paths must use the explicit allowlist: ${path}`;
  const io = overlayIo(
    ROOT,
    new Map([
      [target, "use tokio_postgres::Config;"],
      [reader, "use tokio_postgres::Client;"],
      [file, "use postgres::Client;"],
    ]),
  );
  const findings = codeScanHostBoundaryFailures(io.read, io.listFiles);
  expect(findings).not.toContain(message(target));
  expect(findings).not.toContain(message(reader));
  expect(findings).toContain(message(file));
});

test.each([
  ["cli/init.rs", 'fn load() { let _ = std::fs::read("project.json"); }'],
  ["cli/init.rs", "use std::fs::read_to_string;"],
  ["cli/init.rs", "use std::fs::{write, read_to_string};"],
  [
    "core/fix_templates/build_check.rs",
    'fn load() { let _ = fs::read_to_string("project.json"); }',
  ],
  ["core/fix_templates/hosts.rs", 'fn load() { let _ = std::fs::read("project.json"); }'],
  ["core/engine_facts/npm.rs", 'fn load() { let _ = fs::read_to_string("project.json"); }'],
  ["core/engine_facts/inventory.rs", 'fn load() { let _ = std::fs::read("project.json"); }'],
])("rejects an unbounded metadata read in %s (%s)", (relativePath, source) => {
  // Bug: An unbounded read can bypass the shared reader through an imported function.
  const file = `apps/desktop/src-tauri/src/${relativePath}`;
  const original = overlayIo(ROOT, new Map());
  expect(codeScanHostBoundaryFailures(original.read, original.listFiles)).toEqual([]);
  const io = overlayIo(ROOT, new Map([[file, `${realRead(file)}\n${source}`]]));
  expect(codeScanHostBoundaryFailures(io.read, io.listFiles)).toContain(
    `Code Scan host readers must use the shared bounded readers: ${file}`,
  );
});
