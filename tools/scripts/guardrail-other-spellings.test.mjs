import { expect, it } from "vitest";
import {
  expectGuardrailFailure,
  mustMutate,
  readFixtureFile,
  rules,
  writeFixtureFile,
} from "./guardrail-test-support.mjs";
import { connectedServicePayloadFailures } from "./lib/guardrail-sync-payload-rules.mjs";
import { runtimeBoundaryFailures } from "./lib/guardrail-runtime-boundary-rules.mjs";
import { walkProdLines } from "./lib/guardrail-rust-rules.mjs";

const SRC = "apps/desktop/src-tauri/src";
const PROTOCOL = "apps/desktop/src-tauri/crates/protocol/src";
const WORKSPACE = "pnpm-workspace.yaml";
const OWNERS = ".github/CODEOWNERS";
const boundary = ({ read, listFiles }) => runtimeBoundaryFailures(read, listFiles);
const payload = ({ read, exists, listFiles }) =>
  connectedServicePayloadFailures(read, exists, listFiles);

const append = (file, text) => (fixture) =>
  writeFixtureFile(fixture, file, `${readFixtureFile(fixture, file)}\n${text}\n`);
const replace = (file, before, after) => (fixture) =>
  writeFixtureFile(fixture, file, mustMutate(readFixtureFile(fixture, file), before, after));

const TRACING = "must not record raw or secret-like values";
const FIELD = "never sync";
const RENAMES = "renames a wire field";
const KEY = "ProjectFingerprintKey";
const OCCURRENCE = "struct CiCodeOccurrence {";
const PAYLOAD = `${PROTOCOL}/sync/payload.rs`;
const CI = `${SRC}/connected_ci.rs`;

// Bug: each rule matched one spelling, so the same change written another way passed.
it.each([
  [
    "an imported instrument attribute",
    boundary,
    append(`${SRC}/time.rs`, "#[instrument(fields(token = 1))]\nfn a() {}"),
    TRACING,
  ],
  [
    "a recorded argument",
    boundary,
    append(`${SRC}/time.rs`, "#[tracing::instrument]\nfn a(count: u8, password: &str) {}"),
    TRACING,
  ],
  [
    "a recorded argument after an array",
    boundary,
    append(
      `${SRC}/time.rs`,
      "#[tracing::instrument]\nfn a<F: Fn(u8) -> u8>(key: [u8; 32], password: &str) {}",
    ),
    TRACING,
  ],
  [
    "a shorthand field",
    boundary,
    append(`${SRC}/time.rs`, "#[tracing::instrument(skip_all, fields(%token))]\nfn a() {}"),
    TRACING,
  ],
  [
    "a field after an index",
    boundary,
    append(`${SRC}/time.rs`, "#[tracing::instrument(fields(n = a[0], token = 1))]\nfn a() {}"),
    TRACING,
  ],
  [
    "a crate-visible wire field",
    payload,
    append(PAYLOAD, "struct A {\n    pub(crate) line_number: u32,\n}"),
    FIELD,
  ],
  [
    "a renamed wire field",
    payload,
    append(PAYLOAD, 'struct A {\n    #[serde(rename = "file_path")]\n    place: u32,\n}'),
    RENAMES,
  ],
  [
    "a wire field that is renamed when it's written",
    payload,
    append(
      PAYLOAD,
      'struct A {\n    #[serde(rename(serialize = "file_path"))]\n    place: u32,\n}',
    ),
    RENAMES,
  ],
  [
    "a renamed field on a CI type",
    payload,
    replace(
      CI,
      OCCURRENCE,
      `${OCCURRENCE}\n    #[serde(rename(serialize = "file_path"))]\n    pub place: u32,`,
    ),
    RENAMES,
  ],
  [
    "a local field on a CI type",
    payload,
    replace(CI, OCCURRENCE, `${OCCURRENCE}\n    pub line_number: u32,`),
    "is local-only data",
  ],
  [
    "a local field between strings that look like a test module",
    payload,
    replace(
      CI,
      OCCURRENCE,
      `${OCCURRENCE}\n#[doc = "#[cfg(test)] mod t {"]\npub line_number: u32,\n#[doc = "}"]`,
    ),
    "uses unaudited wire type",
  ],
  [
    "a serializer named after another list",
    payload,
    replace(CI, OCCURRENCE, `#[serde(bound(serialize = ""), into = "Raw")]\n${OCCURRENCE}`),
    "overrides its wire serializer",
  ],
  [
    "a serializable key",
    payload,
    append(`${PROTOCOL}/sync/fingerprint.rs`, `impl serde::Serialize for ${KEY} {}`),
    `must never make ${KEY} serializable`,
  ],
  [
    "a printable key",
    payload,
    append(`${PROTOCOL}/sync/fingerprint.rs`, `impl fmt::Display for ${KEY} {}`),
    `must never give ${KEY} a Display impl`,
  ],
  [
    "a file read behind a string that looks like a test module",
    rules.sitecmdArtifactFailures,
    append(
      `${SRC}/cli/rules.rs`,
      'const A: &str = "\n#[cfg(test)]\nmod t {";\nfn a() { std::fs::read(".sitecmd/config.json"); }',
    ),
    "must use the shared bounded readers",
  ],
  [
    "a later line without an owner",
    rules.codeOwnerSafetyFailures,
    append(OWNERS, "/.github/workflows/"),
    "CODEOWNERS must give /.github/workflows/ to @brambleworks.",
  ],
  [
    "a quarantine exclusion",
    rules.supplyChainSafetyFailures,
    append(WORKSPACE, 'minimumReleaseAgeExclude:\n  - "left-pad"'),
    "minimumReleaseAgeExclude",
  ],
  [
    "an unquoted override",
    rules.supplyChainSafetyFailures,
    append(WORKSPACE, "overrides: # pins\n  left-pad: 1.0.0"),
    "overrides.left-pad) needs a justification",
  ],
  [
    "an inline override",
    rules.supplyChainSafetyFailures,
    append(WORKSPACE, 'overrides: { "left-pad": "1.0.0" }'),
    "must write overrides as an indented block",
  ],
  [
    "an environment name in capitals",
    rules.releaseArtifactSafetyFailures,
    replace(".github/workflows/ci.yml", "  static:\n", "  static:\n    environment: NPM-Publish\n"),
    "may use the npm-publish environment",
  ],
])("finds %s", (_name, rule, mutate, message) => {
  expectGuardrailFailure(rule, mutate, message);
});

it("keeps reading production code after a test module on one line", () => {
  // Bug: the brace count started on the next line, so everything after `mod x {}` counted as a test.
  const seen = [];
  walkProdLines("#[cfg(test)]\nmod x {}\nlet a = b.unwrap();\n", (line) => seen.push(line));
  expect(seen).toContain("let a = b.unwrap();");
});
