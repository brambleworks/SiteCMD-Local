import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { expect, it } from "vitest";
import { realRead } from "./guardrail-test-support.mjs";
import {
  readJobs,
  runCommand,
  scalar,
  workflowFields,
  workflowJobSteps,
} from "./lib/guardrail-workflow-yaml.mjs";

const workflow = workflowFields(realRead(".github/workflows/release.yml"));
const upload = workflowJobSteps(readJobs(workflow))
  .get("publish-release")
  ?.find(
    (step) =>
      scalar(step.get("name")) === "Upload immutable release objects without executing them",
  );
if (!upload) throw new Error("Release workflow is missing the immutable upload step.");
const bytes = "verified archive contents";

const aws = String.raw`#!/usr/bin/env bash
set -euo pipefail
case "$1 $2" in
  's3api head-object')
    echo head >> "$CALLS"
    echo 'Could not connect to the endpoint URL' >&2
    exit 254
    ;;
  's3 cp')
    if [[ "$3" == s3://* ]]; then
      echo get >> "$CALLS"
      cp "$REMOTE" "$4"
    else
      echo overwrite >> "$CALLS"
      cp "$3" "$REMOTE"
    fi
    ;;
  's3api put-object')
    echo put >> "$CALLS"
    shift 2
    condition=
    body=
    while (( $# )); do
      case "$1" in
        --body) body=$2 ;;
        --if-none-match) condition=$2 ;;
      esac
      shift 2
    done
    [[ "$condition" == '*' ]] || exit 91
    if [[ "$SCENARIO" == transport ]]; then
      echo 'Could not connect to the endpoint URL' >&2
      exit 254
    elif [[ -f "$REMOTE" ]]; then
      printf '%s' "$UPLOAD_ERROR" >&2
      exit 254
    fi
    cp "$body" "$REMOTE"
    ;;
  *) exit 92 ;;
esac
`;

const preconditionFailed =
  "\nAn error occurred (PreconditionFailed) when calling the PutObject operation: At least one of the pre-conditions you specified did not hold.\n";
const enhancedErrors = new Map([
  [
    "matching enhanced PreconditionFailed",
    "\naws: [ERROR]: An error occurred (PreconditionFailed) when calling the PutObject operation: At least one of the pre-conditions you specified did not hold.\n",
  ],
  [
    "matching enhanced numeric 412",
    "\naws: [ERROR]: An error occurred (412) when calling the PutObject operation: Precondition Failed\n",
  ],
]);

it.each([
  ["absent", null, 0, "put\n"],
  ["matching", bytes, 0, "put\nget\n"],
  ["different", "existing release bytes", 1, "put\nget\n"],
  ["transport", "existing release bytes", 254, "put\n"],
  ["matching enhanced PreconditionFailed", bytes, 0, "put\nget\n"],
  ["matching enhanced numeric 412", bytes, 0, "put\nget\n"],
])("publishes the %s release object without overwriting it", (scenario, initial, status, calls) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "sitecmd-release-upload-"));
  try {
    const remote = path.join(root, "remote");
    const callLog = path.join(root, "calls");
    fs.mkdirSync(path.join(root, "publication"));
    fs.writeFileSync(path.join(root, "aws"), aws, { mode: 0o700 });
    fs.writeFileSync(path.join(root, "archive"), bytes);
    if (initial !== null) fs.writeFileSync(remote, initial);
    const hash = createHash("sha256").update(bytes).digest("hex");
    fs.writeFileSync(
      path.join(root, "publication", "upload-plan.tsv"),
      `archive\tv2.0.0/fixture.tar.gz\t${hash}\n`,
    );
    const result = spawnSync("bash", ["-c", runCommand(upload)], {
      cwd: root,
      encoding: "utf8",
      env: {
        ...process.env,
        PATH: `${root}:${process.env.PATH}`,
        R2_ACCOUNT_ID: "fixture",
        RUNNER_TEMP: root,
        REMOTE: remote,
        CALLS: callLog,
        SCENARIO: scenario,
        UPLOAD_ERROR: enhancedErrors.get(scenario) ?? preconditionFailed,
      },
      timeout: 10_000,
    });

    expect(result.status, result.stderr).toBe(status);
    expect(fs.readFileSync(callLog, "utf8")).toBe(calls);
    expect(fs.readFileSync(remote, "utf8")).toBe(initial ?? bytes);
    if (scenario === "different")
      expect(result.stdout).toContain("already exists with different bytes");
    if (scenario === "transport") expect(result.stderr).toContain("Could not connect");
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

it.each([
  ["1.9.0", 0, "a newer release"],
  ["1.10.0", 0, "a rerun of the current release"],
  ["1.10.0-rc.1", 0, "the final version after its release candidate"],
  ["1.11.0", 1, "a rerun of an old release"],
  ["null", 1, "an unreadable answer"],
])("with clients on %s, exits %i for %s", (latest, status) => {
  // Bug: rerunning an old release's job moved every client back to that version.
  const advance = workflowJobSteps(readJobs(workflow))
    .get("publish-release")
    .find((step) => scalar(step.get("name")) === "Advance the production release manifest");
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "sitecmd-advance-"));
  try {
    fs.writeFileSync(
      path.join(root, "curl"),
      `#!/bin/sh
case "$*" in
  *POST*) echo post >> "$CALLS" ;;
  *audience=*) echo '{"value":"test"}' ;;
  *) echo "{\\"latest_version\\":\\"$LATEST\\"}" ;;
esac
`,
      { mode: 0o755 },
    );
    const calls = path.join(root, "calls");
    const result = spawnSync("bash", ["-c", runCommand(advance)], {
      cwd: root,
      encoding: "utf8",
      env: {
        PATH: `${root}${path.delimiter}${process.env.PATH}`,
        CALLS: calls,
        LATEST: latest,
        VERSION: "1.10.0",
        ACTIONS_ID_TOKEN_REQUEST_URL: "https://token.invalid/?a=b",
        ACTIONS_ID_TOKEN_REQUEST_TOKEN: "test",
      },
    });
    expect(result.status, result.stderr).toBe(status);
    expect(fs.existsSync(calls)).toBe(status === 0);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
