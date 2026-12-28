import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { expect, it, onTestFinished } from "vitest";

import {
  readJobs,
  runCommand,
  scalar,
  workflowFields,
  workflowJobSteps,
} from "./lib/guardrail-workflow-yaml.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const CURRENT = "release@example.test ssh-ed25519 AAAAcurrent";
const RETIRED = 'release@example.test Valid-Before="20260101" ssh-ed25519 AAAAretired';

function verifyTag(signers) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "sitecmd-tag-gate-"));
  onTestFinished(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, ".github"));
  fs.mkdirSync(path.join(root, "bin"));
  fs.writeFileSync(path.join(root, ".github/allowed-signers"), `# Signers\n${signers}\n`);
  // Stands in for Git: keeps the signer list that the gate tells it to trust.
  fs.writeFileSync(
    path.join(root, "bin/git"),
    '#!/bin/sh\nif [ "$1" = config ]; then cp "$4" "$RUNNER_TEMP/trusted"; fi\n',
    { mode: 0o755 },
  );
  const workflow = fs.readFileSync(path.join(ROOT, ".github/workflows/release.yml"), "utf8");
  const step = workflowJobSteps(readJobs(workflowFields(workflow)))
    .get("tag-gate")
    .find((candidate) => scalar(candidate.get("name")) === "Verify signed tag");
  const run = spawnSync("bash", ["-c", runCommand(step)], {
    cwd: root,
    encoding: "utf8",
    env: {
      PATH: `${path.join(root, "bin")}:${process.env.PATH}`,
      RUNNER_TEMP: root,
      TAG_NAME: "v1.2.3",
      ALLOWED_SIGNERS: signers,
    },
  });
  const trusted = path.join(root, "trusted");
  return {
    status: run.status,
    stdout: run.stdout,
    trusted: fs.existsSync(trusted) ? fs.readFileSync(trusted, "utf8") : null,
  };
}

it("trusts no retired key for a new release", () => {
  // Bug: Git compares valid-before with the tag's own date, which whoever holds the key chooses.
  expect(verifyTag(`${RETIRED}\n${CURRENT}`)).toMatchObject({ status: 0, trusted: `${CURRENT}\n` });
  const onlyRetired = verifyTag(RETIRED);
  expect(onlyRetired).toMatchObject({ status: 1, trusted: null });
  expect(onlyRetired.stdout).toContain("lists only retired keys");
});
