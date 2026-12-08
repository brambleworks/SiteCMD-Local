import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

import { git as runGit, isPatchLevel, lastReleaseTag } from "./check-release-bump.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const SCRIPT = path.join(ROOT, "tools/scripts/check-release-bump.mjs");

describe("isPatchLevel", () => {
  it("recognises a patch-only advance", () => {
    expect(isPatchLevel("1.3.1", "1.3.2")).toBe(true);
  });

  it("rejects minor and major advances", () => {
    expect(isPatchLevel("1.3.1", "1.4.0")).toBe(false);
    expect(isPatchLevel("1.3.1", "2.0.0")).toBe(false);
  });
});

describe("against real git state", { timeout: 30_000 }, () => {
  const made = [];

  afterEach(() => {
    while (made.length) fs.rmSync(made.pop(), { recursive: true, force: true });
  });

  function makeRepo() {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "release-bump-"));
    made.push(dir);
    const git = (...a) => execFileSync("git", a, { cwd: dir, encoding: "utf8" });
    git("init", "--quiet");
    git("config", "user.email", "test@example.com");
    git("config", "user.name", "Test");
    git("config", "commit.gpgSign", "false");
    git("config", "tag.gpgSign", "false");
    return { dir, git };
  }

  function write(dir, rel, contents) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, contents);
  }

  it("returns no revision when an optional Git probe misses", () => {
    // Bug: A missing Git revision can abort a release signal probe.
    const { dir } = makeRepo();
    expect(runGit(["rev-parse", "--verify", "HEAD"], { cwd: dir, allowFailure: true })).toBe("");
  });

  it("refuses a patch when a private release signal fires after the last tag", () => {
    // Bug: A patch release can ignore a private signal from the range since the last tag.
    const { dir, git } = makeRepo();
    write(dir, "README.md", "seed\n");
    git("add", "-A");
    git("commit", "--quiet", "-m", "seed");
    git("tag", "-m", "Release v1.0.0", "v1.0.0");

    write(
      dir,
      "package.json",
      JSON.stringify({
        name: "release-bump-fixture",
        private: true,
        scripts: { "private:release-signals": "node release-signals.mjs" },
      }),
    );
    write(
      dir,
      "release-signals.mjs",
      `import assert from "node:assert/strict";
assert.deepEqual(process.argv.slice(2), ["v1.0.0", "HEAD"]);
console.log(JSON.stringify([{
  rule: { label: "Module category changed", why: "The report changes for users" },
  evidence: ["A check moved to another category"],
}]));
`,
    );
    git("add", "-A");
    git("commit", "--quiet", "-m", "add release signal");

    expect(lastReleaseTag("HEAD", { cwd: dir })).toBe("v1.0.0");
    const run = spawnSync(process.execPath, [SCRIPT, "patch"], {
      cwd: dir,
      encoding: "utf8",
    });
    expect(run.status, run.stderr).toBe(1);
    expect(run.stderr).toContain('"patch" refused: v1.0.0..HEAD is at least a minor.');
    expect(run.stderr).toContain("Module category changed (The report changes for users):");
    expect(run.stderr).toContain("A check moved to another category");
    expect(run.stderr).toContain("Use `pnpm release minor`, or override on the record with");
  });

  it("allows a patch when the obsolete migration path changes", () => {
    const { dir, git } = makeRepo();
    write(dir, "README.md", "seed\n");
    git("add", "-A");
    git("commit", "--quiet", "-m", "seed");
    git("tag", "-m", "Release v1.0.0", "v1.0.0");

    write(dir, "apps/desktop/src-tauri/src/db/migrations/010_thing.sql", "SELECT 1;\n");
    git("add", "-A");
    git("commit", "--quiet", "-m", "touch obsolete migration path");

    const run = spawnSync("node", [SCRIPT, "patch", "--from", "v1.0.0"], {
      cwd: dir,
      encoding: "utf8",
    });
    expect(run.status).toBe(0);
    expect(run.stdout).toMatch(/no minor-level signals/);
  });
});
