import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

import { git as runGit, isPatchLevel } from "./check-release-bump.mjs";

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
