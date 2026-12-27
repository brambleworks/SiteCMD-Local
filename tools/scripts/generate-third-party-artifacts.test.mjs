import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";
import { candidateLicenseFiles } from "./lib/license-files.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const inventory = JSON.parse(
  readFileSync(path.join(ROOT, "THIRD_PARTY_DEPENDENCIES.json"), "utf8"),
);

describe("third-party artifact coverage", () => {
  it("lists only the CLI dependency scope", () => {
    // The shipped license artifacts still listed dependencies for removed applications.
    expect(inventory.generatedFrom).toEqual([
      "apps/desktop/src-tauri/Cargo.lock",
      "apps/desktop/src-tauri/Cargo.toml",
      "apps/desktop/src-tauri/crates/cli/Cargo.toml",
    ]);
    expect([...new Set(inventory.packages.flatMap(({ scopes }) => scopes))]).toEqual(["cli-rust"]);
  });

  it("includes every shipped dependency root", () => {
    expect(inventory.generatedFrom).toContain("apps/desktop/src-tauri/crates/cli/Cargo.toml");
    const cliDependency = inventory.packages.find(
      (pkg) => pkg.ecosystem === "cargo" && pkg.name === "env_logger",
    );
    expect(cliDependency?.scopes).toContain("cli-rust");
  });

  it("records license evidence for every production dependency", () => {
    const missing = inventory.packages.filter(
      (pkg) => !pkg.license && (!Array.isArray(pkg.licenseFiles) || pkg.licenseFiles.length === 0),
    );
    expect(missing).toEqual([]);
  });
});

it("refuses a license file outside its package", () => {
  // Bug: A package's `license-file` could name a file in the maintainer's home folder, whose text
  // then went into the published license bundle.
  const root = mkdtempSync(path.join(tmpdir(), "sitecmd-license-"));
  const crate = path.join(root, "crate");
  const secret = path.join(root, "secret");
  const link = path.join(crate, "LICENSE-MIT");
  try {
    mkdirSync(path.join(crate, "docs"), { recursive: true });
    writeFileSync(secret, "private");
    writeFileSync(path.join(crate, "COPYING"), "terms");
    writeFileSync(path.join(crate, "docs", "terms.txt"), "terms");
    const found = (explicit) =>
      candidateLicenseFiles(crate, explicit).map((file) => path.basename(file));
    expect(found("docs/terms.txt")).toEqual(["terms.txt", "COPYING"]);
    expect(found("missing")).toEqual(["COPYING"]);
    expect(() => found("../secret")).toThrow("outside the package");
    expect(() => found(secret)).toThrow("outside the package");
    symlinkSync(secret, link);
    expect(() => found(null)).toThrow("outside the package");
    unlinkSync(link);
    symlinkSync("COPYING", link);
    expect(found(null)).toEqual(["COPYING", "LICENSE-MIT"]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
