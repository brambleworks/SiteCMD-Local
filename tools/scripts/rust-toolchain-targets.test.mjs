import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { expect, it } from "vitest";
import { realRead } from "./guardrail-test-support.mjs";

const workspace = "apps/desktop/src-tauri";
const workflow = ".github/workflows/release.yml";
const check = "tools/scripts/audit/check-rust-toolchain.mjs";

function checkTargets(edit) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "sitecmd-rust-targets-"));
  try {
    const toolchain = realRead(`${workspace}/rust-toolchain.toml`);
    const channel = /^channel\s*=\s*"([^"]+)"/m.exec(toolchain)[1];
    fs.writeFileSync(path.join(root, "rustc"), `#!/bin/sh\necho 'rustc ${channel}'\n`, {
      mode: 0o700,
    });
    for (const file of [
      check,
      "tools/scripts/lib/guardrail-workflow-yaml.mjs",
      workflow,
      `${workspace}/rust-toolchain.toml`,
      `${workspace}/deny.toml`,
    ]) {
      const destination = path.join(root, file);
      fs.mkdirSync(path.dirname(destination), { recursive: true });
      fs.writeFileSync(destination, edit(file, realRead(file)));
    }
    return spawnSync(process.execPath, [path.join(root, check)], {
      encoding: "utf8",
      env: { ...process.env, PATH: `${root}${path.delimiter}${process.env.PATH}` },
    });
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

it.each([
  ["deny.toml", "aarch64-unknown-linux-musl"],
  ["rust-toolchain.toml", "x86_64-unknown-linux-musl"],
  ["deny.toml", "x86_64-apple-darwin"],
  ["rust-toolchain.toml", "aarch64-apple-darwin"],
])("rejects %s missing the shipped %s target", (name, target) => {
  const result = checkTargets((file, source) =>
    file === `${workspace}/${name}`
      ? source.replace(new RegExp(`^.*"${target}".*$`, "m"), "# $&")
      : source,
  );
  expect(result.status, result.stderr).toBe(1);
  expect(result.stderr).toContain(`"${target}" but ${name} does not`);
});

it("rejects a release build matrix with no Rust targets instead of passing empty checks", () => {
  const result = checkTargets((file, source) =>
    file === workflow ? source.replace(/^ *rust_target:.*\n/gm, "") : source,
  );
  expect(result.status, result.stderr).toBe(1);
  expect(result.stderr).toContain(
    "release.yml build matrix does not declare any rust_target values.",
  );
});
