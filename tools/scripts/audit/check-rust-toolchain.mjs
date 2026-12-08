#!/usr/bin/env node

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  children,
  readJobs,
  scalar,
  workflowFields,
  workflowSteps,
} from "../lib/guardrail-workflow-yaml.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const TOML = path.join(ROOT, "apps/desktop/src-tauri/rust-toolchain.toml");
const DENY_TOML = path.join(ROOT, "apps/desktop/src-tauri/deny.toml");
const RELEASE_YML = path.join(ROOT, ".github/workflows/release.yml");

const failures = [];

function read(p) {
  return fs.readFileSync(p, "utf8");
}

if (!fs.existsSync(TOML)) {
  process.stderr.write(
    `Rust toolchain pin missing: expected ${path.relative(ROOT, TOML)}.\n` +
      "This file is what keeps local clippy and release clippy on the same version.\n",
  );
  process.exit(1);
}

const toml = read(TOML);

// Require an explicit toolchain version.
const channelMatch = toml.match(/^\s*channel\s*=\s*"([^"]+)"/m);
const channel = channelMatch?.[1];
if (!channel) {
  failures.push('rust-toolchain.toml has no `channel = "..."` line.');
} else if (!/^\d+\.\d+\.\d+$/.test(channel)) {
  failures.push(
    `rust-toolchain.toml channel is "${channel}" - it must pin an explicit X.Y.Z version. ` +
      "Floating channels (stable/beta/nightly) reintroduce the CI drift this guards against.",
  );
}

// Confirm rustup honors the repository pin locally.
if (channel && /^\d+\.\d+\.\d+$/.test(channel)) {
  try {
    const out = execFileSync("rustc", ["--version"], {
      cwd: path.dirname(TOML),
      encoding: "utf8",
    });
    const active = out.match(/rustc (\d+\.\d+\.\d+)/)?.[1];
    if (active !== channel) {
      failures.push(
        `Active rustc is ${active ?? "unknown"} but rust-toolchain.toml pins ${channel}. ` +
          `Run \`rustup toolchain install ${channel}\` so local verification matches the release.`,
      );
    }
  } catch {
    failures.push(
      "Could not run `rustc --version` - install rustup so verify:push can gate on the pinned toolchain.",
    );
  }
}

// Require tools used by local and release gates.
const componentsBlock = toml.match(/components\s*=\s*\[([^\]]*)\]/)?.[1] ?? "";
for (const required of ["clippy", "rustfmt"]) {
  if (!componentsBlock.includes(`"${required}"`)) {
    failures.push(`rust-toolchain.toml components must include "${required}".`);
  }
}

// Keep release-matrix targets installed by the pinned toolchain.
const tomlTargetsBlock = toml.replace(/#.*$/gm, "").match(/targets\s*=\s*\[([^\]]*)\]/)?.[1] ?? "";
const tomlTargets = new Set([...tomlTargetsBlock.matchAll(/"([^"]+)"/g)].map((m) => m[1]));
if (fs.existsSync(RELEASE_YML)) {
  const build = readJobs(workflowFields(read(RELEASE_YML))).get("build");
  const matrix = children(children(build?.get("strategy")).get("matrix"));
  const releaseTargets = new Set(
    workflowSteps(matrix.get("include")).flatMap((row) => {
      const target = scalar(row.get("rust_target"));
      if (target === "universal-apple-darwin")
        return ["aarch64-apple-darwin", "x86_64-apple-darwin"];
      return target ? [target] : [];
    }),
  );
  if (releaseTargets.size === 0) {
    failures.push("release.yml build matrix does not declare any rust_target values.");
  }
  for (const triple of releaseTargets) {
    if (!tomlTargets.has(triple)) {
      failures.push(
        `release.yml cross-compiles "${triple}" but rust-toolchain.toml does not list it in \`targets\`. ` +
          "The pinned toolchain needs every matrix target or the release build fails.",
      );
    }
  }
  const graph =
    read(DENY_TOML)
      .split(/^\[graph\]\s*$/m)[1]
      ?.split(/^\[/m)[0] ?? "";
  const denyTargets = new Set(
    [...graph.replace(/#.*$/gm, "").matchAll(/triple\s*=\s*"([^"]+)"/g)].map((match) => match[1]),
  );
  for (const triple of releaseTargets) {
    if (!denyTargets.has(triple)) {
      failures.push(
        `release.yml ships "${triple}" but deny.toml does not inspect its dependency graph.`,
      );
    }
  }
}

if (failures.length > 0) {
  process.stderr.write("Rust toolchain pin check failed:\n");
  for (const f of failures) process.stderr.write(`  - ${f}\n`);
  process.exit(1);
}
process.stdout.write(`Rust toolchain pin check passed (channel ${channel}).\n`);
