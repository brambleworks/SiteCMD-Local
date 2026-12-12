import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("../../..", import.meta.url));
const RELEASE_SCRIPTS = path.join(ROOT, ".github/scripts/release");
const COMMAND_DOUBLE = `#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const root = path.dirname(path.dirname(process.argv[1]));
const name = path.basename(process.argv[1]);
const args = process.argv.slice(2);
const config = JSON.parse(fs.readFileSync(path.join(root, "fixture.json"), "utf8"));
fs.appendFileSync(path.join(root, "calls.jsonl"), JSON.stringify({ name, args }) + "\\n");
const value = (flag) => args[args.indexOf(flag) + 1];
if (name === "cargo" && args[0] === "build") {
  const binary = path.join(root, "apps/desktop/src-tauri/target", value("--target"), "release/sitecmd_cli");
  fs.mkdirSync(path.dirname(binary), { recursive: true });
  const versionProbe = 'if [ -n "$VERSION_PROBE" ]; then echo ran >> "$VERSION_PROBE"; fi';
  fs.writeFileSync(binary, "#!/bin/sh\\n" + versionProbe + "\\nprintf 'sitecmd 1.5.0\\\\n'\\n", { mode: 0o755 });
} else if (name === "cargo" && args[0] === "license") {
  fs.writeFileSync(value("--output"), "Fixture license\\n");
} else if (name === "lipo" && args[0] === "-archs") {
  console.log(config.slices ?? "arm64 x86_64");
} else if (name === "lipo") {
  fs.copyFileSync(args[1], value("-output"));
} else if (name === "codesign") {
  if (args.includes("--sign")) fs.appendFileSync(args.at(-1), "# Signed fixture\\n");
  if (args.includes("--check-notarization") && config.assessmentFailure) process.exit(1);
  if (args.includes("-dv")) console.error("TeamIdentifier=FIXTURETEAM");
  if (args.includes("--display") && args.includes("--entitlements") && args.includes("--xml")) {
    const expected = { "com.apple.security.cs.allow-unsigned-executable-memory": true };
    const entitlements = config.entitlements ? config.entitlements[value("--architecture")] : expected;
    if (entitlements !== null && entitlements !== undefined) console.log(JSON.stringify(entitlements));
  }
} else if (name === "plutil" && args.join(" ") === "-convert json -o - -") {
  process.stdin.pipe(process.stdout);
} else if (name === "ditto") {
  execFileSync("zip", ["-q", "-j", args.at(-1), args.at(-2)]);
} else if (name === "xcrun" && args[0] === "notarytool") {
  if (args[1] === "submit") {
    console.log(JSON.stringify({ id: config.id, status: config.status }));
    process.exit(config.submitExit || 0);
  } else if (args[1] === "log") {
    if (config.logFailure) process.exit(1);
    fs.writeFileSync(args.at(-1), JSON.stringify({ jobId: config.id, status: config.status }));
  } else process.exit(91);
} else if (!["security", "xcrun"].includes(name)) process.exit(92);
`;

export function releaseCliFixture(overrides = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "sitecmd cli release "));
  const bin = path.join(root, "bin");
  const runnerTemp = path.join(root, "runner temp");
  const src = path.join(root, "apps/desktop/src-tauri");
  fs.mkdirSync(bin);
  fs.mkdirSync(runnerTemp);
  fs.mkdirSync(src, { recursive: true });
  const scripts = path.join(root, ".github/scripts/release");
  fs.mkdirSync(scripts, { recursive: true });
  fs.copyFileSync(
    path.join(RELEASE_SCRIPTS, "macos-entitlements.plist"),
    path.join(scripts, "macos-entitlements.plist"),
  );
  fs.mkdirSync(path.dirname(path.join(root, "engine/local-engine.wasm")));
  fs.writeFileSync(path.join(root, "engine/local-engine.wasm"), "Fixture module\n");
  fs.writeFileSync(
    path.join(root, "engine/local-engine.wasm.LICENSES.txt"),
    "Fixture engine licenses\n",
  );
  fs.writeFileSync(path.join(root, "engine.lock"), "{}\n");
  fs.writeFileSync(
    path.join(root, "fixture.json"),
    JSON.stringify({ id: "fixture-submission", status: "Accepted", ...overrides }),
  );
  for (const name of ["cargo", "lipo", "codesign", "plutil", "ditto", "xcrun", "security"]) {
    fs.writeFileSync(path.join(bin, name), COMMAND_DOUBLE, { mode: 0o755 });
  }
  for (const name of [
    "LICENSE",
    "NOTICE",
    "THIRD_PARTY_NOTICES",
    "THIRD_PARTY_DEPENDENCIES.json",
    "THIRD_PARTY_LICENSES.txt",
  ]) {
    fs.writeFileSync(path.join(root, name), "Fixture legal notice\n");
  }
  const env = {
    ...process.env,
    PATH: `${bin}${path.delimiter}${process.env.PATH}`,
    GITHUB_WORKSPACE: root,
    GITHUB_REF_NAME: "v1.5.0",
    GITHUB_OUTPUT: path.join(root, "outputs.txt"),
    RUNNER_TEMP: runnerTemp,
    TARGET: "darwin-universal",
    RUST_TARGET: "universal-apple-darwin",
    APPLE_CERTIFICATE: Buffer.from("fixture-certificate").toString("base64"),
    APPLE_CERTIFICATE_PASSWORD: "fixture-certificate-placeholder",
    KEYCHAIN_PASSWORD: "fixture-keychain-placeholder",
    APPLE_API_KEY_P8_B64: Buffer.from("fixture-api-key").toString("base64"),
    APPLE_TEAM_ID: "FIXTURETEAM",
    APPLE_SIGNING_IDENTITY: "fixture-identity",
    APPLE_API_KEY_ID: "fixture-key-id",
    APPLE_API_ISSUER: "fixture-issuer",
  };
  const run = (script, scriptEnv, args = []) =>
    spawnSync("bash", [path.join(RELEASE_SCRIPTS, script), ...args], {
      cwd: root,
      env: scriptEnv,
      encoding: "utf8",
      timeout: 15_000,
    });
  return {
    root,
    runnerTemp,
    env,
    run(script, extraEnv = {}, args = []) {
      return run(script, { ...env, ...extraEnv }, args);
    },
    build() {
      const buildEnv = Object.fromEntries(
        Object.entries(env).filter(([key]) => !/^(APPLE_|AZURE_|KEYCHAIN_)/.test(key)),
      );
      const built = run("build-cli.sh", buildEnv);
      if (built.status === 0) {
        fs.renameSync(path.join(src, "target/cli-dist"), path.join(runnerTemp, "cli-dist"));
      }
      return built;
    },
    calls() {
      return fs
        .readFileSync(path.join(root, "calls.jsonl"), "utf8")
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line));
    },
    prepareVerification(signerIdentity = "FIXTURETEAM") {
      const payload = path.join(root, "payload/darwin-universal");
      fs.mkdirSync(payload, { recursive: true });
      const archive = "sitecmd-cli_1.5.0_darwin-universal.tar.gz";
      fs.copyFileSync(path.join(root, archive), path.join(payload, archive));
      fs.writeFileSync(
        path.join(payload, "fragment.json"),
        JSON.stringify({
          cli_archive: archive,
          signer_identity: signerIdentity,
        }),
      );
    },
    clean() {
      fs.rmSync(root, { recursive: true, force: true });
    },
  };
}
