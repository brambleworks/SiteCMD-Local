import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { afterEach, describe, expect, it } from "vitest";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const SCRIPTS = path.join(ROOT, ".github", "scripts", "release");
const VERSION = "1.5.4";
const SOURCE_COMMIT = "0123456789abcdef0123456789abcdef01234567";
const TARGETS = ["darwin-universal", "linux-aarch64", "linux-x86_64", "windows-x86_64"];
const LINUX_ARM = "linux-aarch64";
const archiveFor = (target) =>
  `sitecmd-cli_${VERSION}_${target}.${target.startsWith("windows") ? "zip" : "tar.gz"}`;
const temporaryRoots = [];

const sha256 = (content) => createHash("sha256").update(content).digest("hex");
const fileHash = (file) => sha256(fs.readFileSync(file));

function writeChecksums(dir) {
  const lines = fs
    .readdirSync(dir)
    .filter((name) => name !== "SHA256SUMS")
    .sort()
    .map((name) => `${fileHash(path.join(dir, name))}  ${name}\n`);
  fs.writeFileSync(path.join(dir, "SHA256SUMS"), lines.join(""));
}

function writeLeg(root, target, extraFields) {
  const dir = path.join(root, "unsigned", `unsigned-platform-${target}`);
  const archive = archiveFor(target);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, archive), `${target} ${archive}\n`);
  fs.writeFileSync(
    path.join(dir, `${archive}.sha256`),
    `${fileHash(path.join(dir, archive))}  ${archive}\n`,
  );
  fs.writeFileSync(
    path.join(dir, "fragment.json"),
    `${JSON.stringify({ target, cli_archive: archive, ...extraFields })}\n`,
  );
  writeChecksums(dir);
}

function createUnsignedPayload({ cliTarget = LINUX_ARM, extraFields } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "sitecmd-release-payload-"));
  temporaryRoots.push(root);
  fs.mkdirSync(path.join(root, "release-candidate"));
  const manifest = path.join(root, "release-candidate", "manifest.json");
  const lock = path.join(root, "engine.lock");
  fs.writeFileSync(lock, "{}\n");
  fs.writeFileSync(
    manifest,
    `${JSON.stringify({ source_commit: SOURCE_COMMIT, version: VERSION, engine_lock_sha256: fileHash(lock) })}\n`,
  );
  for (const target of TARGETS) {
    if (target === LINUX_ARM) writeLeg(root, cliTarget, extraFields);
    else writeLeg(root, target);
  }
  return { root, candidateHash: fileHash(manifest) };
}

/** A fake npm that logs its calls and answers `view` from NPM_VIEW and NPM_VIEW_STATUS. */
function writeFakeNpm(root) {
  fs.writeFileSync(
    path.join(root, "npm"),
    `#!/bin/sh
printf '%s\\n' "$*" >> "$NPM_CALLS"
case $1 in
  pkg|publish) exit 0 ;;
  view)
    if [ "$3" = version ]; then printf '%s\\n' "$VERSION"; exit "$NPM_VIEW_STATUS"; fi
    test "$3" = dist.integrity || exit 2
    printf '%s\\n' "$NPM_VIEW"
    exit "$NPM_VIEW_STATUS"
    ;;
  pack) printf '%s\\n' '[{"integrity":"sha512-local"}]' ;;
  *) exit 2 ;;
esac
`,
    { mode: 0o700 },
  );
}

function run(script, cwd, env) {
  return spawnSync("bash", [path.join(SCRIPTS, script)], {
    cwd,
    encoding: "utf8",
    env: { ...process.env, ...env },
  });
}

function createPackagedPayload() {
  const { root } = createUnsignedPayload();
  const files = path.join(root, "archive-files");
  fs.mkdirSync(files);
  for (const name of [
    "sitecmd",
    "sitecmd.exe",
    "LICENSE",
    "NOTICE",
    "THIRD_PARTY_NOTICES",
    "THIRD_PARTY_DEPENDENCIES.json",
    "THIRD_PARTY_LICENSES.txt",
    "THIRD_PARTY_LICENSES.tsv",
  ]) {
    const binary = name === "sitecmd";
    fs.writeFileSync(
      path.join(files, name),
      binary ? `#!/bin/sh\nprintf 'sitecmd ${VERSION}\\n'\n` : name + "\n",
      { mode: binary ? 0o755 : 0o644 },
    );
  }
  for (const target of TARGETS) {
    const dir = path.join(root, "payload", target);
    const archive = path.join(dir, archiveFor(target));
    fs.mkdirSync(dir, { recursive: true });
    const zipped = target.startsWith("windows");
    const result = zipped
      ? spawnSync("zip", ["-q", archive, ...fs.readdirSync(files)], { cwd: files })
      : spawnSync("tar", ["-czf", archive, "-C", files, "."]);
    expect(result.status, String(result.stderr)).toBe(0);
    writeChecksums(dir);
  }
  fs.cpSync(path.join(ROOT, "packaging", "npm"), path.join(root, "packaging", "npm"), {
    recursive: true,
  });
  for (const name of ["LICENSE", "NOTICE"])
    fs.copyFileSync(path.join(files, name), path.join(root, name));
  return root;
}

function stage(payload) {
  const result = run("stage-signer-inputs.sh", payload.root, {
    EXPECTED_CANDIDATE_HASH: payload.candidateHash,
    EXPECTED_SOURCE_COMMIT: SOURCE_COMMIT,
  });
  expect(result.stderr).toBe("");
  expect(result.status).toBe(0);
}

const planLines = (root, name) =>
  fs
    .readFileSync(path.join(root, name), "utf8")
    .split("\n")
    .filter(Boolean)
    .map((line) => line.split("\t"));

function sign(root, { skipCliArchive = false } = {}) {
  const signingInput = path.join(root, "signing-input");
  const signed = [];
  const signFile = (target, name) => {
    const file = path.join(signingInput, target, name);
    fs.writeFileSync(`${file}.sig`, Buffer.from(`signature of ${name}`).toString("base64"));
    signed.push(file);
  };
  for (const [target, archive] of planLines(root, "cli-signing-plan.tsv")) {
    if (skipCliArchive && target === LINUX_ARM)
      signed.push(path.join(signingInput, target, archive));
    else signFile(target, archive);
  }
  const manifest = signed
    .map((file) => `${fileHash(file)}  ${path.basename(file)}\n`)
    .sort((left, right) => left.slice(66).localeCompare(right.slice(66)))
    .join("");
  fs.writeFileSync(path.join(signingInput, "SHA256SUMS"), manifest);
  fs.writeFileSync(path.join(signingInput, "SHA256SUMS.minisig"), "manifest signature");
  fs.writeFileSync(
    path.join(signingInput, "SHA256SUMS.sig"),
    Buffer.from("manifest signature").toString("base64"),
  );
}

function record(payload) {
  return run("record-signed-payload.sh", payload.root, {
    CANDIDATE_HASH: payload.candidateHash,
    SOURCE_COMMIT,
  });
}

function prepareVerifier(root) {
  fs.renameSync(path.join(root, "signed-release-payload"), path.join(root, "payload"));
  const setupAction = path.join(root, ".github", "actions", "setup-sitecmd");
  fs.mkdirSync(setupAction, { recursive: true });
  fs.writeFileSync(path.join(setupAction, "updater-public-key.pub"), "updater public key\n");
  const verifierDir = path.join(root, ".github", "updater-verifier", "target", "release");
  fs.mkdirSync(verifierDir, { recursive: true });
  const log = path.join(root, "verifier.log");
  fs.writeFileSync(
    path.join(verifierDir, "sitecmd-updater-verifier"),
    `#!/bin/sh\nprintf '%s\\n' "$2" >> "${log}"\n`,
    { mode: 0o755 },
  );
  return log;
}

function verify(payload, target) {
  return run("verify-signed-payload.sh", payload.root, {
    TARGET: target,
    EXPECTED_CANDIDATE_HASH: payload.candidateHash,
    EXPECTED_SOURCE_COMMIT: SOURCE_COMMIT,
  });
}

afterEach(() => {
  for (const root of temporaryRoots.splice(0)) {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

describe("release payload scripts", { timeout: 20_000 }, () => {
  it.each([
    ["  INTERP         0x0000", 1],
    [" 0x0000000000000001 (NEEDED) Shared library: [libc.so.6]", 1],
    ["  LOAD           0x0000", 0],
  ])("refuses dynamically linked Linux release binaries (%s)", (elfHeaders, status) => {
    const root = createPackagedPayload();
    fs.writeFileSync(
      path.join(root, "payload", LINUX_ARM, "fragment.json"),
      JSON.stringify({ cli_archive: archiveFor(LINUX_ARM) }),
    );
    fs.writeFileSync(
      path.join(root, "readelf"),
      '#!/bin/sh\ntest "$*" = "-l -d cli-check/sitecmd" && printf "%s\\n" "$ELF_HEADERS"\n',
      { mode: 0o700 },
    );
    const result = run("verify-unix-artifacts.sh", root, {
      PATH: `${root}${path.delimiter}${process.env.PATH}`,
      TARGET: LINUX_ARM,
      EXPECTED_VERSION: VERSION,
      ELF_HEADERS: elfHeaders,
    });
    expect(result.status, result.stderr).toBe(status);
    if (status) expect(result.stderr).toContain("must be statically linked");
  });

  it.each([
    ["other_bytes", '"sha512-registry"', 1, 0],
    ["missing_integrity", "", 1, 0],
    ["matching_bytes", '"sha512-local"', 0, 0],
    ["missing_version", '{"error":{"code":"E404"}}', 0, 5],
    ["registry_failure", '{"error":{"code":"E503"}}', 1, 0],
  ])(
    "npm_publish_refuses_an_existing_version_with_other_bytes (%s)",
    (scenario, view, status, published) => {
      const root = createPackagedPayload();
      const calls = path.join(root, "npm-calls");
      writeFakeNpm(root);

      const result = run("publish-npm-packages.sh", root, {
        VERSION,
        PATH: `${root}${path.delimiter}${process.env.PATH}`,
        RUNNER_TEMP: root,
        NPM_CALLS: calls,
        NPM_VIEW: view,
        NPM_VIEW_STATUS: ["missing_version", "registry_failure"].includes(scenario) ? "1" : "0",
      });

      expect(result.status, result.stderr).toBe(status);
      if (status) expect(result.stderr).toContain(`@sitecmd/cli-darwin-universal@${VERSION}`);
      const log = fs.readFileSync(calls, "utf8");
      expect(log).toContain(`view @sitecmd/cli-darwin-universal@${VERSION} dist.integrity`);
      expect(log.match(/^publish /gm) ?? []).toHaveLength(published);
    },
  );

  it.each([
    ["missing_integrity", "0"],
    ["empty_failure", "1"],
  ])("npm_publish_refuses_an_empty_registry_answer_under_jq_1_6 (%s)", (scenario, viewStatus) => {
    // Bug: on the release runner's jq 1.6, `jq -e` accepts empty input, so a version npm
    // reported without integrity counted as already published and was skipped.
    const root = createPackagedPayload();
    const calls = path.join(root, "npm-calls");
    writeFakeNpm(root);
    const realJq = spawnSync("sh", ["-c", "command -v jq"], { encoding: "utf8" }).stdout.trim();
    fs.writeFileSync(
      path.join(root, "jq"),
      `#!/bin/sh\ninput=$(cat)\nif [ -z "$input" ]; then exit 0; fi\nprintf '%s\\n' "$input" | exec "${realJq}" "$@"\n`,
      { mode: 0o700 },
    );
    const result = run("publish-npm-packages.sh", root, {
      VERSION,
      PATH: `${root}${path.delimiter}${process.env.PATH}`,
      RUNNER_TEMP: root,
      NPM_CALLS: calls,
      NPM_VIEW: "",
      NPM_VIEW_STATUS: viewStatus,
    });
    expect(result.status, `${scenario}: ${result.stderr}`).toBe(1);
    expect(fs.readFileSync(calls, "utf8").match(/^publish /gm) ?? []).toHaveLength(0);
  });

  it("refuses to publish an archive that holds a link", () => {
    // Bug: the script copied through a link, so npm could get a file from the runner.
    const root = createPackagedPayload();
    const archive = path.join(root, "payload", TARGETS[0], archiveFor(TARGETS[0]));
    const files = path.join(root, "archive-files");
    fs.rmSync(path.join(files, "NOTICE"));
    fs.symlinkSync("/etc/hosts", path.join(files, "NOTICE"));
    expect(spawnSync("tar", ["-czf", archive, "-C", files, "."]).status).toBe(0);
    fs.rmSync(path.join(root, "payload", TARGETS[0], "SHA256SUMS"));
    writeChecksums(path.join(root, "payload", TARGETS[0]));
    const calls = path.join(root, "npm-calls");
    writeFakeNpm(root);
    const result = run("publish-npm-packages.sh", root, {
      VERSION,
      PATH: `${root}${path.delimiter}${process.env.PATH}`,
      RUNNER_TEMP: root,
      NPM_CALLS: calls,
      NPM_VIEW: '{"error":{"code":"E404"}}',
      NPM_VIEW_STATUS: "1",
    });
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("holds something other than files and folders");
    expect(fs.existsSync(calls)).toBe(false);
  });

  it.each([
    ["arm64 x86_64", 0],
    ["arm64", 1],
    ["x86_64", 1],
  ])("checks the signer of every macOS slice (ours: %s)", (ours, status) => {
    // Bug: codesign showed only the runner's own slice, so the other could carry another signer.
    const root = createPackagedPayload();
    fs.writeFileSync(
      path.join(root, "payload", TARGETS[0], "fragment.json"),
      JSON.stringify({ cli_archive: archiveFor(TARGETS[0]), signer_identity: "OURTEAM" }),
    );
    const tools = {
      lipo: 'printf "x86_64 arm64\\n"',
      plutil: `printf '%s\\n' '{"com.apple.security.cs.allow-unsigned-executable-memory": true}'`,
      codesign: `case "$*" in
  -dv*--architecture*) case " $OURS " in *" $4 "*) t=OURTEAM ;; *) t=OTHER ;; esac ;;
  *) case " $OURS " in *" arm64 "*) t=OURTEAM ;; *) t=OTHER ;; esac ;;
esac
echo "TeamIdentifier=$t" >&2`,
    };
    for (const [name, body] of Object.entries(tools)) {
      fs.writeFileSync(path.join(root, name), `#!/bin/sh\n${body}\n`, { mode: 0o700 });
    }
    const result = run("verify-unix-artifacts.sh", root, {
      PATH: `${root}${path.delimiter}${process.env.PATH}`,
      TARGET: TARGETS[0],
      EXPECTED_VERSION: VERSION,
      OURS: ours,
    });
    expect(result.status, result.stderr).toBe(status);
  });

  it("stages exactly the four CLI archives with their checksum sidecars", () => {
    // A missing or unexpected payload can enter the CLI signing plan.
    const payload = createUnsignedPayload();
    stage(payload);
    expect(planLines(payload.root, "cli-signing-plan.tsv")).toEqual(
      TARGETS.map((target) => [target, archiveFor(target)]),
    );
    for (const target of TARGETS) {
      const archive = archiveFor(target);
      expect(fs.readdirSync(path.join(payload.root, "signing-input", target)).sort()).toEqual(
        [archive, `${archive}.sha256`, "fragment.json"].sort(),
      );
    }
  });

  it("rejects a fragment for a target the release does not ship", () => {
    // An unexpected platform archive can reach the production signer.
    const payload = createUnsignedPayload({ cliTarget: "linux-riscv64" });
    const result = run("stage-signer-inputs.sh", payload.root, {
      EXPECTED_CANDIDATE_HASH: payload.candidateHash,
      EXPECTED_SOURCE_COMMIT: SOURCE_COMMIT,
    });
    expect(result.status).not.toBe(0);
    expect(result.stdout + result.stderr).toContain("Unexpected CLI signer target: linux-riscv64");
    expect(fs.existsSync(path.join(payload.root, "signing-input", "linux-riscv64"))).toBe(false);
  });

  it("rejects a second signer input for the same target", () => {
    // Duplicate signer inputs can overwrite the approved archive for a target.
    const payload = createUnsignedPayload();
    const original = path.join(payload.root, "unsigned", "unsigned-platform-linux-aarch64");
    fs.cpSync(original, `${original}-duplicate`, { recursive: true });
    const result = run("stage-signer-inputs.sh", payload.root, {
      EXPECTED_CANDIDATE_HASH: payload.candidateHash,
      EXPECTED_SOURCE_COMMIT: SOURCE_COMMIT,
    });
    expect(result.status).not.toBe(0);
    expect(result.stdout + result.stderr).toContain("Duplicate CLI signer target: linux-aarch64");
  });

  it("rejects a CLI fragment carrying desktop artifact metadata", () => {
    // Desktop metadata can enter a CLI signing plan.
    const payload = createUnsignedPayload({ extraFields: { dmg_name: "SiteCMD_arm.dmg" } });
    const result = run("stage-signer-inputs.sh", payload.root, {
      EXPECTED_CANDIDATE_HASH: payload.candidateHash,
      EXPECTED_SOURCE_COMMIT: SOURCE_COMMIT,
    });
    expect(result.status).not.toBe(0);
    expect(result.stdout + result.stderr).toContain("Unexpected fields in CLI signer input");
  });

  it("records provenance and archive signatures for every CLI target", () => {
    // Signed archives can lose the source commit or candidate that authorized them.
    const payload = createUnsignedPayload();
    stage(payload);
    sign(payload.root);
    const result = record(payload);

    expect(result.stderr).toBe("");
    expect(result.status).toBe(0);
    for (const target of TARGETS) {
      const dir = path.join(payload.root, "signed-release-payload", target);
      const fragment = JSON.parse(fs.readFileSync(path.join(dir, "fragment.json"), "utf8"));
      const archive = archiveFor(target);
      expect(fragment).toEqual({
        target,
        cli_archive: archive,
        candidate_hash: payload.candidateHash,
        source_commit: SOURCE_COMMIT,
      });
      expect(fs.readFileSync(path.join(dir, "SHA256SUMS"), "utf8")).toContain(`  ${archive}.sig\n`);
    }
    expect(
      fs.existsSync(path.join(payload.root, "signed-release-payload", "SHA256SUMS.minisig")),
    ).toBe(true);
  });

  it("refuses to record a CLI leg whose archive was not signed", () => {
    // An archive can reach verification without a signature.
    const payload = createUnsignedPayload();
    stage(payload);
    sign(payload.root, { skipCliArchive: true });

    const result = record(payload);

    expect(result.status).not.toBe(0);
    expect(fs.existsSync(path.join(payload.root, "signed-release-payload", LINUX_ARM))).toBe(false);
  });

  it("verifies each CLI archive and the release checksum manifest", () => {
    // A platform can skip the signed archive or release checksum verification.
    const payload = createUnsignedPayload();
    stage(payload);
    sign(payload.root);
    expect(record(payload).status).toBe(0);
    const log = prepareVerifier(payload.root);

    for (const target of TARGETS) {
      const result = verify(payload, target);
      expect(result.stderr).toBe("");
      expect(result.status).toBe(0);
      expect(fs.readFileSync(log, "utf8")).toBe(
        `payload/${target}/${archiveFor(target)}\npayload/SHA256SUMS\n`,
      );
      fs.unlinkSync(log);
    }
  });

  it("refuses a checksum sidecar that names other bytes", () => {
    // Bug: nobody compared the .sha256 file with the archive, and install.sh relies on it.
    const payload = createUnsignedPayload();
    const archive = archiveFor(LINUX_ARM);
    const dir = path.join(payload.root, "unsigned", `unsigned-platform-${LINUX_ARM}`);
    fs.writeFileSync(path.join(dir, `${archive}.sha256`), `${sha256("other")}  ${archive}\n`);
    fs.rmSync(path.join(dir, "SHA256SUMS"));
    writeChecksums(dir);
    stage(payload);
    sign(payload.root);
    expect(record(payload).status).toBe(0);
    prepareVerifier(payload.root);
    expect(verify(payload, LINUX_ARM).status).not.toBe(0);
    expect(verify(payload, TARGETS[0]).status).toBe(0);
  });
});
