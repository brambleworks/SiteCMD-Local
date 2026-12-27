import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

import { VERSION_FILES } from "./lib/version-files.mjs";
import {
  readJobs,
  runCommand,
  scalar,
  workflowFields,
  workflowJobSteps,
} from "./lib/guardrail-workflow-yaml.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const SCRIPT_DIR = ".github/scripts/release";
const SCRIPT_STEPS = new Map([
  ["build-candidate-manifest.sh", "Build release candidate manifest"],
  ["build-cli.sh", "Build CLI (headless scanner)"],
  ["sign-cli.sh", "Sign and package the CLI"],
  ["publish-npm-packages.sh", "Publish the verified binaries as @sitecmd/cli"],
  ["record-signed-payload.sh", "Record signed payload provenance without secrets"],
  ["stage-signer-inputs.sh", "Validate and stage signer inputs without secrets"],
  ["verify-signed-payload.sh", "Verify payload hashes, provenance, and updater signature"],
  ["verify-unix-artifacts.sh", "Verify Unix CLI and macOS code signature"],
]);
const MACOS_ENTITLEMENT_CHECK = "check-macos-entitlements.sh";
const RELEASE_SCRIPTS = [...SCRIPT_STEPS.keys(), MACOS_ENTITLEMENT_CHECK];

const read = (relativePath) => fs.readFileSync(path.join(ROOT, relativePath), "utf8");
const hasPowerShell =
  spawnSync("pwsh", ["-NoProfile", "-NonInteractive", "-Command", "exit 0"]).status === 0;

describe("release workflow scripts", () => {
  it("builds static musl Linux legs and smokes the artifacts on Alpine without glibc", () => {
    const workflow = read(".github/workflows/release.yml");
    const build = workflow.split("  build:\n")[1].split(/\n {2}[a-z][\w-]*:\n/)[0];
    expect(build).toMatch(
      /- os: ubuntu-22\.04\n\s+target: linux-x86_64\n\s+rust_target: x86_64-unknown-linux-musl\n/,
    );
    expect(build).toMatch(
      /- os: ubuntu-22\.04-arm\n\s+target: linux-aarch64\n\s+rust_target: aarch64-unknown-linux-musl\n/,
    );
    expect(build).toContain("sudo apt-get install -y musl-tools");
    expect(read(`${SCRIPT_DIR}/build-cli.sh`)).toContain('=musl-gcc"');
    const toolchain = read("apps/desktop/src-tauri/rust-toolchain.toml");
    expect(toolchain).toContain('"x86_64-unknown-linux-musl"');
    expect(toolchain).toContain('"aarch64-unknown-linux-musl"');
    const verify = workflow.split("  verify-release:\n")[1].split(/\n {2}[a-z][\w-]*:\n/)[0];
    const smoke = verify
      .split("- name: Smoke test the Linux CLI on Alpine\n")[1]
      ?.split(/\n {6}- /)[0];
    expect(smoke).toContain("if: startsWith(matrix.target, 'linux-')");
    expect(smoke).toMatch(/alpine:3@sha256:[0-9a-f]{64}\b/);
    expect(smoke).toContain("docker run");
    expect(smoke).toContain("cli-check/sitecmd");
    expect(smoke).toContain("sitecmd --version");
    expect(smoke).toContain("sitecmd engine info");
    expect(smoke).toContain("sitecmd audit");
  });

  it.each([
    ["invalid JSON", false],
    ["{}", false],
    ['{"issues":[]}', true],
  ])("rejects a malformed Alpine audit report (%s)", (report, passes) => {
    const workflow = workflowFields(read(".github/workflows/release.yml"));
    const step = workflowJobSteps(readJobs(workflow))
      .get("verify-release")
      .find((entry) => scalar(entry.get("name")) === "Smoke test the Linux CLI on Alpine");
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "sitecmd-alpine-report-"));
    try {
      fs.writeFileSync(path.join(root, "docker"), '#!/bin/sh\nprintf "%s\\n" "$AUDIT_REPORT"\n', {
        mode: 0o700,
      });
      const result = spawnSync("bash", ["-eo", "pipefail", "-c", runCommand(step)], {
        cwd: root,
        encoding: "utf8",
        env: {
          ...process.env,
          PATH: `${root}${path.delimiter}${process.env.PATH}`,
          AUDIT_REPORT: report,
        },
      });
      expect(result.error).toBeUndefined();
      expect(result.status === 0, result.stderr).toBe(passes);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it.each([
    ["SHA256SUMS", 1],
    ["SHA256SUMS.minisig", 1],
    ["none", 0],
  ])("rejects existing GitHub checksum assets with different bytes (%s)", (different, status) => {
    const workflow = workflowFields(read(".github/workflows/release.yml"));
    const step = workflowJobSteps(readJobs(workflow))
      .get("publish-release")
      .find(
        (entry) =>
          scalar(entry.get("name")) === "Publish the GitHub Release with notes and checksums",
      );
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "sitecmd-github-release-"));
    try {
      for (const dir of ["payload", "publication", "remote"]) fs.mkdirSync(path.join(root, dir));
      for (const asset of ["SHA256SUMS", "SHA256SUMS.minisig"]) {
        const bytes = "verified " + asset;
        fs.writeFileSync(path.join(root, "payload", asset), bytes);
        fs.writeFileSync(
          path.join(root, "remote", asset),
          asset === different ? "different" : bytes,
        );
      }
      fs.writeFileSync(
        path.join(root, "gh"),
        `#!/bin/bash
set -euo pipefail
case "$1 $2" in
  'release view') printf '%s\\n' '{"isDraft":false,"assets":[{"name":"SHA256SUMS"},{"name":"SHA256SUMS.minisig"}]}' ;;
  'release download')
    test "$3" = "$TAG_NAME"
    test "$4 $5 $6 $8" = "--repo $GITHUB_REPOSITORY --pattern --output"
    printf '%s\\n' "$7" >> downloads
    cp "remote/$7" "$9"
    ;;
  *) exit 2 ;;
esac
`,
        { mode: 0o700 },
      );
      const result = spawnSync("bash", ["-c", runCommand(step)], {
        cwd: root,
        encoding: "utf8",
        env: {
          ...process.env,
          PATH: `${root}${path.delimiter}${process.env.PATH}`,
          TAG_NAME: "v2.2.1",
          VERSION: "2.2.1",
          GITHUB_REPOSITORY: "fixture/repo",
        },
      });

      expect(result.status, result.stdout + result.stderr).toBe(status);
      if (status)
        expect(result.stdout + result.stderr).toContain(
          different + " already exists with different bytes",
        );
      const assets =
        different === "SHA256SUMS" ? "SHA256SUMS\n" : "SHA256SUMS\nSHA256SUMS.minisig\n";
      expect(fs.readFileSync(path.join(root, "downloads"), "utf8")).toBe(assets);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it("keeps platform signing credentials off the runner that executes the CLI", () => {
    const workflow = read(".github/workflows/release.yml");
    const build = workflow.split("  build:\n")[1].split(/\n {2}[a-z][\w-]*:\n/)[0];
    expect(build).not.toMatch(/release-signing|secrets\.(?:APPLE|AZURE|KEYCHAIN)/);
    expect(read(`${SCRIPT_DIR}/build-cli.sh`)).toContain("--version");
    const signer = workflow.split("  sign-platforms:\n")[1].split(/\n {2}[a-z][\w-]*:\n/)[0];
    expect(signer).toContain("digest-mismatch: error");
    expect(signer).toContain("name: release-signing");
    expect(read(`${SCRIPT_DIR}/sign-cli.sh`)).not.toMatch(/--version|cargo build/);
  });

  // Bug: v2.1.0's macOS signing failed with "no identity found". codesign
  // finds an identity only in a keychain on the search list, and #92 dropped
  // the list-keychains line the v2.0.0 scripts ran.
  it("puts the signing keychain on the search list before codesign looks for the identity", () => {
    const script = read(`${SCRIPT_DIR}/sign-cli.sh`);
    const listed = script.indexOf('security list-keychains -d user -s "$KC"');
    const imported = script.indexOf('security import "$CERT" -k "$KC"');
    const signed = script.indexOf("codesign --force");
    expect(imported).toBeGreaterThan(-1);
    expect(listed).toBeGreaterThan(imported);
    expect(signed).toBeGreaterThan(listed);
  });

  it("matches the Azure probe after leaf renewal by using the same signer identity check in both jobs", () => {
    const workflow = read(".github/workflows/release.yml");
    const probe = workflow
      .split("      - name: Verify Azure signing")[1]
      .split("\n      - name:")[0];
    const verifier = workflow
      .split("      - name: Verify Windows CLI and Authenticode signature")[1]
      .split("\n      - name:")[0];

    expect(`${probe}\n${verifier}`).not.toContain("SignerCertificate.Thumbprint");
    expect(probe).toContain("Get-WindowsSignerIdentity");
    expect(verifier).toContain("Get-WindowsSignerIdentity -Path $cli");
    expect(verifier).toContain("$cliSigner -cne $fragment.signer_identity");
  });

  it("signs a probe copy of the downloaded CLI after checking its digest", () => {
    const signer = read(".github/workflows/release.yml")
      .split("  sign-platforms:\n")[1]
      .split(/\n {2}[a-z][\w-]*:\n/)[0];

    expect(signer).toMatch(
      /digest-mismatch: error[\s\S]*?cp "\$RUNNER_TEMP\/cli-dist\/sitecmd\.exe" sign-probe\.exe/,
    );
  });

  it("rejects Windows catalog signatures in the shared signer check", () => {
    expect(read(`${SCRIPT_DIR}/windows-signer-identity.ps1`)).toContain(
      '$signature.SignatureType -ne "Authenticode"',
    );
  });

  it("matches renewed certificates across issuing CAs and distinguishes profiles by EKU", () => {
    const helper = read(`${SCRIPT_DIR}/windows-signer-identity.ps1`);

    expect(helper).toContain('return "${subject}:$($profileEku[0])"');
    expect(helper).not.toContain("X509Chain");
  });

  it("requires the Public Trust and code signing EKUs and one profile EKU", () => {
    const helper = read(`${SCRIPT_DIR}/windows-signer-identity.ps1`);

    expect(helper).toContain('$publicTrustEku = "1.3.6.1.4.1.311.97.1.0"');
    expect(helper).toContain("$ekus -notcontains $publicTrustEku");
    expect(helper).toContain('$ekus -notcontains "1.3.6.1.5.5.7.3.3"');
    expect(helper).toContain("$profileEku.Count -ne 1");
  });

  it.skipIf(!process.env.CI && !hasPowerShell)(
    "enforces the embedded signature and Azure profile identity across certificate renewals",
    () => {
      expect(
        hasPowerShell,
        "PowerShell (pwsh) is required for the Windows signer tests in CI",
      ).toBe(true);
      execFileSync("pwsh", [
        "-NoProfile",
        "-NonInteractive",
        "-File",
        path.join(ROOT, "tools/scripts/testdata/windows-signer-renewal.ps1"),
      ]);
    },
    // Starting pwsh, three RSA keys and ten certificates can outrun the default on a busy runner.
    30_000,
  );

  it.each(["unsigned-platform-", "signed-release-payload"])(
    "retains %s artifacts for a week of approval windows",
    (name) => {
      const release = read(".github/workflows/release.yml");
      const artifact = release.split(`name: ${name}`)[1].split(/\n\s*-/)[0];
      expect(artifact).toContain("retention-days: 7");
    },
  );

  it("builds the runtime test-support API in CI", () => {
    expect(read(".github/workflows/ci.yml")).toContain(
      "cargo check --locked -p sitecmd-runtime --features test-support",
    );
  });

  it("serializes releases across all tag names", () => {
    expect(read(".github/workflows/release.yml")).toMatch(
      /\nconcurrency:\n {2}group: release\n {2}cancel-in-progress: false\n/,
    );
  });

  it("keys pull-request concurrency by PR number so forks cannot collide", () => {
    const ci = read(".github/workflows/ci.yml").split("concurrency:\n")[1].split("\n\n")[0];
    expect(ci).toContain("github.event.pull_request.number || github.run_id");
    expect(ci).not.toContain("github.head_ref");
  });

  it("stages every version carrier named by the release helper", () => {
    const runbook = read("docs/operations/releasing.md");
    const stageBlock = runbook.match(/git add ([\s\S]*?)\ngit commit/)?.[1];

    expect(stageBlock).toBeDefined();

    for (const { file } of VERSION_FILES) {
      expect(stageBlock).toContain(file);
    }
    expect(runbook).not.toMatch(/all (?:four|five) (?:source )?version files/i);
  });

  it("keeps each release entry point wired to one named step and tracks the shared macOS checker", () => {
    const workflow = read(".github/workflows/release.yml");
    const scripts = fs
      .readdirSync(path.join(ROOT, SCRIPT_DIR))
      .filter((name) => name.endsWith(".sh"))
      .sort();

    expect(scripts).toEqual([...RELEASE_SCRIPTS].sort());
    for (const [script, step] of SCRIPT_STEPS) {
      expect(workflow).toContain(`- name: ${step}`);
      expect(workflow.split(`run: bash ${SCRIPT_DIR}/${script}`).length - 1).toBe(1);
    }
    expect(read(`${SCRIPT_DIR}/verify-unix-artifacts.sh`)).toContain(
      `/${MACOS_ENTITLEMENT_CHECK}" cli-check/sitecmd arm64 x86_64`,
    );
    expect(read(".github/workflows/module-pin.yml")).toContain(
      `bash ${SCRIPT_DIR}/${MACOS_ENTITLEMENT_CHECK} "$binary" arm64`,
    );
    expect(workflow).not.toMatch(/^\s+node-version:/m);
  });

  it("includes helpers in jobs that use sparse checkout", () => {
    const workflow = read(".github/workflows/release.yml");
    const signerJob = workflow.slice(
      workflow.indexOf("  sign-updaters:"),
      workflow.indexOf("  verify-release:"),
    );
    const verifierJob = workflow.slice(
      workflow.indexOf("  verify-release:"),
      workflow.indexOf("  publish-release:"),
    );

    expect(signerJob).toContain(`            ${SCRIPT_DIR}`);
    expect(verifierJob).toContain(`            ${SCRIPT_DIR}`);
  });

  it("pins Node before the candidate helper executes JavaScript", () => {
    const workflow = read(".github/workflows/release.yml");
    const candidateJob = workflow.slice(
      workflow.indexOf("  prepare-candidate:"),
      workflow.indexOf("  build:"),
    );

    expect(candidateJob).toContain("uses: actions/setup-node@");
    expect(candidateJob).toContain("node-version-file: .nvmrc");
    expect(candidateJob.indexOf("uses: actions/setup-node@")).toBeLessThan(
      candidateJob.indexOf("run: bash .github/scripts/release/build-candidate-manifest.sh"),
    );
  });

  it("runs every CLI target through build, signing, verification, and publication", () => {
    // A CLI platform can drop out of one stage of the release.
    const workflow = read(".github/workflows/release.yml");
    const job = (name, next) =>
      workflow.slice(workflow.indexOf(`\n  ${name}:`), workflow.indexOf(`\n  ${next}:`));
    const build = job("build", "sign-platforms");
    const signing = job("sign-platforms", "sign-updaters");
    const verify = job("verify-release", "publish-release");
    const publish = job("publish-release", "publish-npm");
    const stage = read(`${SCRIPT_DIR}/stage-signer-inputs.sh`);

    for (const target of ["darwin-universal", "linux-x86_64", "linux-aarch64", "windows-x86_64"]) {
      expect(build).toContain(`target: ${target}\n`);
      expect(signing).toContain(`target: ${target}\n`);
      expect(verify).toContain(`target: ${target}\n`);
      expect(stage).toContain(target);
      expect(publish).toContain(target);
    }
    expect(verify).toMatch(/- os: ubuntu-22\.04-arm\n\s+target: linux-aarch64\n/);
    expect(stage).toContain('test "$count" -eq 4');
    expect(read(`${SCRIPT_DIR}/publish-npm-packages.sh`)).toContain(
      "stage_platform cli-linux-arm64 linux-aarch64 sitecmd",
    );
  });

  it("parses every script with Bash before a release can use it", () => {
    for (const script of RELEASE_SCRIPTS) {
      expect(() =>
        execFileSync("bash", ["-n", path.join(ROOT, SCRIPT_DIR, script)], {
          stdio: "pipe",
        }),
      ).not.toThrow();
    }
  });

  it("never pipes into a grep that stops at its first match", () => {
    // Bug: With pipefail, the command before the pipe can die once grep stops reading, so the
    // signer's check for links could miss one.
    const scripts = [
      ...fs.globSync(".github/**/*.{sh,yml}", { cwd: ROOT }),
      ...fs.globSync(".lefthook/**/*.sh", { cwd: ROOT }),
    ];
    expect(scripts.length).toBeGreaterThan(10);
    for (const script of scripts) {
      expect(read(script), script).not.toMatch(/\|\s*(?:\\\n\s*)?e?grep\s+-\w*[qmL]/);
    }
  });

  it.each([".github/workflows/release.yml", `${SCRIPT_DIR}/stage-signer-inputs.sh`])(
    "refuses a release file name with a second line in %s",
    (script) => {
      // Bug: grep checked each line alone, so one safe line let the whole name through.
      const check = read(script).match(/safe_name\(\) \{[^}]*\}/)[0];
      const accepts = (name) =>
        spawnSync("bash", ["-c", `${check}\nsafe_name "$1"`, "bash", name]).status === 0;
      expect(accepts("sitecmd-cli_1.0.0_linux-x86_64.tar.gz")).toBe(true);
      expect(accepts("../../evil\nsafe")).toBe(false);
      expect(accepts("../evil")).toBe(false);
    },
  );

  it("keeps GitHub expressions and platform line endings out of shell code", () => {
    for (const script of SCRIPT_STEPS.keys()) {
      const source = read(`${SCRIPT_DIR}/${script}`);
      expect(source).toMatch(/^set -[^\n]*\n/);
      expect(source).not.toContain("${{");
      expect(source).not.toContain("\r");
    }
  });
});
