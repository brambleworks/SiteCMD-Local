import { expect, it } from "vitest";
import { realRead } from "./guardrail-test-support.mjs";
import {
  children,
  readJobs,
  runCommand,
  scalar,
  workflowFields,
  workflowJobSteps,
} from "./lib/guardrail-workflow-yaml.mjs";
import { workflowSafetyFailures } from "./lib/guardrail-workflow-rules.mjs";

const MATRIX_OS = "${{ matrix.os }}";

it.each([
  ["cli-build-smoke", "x86_64"],
  ["cli-linux-arm64", "aarch64"],
])("rejects a glibc build in CI job %s", (job, arch) => {
  const target = `${arch}-unknown-linux-musl`;
  const read = (file) =>
    file === ".github/workflows/ci.yml"
      ? realRead(file).replace(`--target ${target}`, `--target ${arch}-unknown-linux-gnu`)
      : realRead(file);
  expect(
    workflowSafetyFailures(read, () => [".github/workflows/ci.yml"], { exported: true }),
  ).toContain(`ci.yml job ${job} must build ${target}.`);
});

it.each([
  [
    "an unset SITECMD_CLI_BINARY on the smoke step",
    "SITECMD_CLI_BINARY:",
    "UNUSED_CLI_BINARY:",
    "ci.yml job cli-build-smoke must set SITECMD_CLI_BINARY to the x86_64-unknown-linux-musl binary on the smoke step.",
  ],
  [
    "a non-musl binary on the smoke step",
    "SITECMD_CLI_BINARY: apps/desktop/src-tauri/target/x86_64-unknown-linux-musl",
    "SITECMD_CLI_BINARY: apps/desktop/src-tauri/target/x86_64-unknown-linux-gnu",
    "ci.yml job cli-build-smoke must set SITECMD_CLI_BINARY to the x86_64-unknown-linux-musl binary on the smoke step.",
  ],
  [
    "a condition on the smoke step",
    "      - name: Run stand-in smoke tests\n",
    "      - name: Run stand-in smoke tests\n        if: false\n",
    "ci.yml job cli-build-smoke must set SITECMD_CLI_BINARY to the x86_64-unknown-linux-musl binary on the smoke step.",
  ],
  [
    "a non-musl arm64 version check",
    "target/aarch64-unknown-linux-musl/debug/sitecmd_cli --version",
    "target/aarch64-unknown-linux-gnu/debug/sitecmd_cli --version",
    "ci.yml job cli-linux-arm64 must run the aarch64-unknown-linux-musl binary with --version.",
  ],
])("rejects %s in CI", (_name, before, after, message) => {
  const workflow = ".github/workflows/ci.yml";
  const original = realRead(workflow);
  expect(original).toContain(before);
  const read = (file) => (file === workflow ? original.replace(before, after) : realRead(file));
  expect(workflowSafetyFailures(read, () => [workflow], { exported: true })).toContain(message);
});

it.each([
  ["module-pin", "verify-pin", "ubuntu-22.04", "x86_64"],
  ["module-pin", "verify-pin", "ubuntu-22.04-arm", "aarch64"],
  ["cache", "warm-engine-pin", "ubuntu-22.04", "x86_64"],
  ["cache", "warm-engine-pin", "ubuntu-22.04-arm", "aarch64"],
])("rejects a glibc %s target in %s on %s", (name, job, runner, arch) => {
  const target = `${arch}-unknown-linux-musl`;
  const workflow = `.github/workflows/${name}.yml`;
  const read = (file) =>
    file === workflow
      ? realRead(file).replace(`rust_target: ${target}`, `rust_target: ${arch}-unknown-linux-gnu`)
      : realRead(file);
  expect(workflowSafetyFailures(read, () => [workflow], { exported: true })).toContain(
    `${name}.yml job ${job} must build ${target} on ${runner}.`,
  );
});

it("rejects network access in the Alpine release smoke container", () => {
  const workflow = ".github/workflows/release.yml";
  const read = (file) =>
    file === workflow ? realRead(file).replace("--network none", "--network host") : realRead(file);
  expect(workflowSafetyFailures(read, () => [workflow], { exported: true })).toContain(
    "release.yml must run the Alpine Linux smoke container with --network none.",
  );
});

it.each([
  ["linux-x86_64", "x86_64"],
  ["linux-aarch64", "aarch64"],
])("rejects glibc release targets for %s", (target, arch) => {
  const read = (file) =>
    file === ".github/workflows/release.yml"
      ? realRead(file).replace(`${arch}-unknown-linux-musl`, `${arch}-unknown-linux-gnu`)
      : realRead(file);
  expect(
    workflowSafetyFailures(read, () => [".github/workflows/release.yml"], { exported: true }),
  ).toContain(`release.yml job build target ${target} must build ${arch}-unknown-linux-musl.`);
});

it("rejects an unpinned Alpine smoke image for the Linux release", () => {
  const read = (file) =>
    file === ".github/workflows/release.yml"
      ? realRead(file).replace(/(alpine:3)@sha256:[0-9a-f]{64}/, "$1")
      : realRead(file);
  expect(
    workflowSafetyFailures(read, () => [".github/workflows/release.yml"], { exported: true }),
  ).toContain("release.yml must pin the Alpine Linux smoke image by tag and sha256 digest.");
});

it.each([
  [
    "release linux-x86_64 moved to ubuntu-26.04",
    "release",
    "os: ubuntu-22.04\n            target: linux-x86_64",
    "os: ubuntu-26.04\n            target: linux-x86_64",
    "release.yml job build target linux-x86_64 must run on ubuntu-22.04.",
  ],
  [
    "release linux-aarch64 moved to ubuntu-26.04-arm",
    "release",
    "os: ubuntu-22.04-arm\n            target: linux-aarch64",
    "os: ubuntu-26.04-arm\n            target: linux-aarch64",
    "release.yml job build target linux-aarch64 must run on ubuntu-22.04-arm.",
  ],
  [
    "release build ignoring its matrix runner",
    "release",
    `runs-on: ${MATRIX_OS}`,
    "runs-on: ubuntu-26.04",
    "release.yml job build target linux-x86_64 must run on ubuntu-22.04.",
  ],
  [
    "release verification moved to ubuntu-26.04",
    "release",
    "os: ubuntu-22.04\n            target: linux-x86_64\n          - os:",
    "os: ubuntu-26.04\n            target: linux-x86_64\n          - os:",
    "release.yml job verify-release target linux-x86_64 must run on ubuntu-22.04.",
  ],
  [
    "CI arm64 CLI smoke test moved to ubuntu-26.04-arm",
    "ci",
    "runs-on: ubuntu-22.04-arm",
    "runs-on: ubuntu-26.04-arm",
    "ci.yml job cli-linux-arm64 must run on ubuntu-22.04-arm.",
  ],
  [
    "cache warmer moved to ubuntu-26.04",
    "cache",
    "os: ubuntu-22.04\n            prefix:",
    "os: ubuntu-26.04\n            prefix:",
    "cache.yml job warm-engine-pin must warm ubuntu-22.04 with prefix engine-pin-ubuntu-22.04-musl.",
  ],
  [
    "cache warmer using the wrong arm64 prefix",
    "cache",
    "prefix: engine-pin-ubuntu-22.04-arm-musl",
    "prefix: engine-pin-ubuntu-26.04-arm-musl",
    "cache.yml job warm-engine-pin must warm ubuntu-22.04-arm with prefix engine-pin-ubuntu-22.04-arm-musl.",
  ],
  [
    "cache warmer ignoring the matrix prefix",
    "cache",
    "prefix-key: ${{ matrix.prefix }}",
    "prefix-key: engine-pin",
    "cache.yml job warm-engine-pin must use matrix.prefix as its cache prefix.",
  ],
])("rejects %s", (_scenario, name, before, after, diagnostic) => {
  const path = `.github/workflows/${name}.yml`;
  const source = realRead(path);
  expect(source).toContain(before);
  const read = (file) => (file === path ? source.replace(before, after) : realRead(file));
  expect(
    workflowSafetyFailures(read, () => [".github/workflows/release.yml"], { exported: true }),
  ).toContain(diagnostic);
});

it("warms the musl debug dependencies on the merge queue's runner and cache key", () => {
  const { steps: warmSteps } = workflowJob("cache", "warm");
  const { steps: smokeSteps, job: smokeJob } = workflowJob("ci", "cli-build-smoke");
  const cache = (steps) =>
    steps.find((step) => (scalar(step.get("uses")) ?? "").startsWith("Swatinem/rust-cache@"));
  const build = (steps) =>
    steps.find((step) => runCommand(step)?.includes("--target x86_64-unknown-linux-musl"));
  expect(realRead(".github/workflows/cache.yml")).toContain(
    `os: [${scalar(smokeJob.get("runs-on"))}, macos-26]`,
  );
  expect(scalar(children(cache(warmSteps).get("with")).get("shared-key"))).toBe("ci-dependencies");
  expect(scalar(children(cache(smokeSteps).get("with")).get("shared-key"))).toBe("ci-dependencies");
  expect(
    warmSteps.some((step) => runCommand(step)?.includes("apt-get install -y musl-tools")),
  ).toBe(true);
  expect(build(warmSteps)).toBeDefined();
  expect(runCommand(build(warmSteps))).toBe(runCommand(build(smokeSteps)));
  expect(children(build(warmSteps).get("env"))).toEqual(children(build(smokeSteps).get("env")));
});

it.each([
  ["cli-build-smoke", "x86_64"],
  ["cli-linux-arm64", "aarch64"],
])("runs the release Alpine audit before tagging in %s", (id, arch) => {
  const title = "Smoke test the Linux CLI on Alpine";
  const alpine = (steps) => steps.find((step) => scalar(step.get("name")) === title);
  const release = alpine(workflowJob("release", "verify-release").steps);
  const ci = alpine(workflowJob("ci", id).steps);
  expect(ci).toBeDefined();
  expect(children(ci.get("env"))).toEqual(
    new Map([["ALPINE_IMAGE", children(release.get("env")).get("ALPINE_IMAGE")]]),
  );
  const expected = runCommand(release)
    .replace(" --env EXPECTED_VERSION", "")
    .replace(
      "cli-check/sitecmd",
      `apps/desktop/src-tauri/target/${arch}-unknown-linux-musl/debug/sitecmd_cli`,
    )
    .split("\n")
    .filter((line) => !line.includes("sitecmd --version"))
    .join("\n");
  expect(runCommand(ci)).toBe(expected);
});

function workflowJob(workflow, id) {
  const jobs = readJobs(workflowFields(realRead(`.github/workflows/${workflow}.yml`)));
  return { job: jobs.get(id), steps: workflowJobSteps(jobs).get(id) };
}
