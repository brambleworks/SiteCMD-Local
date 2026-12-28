import { conditionOf, requiredStep } from "./ci-step-pins.mjs";
import { MACOS_ENTITLEMENT_CHECK, MACOS_ENTITLEMENTS } from "./guardrail-macos-signing-rules.mjs";
import { unconditionalWorkflowStep } from "./guardrail-text-utils.mjs";
import { isPinnedWorkflowImage, RUNNER_IMAGES } from "./guardrail-workflow-pins.mjs";
import {
  children,
  readJobs,
  runCommand,
  scalar,
  sequence,
  workflowFields,
  workflowJobSteps,
  workflowSteps,
} from "./guardrail-workflow-yaml.mjs";

const linuxReleaseRunners = {
  "linux-x86_64": "ubuntu-22.04",
  "linux-aarch64": "ubuntu-22.04-arm",
};

const linuxReleaseTargets = {
  "linux-x86_64": "x86_64-unknown-linux-musl",
  "linux-aarch64": "aarch64-unknown-linux-musl",
};

const linuxPinTargets = new Map(
  Object.entries(linuxReleaseRunners).map(([platform, runner]) => [
    runner,
    linuxReleaseTargets[platform],
  ]),
);
const pinBuildCommand = 'cargo build --release --locked --manifest-path crates/cli/Cargo.toml "$@"';
const pinVerifyCommand = 'node tools/scripts/verify-engine-pin.mjs "$binary"';
const pinnedTestCommand =
  "cargo nextest run --locked --no-fail-fast --workspace --profile release-real";
const pinPushPaths = [
  "engine.lock",
  "apps/desktop/src-tauri/crates/engine-host/**",
  ".github/scripts/release/sign-cli.sh",
  MACOS_ENTITLEMENTS,
  MACOS_ENTITLEMENT_CHECK,
  ".github/workflows/module-pin.yml",
];

function enginePinCachePrefix(runner) {
  return `engine-pin-${runner}${linuxPinTargets.has(runner) ? "-musl" : ""}`;
}

const runners = {
  "engine-pin-macos": RUNNER_IMAGES.macos,
  "engine-pin-linux": linuxReleaseRunners["linux-x86_64"],
  "engine-pin-linux-arm64": linuxReleaseRunners["linux-aarch64"],
  "engine-pin-windows": RUNNER_IMAGES.windows,
};

function rustCacheInputs(steps) {
  const cache = steps.find((step) => scalar(step.get("uses"))?.startsWith("Swatinem/rust-cache@"));
  return children(cache?.get("with"));
}

function rustCachePrefix(steps) {
  return scalar(rustCacheInputs(steps).get("prefix-key"));
}

export function enginePinWorkflowFailures(source) {
  const failures = [];
  const fields = workflowFields(source);
  const jobs = readJobs(fields);
  const steps = workflowJobSteps(jobs);
  const permissions = children(fields.get("permissions"));
  for (const [id, runner] of Object.entries(runners)) {
    const job = jobs.get(id) ?? new Map();
    const jobSteps = steps.get(id) ?? [];
    if (scalar(job.get("runs-on")) !== runner || job.has("strategy")) {
      failures.push(`ci.yml job ${id} must run on ${runner}.`);
    }
    const prefix = `engine-pin-${runner}`;
    if (rustCachePrefix(jobSteps) !== prefix) {
      failures.push(`ci.yml job ${id} must use cache prefix ${prefix}.`);
    }
    if (
      job.has("permissions") ||
      permissions.size !== 1 ||
      scalar(permissions.get("contents")) !== "read"
    ) {
      failures.push(`ci.yml job ${id} must grant only contents: read.`);
    }
    if (job.has("continue-on-error") || jobSteps.some((step) => step.has("continue-on-error"))) {
      failures.push(`ci.yml job ${id} must not set continue-on-error.`);
    }
    if (
      !jobSteps.some(
        (step) =>
          !step.has("if") &&
          runCommand(step)
            ?.split("\n")
            .includes('node tools/scripts/verify-engine-pin.mjs "$binary"'),
      )
    ) {
      failures.push(`ci.yml job ${id} must verify the embedded pin on every runner.`);
    }
  }
  return failures;
}

function includeRowsForRunner(job) {
  if (scalar(job?.get("runs-on")) !== "${{ matrix.os }}") return [];
  const matrix = children(children(job.get("strategy")).get("matrix"));
  return matrix.size === 1 ? workflowSteps(matrix.get("include")) : [];
}

export function publicEnginePinWorkflowFailures(fields, events, jobs, steps) {
  const failures = [];
  const push = events.get("push");
  if (
    events.size !== 2 ||
    events.get("pull_request")?.size !== 0 ||
    push?.size !== 2 ||
    sequence(push.get("branches")).join(",") !== "main" ||
    sequence(push.get("paths")).join(",") !== pinPushPaths.join(",")
  ) {
    failures.push(
      "module-pin.yml must run on pull requests and pushes to main that change engine or macOS signing inputs.",
    );
  }

  const job = jobs.get("verify-pin") ?? new Map();
  const jobSteps = steps.get("verify-pin") ?? [];
  const sameRepository = "github.event.pull_request.head.repo.full_name == github.repository";
  if (
    jobs.size !== 1 ||
    conditionOf(job) !==
      `github.repository == 'brambleworks/SiteCMD-Local' && (github.event_name == 'push' || ${sameRepository})`
  ) {
    failures.push("module-pin.yml must skip fork pull requests and run only in SiteCMD-Local.");
  }
  const permissions = children(fields.get("permissions"));
  if (
    job.has("permissions") ||
    permissions.size !== 1 ||
    scalar(permissions.get("contents")) !== "read"
  ) {
    failures.push("module-pin.yml must grant only contents: read.");
  }

  const rows = includeRowsForRunner(job);
  const targetRunners = Object.values(runners);
  const cache = rustCacheInputs(jobSteps);
  if (
    rows.length !== targetRunners.length ||
    !targetRunners.every((runner) =>
      rows.some(
        (row) =>
          scalar(row.get("os")) === runner &&
          scalar(row.get("prefix")) === enginePinCachePrefix(runner),
      ),
    ) ||
    scalar(cache.get("prefix-key")) !== "${{ matrix.prefix }}" ||
    scalar(cache.get("shared-key")) !== "engine-pin" ||
    scalar(cache.get("workspaces")) !== "apps/desktop/src-tauri -> target"
  ) {
    failures.push("module-pin.yml must restore the warm-engine-pin caches on all four runners.");
  }

  const commands = jobSteps
    .filter((step) => !step.has("if") && !step.has("continue-on-error"))
    .flatMap((step) => (runCommand(step) ?? "").split("\n"));
  const fetch = commands.indexOf("node tools/scripts/fetch-engine.mjs");
  const build = commands.indexOf(pinBuildCommand);
  const verify = commands.indexOf(pinVerifyCommand);
  if (job.has("continue-on-error") || fetch === -1 || build <= fetch || verify <= build) {
    failures.push(
      "module-pin.yml must fetch the pinned engine, build the CLI, and verify the embedded pin in order.",
    );
  }
  if (!runsMacosHardenedSmoke(jobSteps)) {
    failures.push(
      "module-pin.yml must run the hardened macOS engine smoke after building the CLI.",
    );
  }
  if (
    !jobSteps.some(
      (step, index) =>
        conditionOf(step) === `matrix.os == '${linuxReleaseRunners["linux-x86_64"]}'` &&
        !step.has("continue-on-error") &&
        runCommand(step) === pinnedTestCommand &&
        jobSteps
          .slice(0, index)
          .some((earlier) => runCommand(earlier) === "node tools/scripts/fetch-engine.mjs"),
    )
  ) {
    failures.push(
      "module-pin.yml must run the release-real Rust tests against the pinned engine on x86_64 Linux.",
    );
  }
  return failures;
}

function runsMacosHardenedSmoke(steps) {
  const commands = steps.map((step) => (runCommand(step) ?? "").split("\n"));
  const build = commands.findIndex((lines) => lines.includes(pinBuildCommand));
  const verify = commands.findIndex((lines) => lines.includes(pinVerifyCommand));
  const checks = [
    `codesign --force --sign - --options runtime --entitlements ${MACOS_ENTITLEMENTS} "$binary"`,
    `bash ${MACOS_ENTITLEMENT_CHECK} "$binary" arm64`,
    '"$binary" engine info',
    '"$binary" audit "$fixture" --format json |',
    "jq -e -s 'length == 1 and (.[0].issues | type == \"array\")' >/dev/null",
  ];
  return steps.some((step, index) => {
    const [sign, signature, info, audit, json] = checks.map((check) =>
      commands[index].indexOf(check),
    );
    return (
      build >= 0 &&
      build < index &&
      index < verify &&
      conditionOf(step) === "runner.os == 'macOS'" &&
      !step.has("continue-on-error") &&
      sign >= 0 &&
      signature === sign + 1 &&
      info > signature &&
      audit > info &&
      json > audit
    );
  });
}

function linuxPinTargetFailures(workflow, jobName, jobs) {
  const job = jobs.get(jobName);
  const rows = includeRowsForRunner(job);
  const steps = workflowJobSteps(jobs).get(jobName) ?? [];
  const targetFromMatrix =
    scalar(children(job?.get("env")).get("RUST_TARGET")) === "${{ matrix.rust_target }}";
  const buildsTarget =
    targetFromMatrix &&
    steps.some((step) => {
      const commands = runCommand(step)?.split("\n") ?? [];
      return (
        commands.includes('set -- --target "$RUST_TARGET"') && commands.includes(pinBuildCommand)
      );
    });
  return [...linuxPinTargets].flatMap(([runner, target]) =>
    buildsTarget &&
    rows.some(
      (row) => scalar(row.get("os")) === runner && scalar(row.get("rust_target")) === target,
    )
      ? []
      : [`${workflow} job ${jobName} must build ${target} on ${runner}.`],
  );
}

export function releaseRunnerBaselineFailures(read, { releaseWorkflow = true } = {}) {
  const workflowJobs = (file) => readJobs(workflowFields(read(`.github/workflows/${file}`)));
  const failures = [];
  const release = releaseWorkflow ? workflowJobs("release.yml") : new Map();
  for (const id of releaseWorkflow ? ["build", "verify-release"] : []) {
    const rows = includeRowsForRunner(release.get(id));
    for (const [target, runner] of Object.entries(linuxReleaseRunners)) {
      const matches = rows.filter((row) => scalar(row.get("target")) === target);
      if (matches.length !== 1 || scalar(matches[0].get("os")) !== runner) {
        failures.push(`release.yml job ${id} target ${target} must run on ${runner}.`);
      }
      const rustTarget = linuxReleaseTargets[target];
      if (id === "build" && scalar(matches[0]?.get("rust_target")) !== rustTarget) {
        failures.push(`release.yml job build target ${target} must build ${rustTarget}.`);
      }
    }
  }
  if (releaseWorkflow) {
    const smoke = (workflowJobSteps(release).get("verify-release") ?? []).find(
      (step) => scalar(step.get("name")) === "Smoke test the Linux CLI on Alpine",
    );
    const image = scalar(children(smoke?.get("env")).get("ALPINE_IMAGE"));
    const command = smoke ? (runCommand(smoke) ?? "") : "";
    if (
      !isPinnedWorkflowImage(image) ||
      !image.startsWith("alpine:") ||
      !command.includes('"$ALPINE_IMAGE"')
    ) {
      failures.push("release.yml must pin the Alpine Linux smoke image by tag and sha256 digest.");
    }
    if (!/^docker run .*--network none(?:\s|$)/m.test(command)) {
      failures.push("release.yml must run the Alpine Linux smoke container with --network none.");
    }
  }

  const ciJobs = workflowJobs("ci.yml");
  const armSmoke = ciJobs.get("cli-linux-arm64");
  const armRunner = linuxReleaseRunners["linux-aarch64"];
  if (scalar(armSmoke?.get("runs-on")) !== armRunner) {
    failures.push(`ci.yml job cli-linux-arm64 must run on ${armRunner}.`);
  }
  const ciSteps = workflowJobSteps(ciJobs);
  for (const [job, target] of [
    ["cli-build-smoke", linuxReleaseTargets["linux-x86_64"]],
    ["cli-linux-arm64", linuxReleaseTargets["linux-aarch64"]],
  ]) {
    const steps = ciSteps.get(job) ?? [];
    const commands = steps.flatMap((step) => runCommand(step)?.split("\n") ?? []);
    if (
      !commands.includes(
        `cargo build --locked --manifest-path crates/cli/Cargo.toml --target ${target}`,
      )
    ) {
      failures.push(`ci.yml job ${job} must build ${target}.`);
    }
    if (job === "cli-build-smoke") {
      const binary = `apps/desktop/src-tauri/target/${target}/debug/sitecmd_cli`;
      if (
        !steps.some(
          (step) =>
            requiredStep(step) &&
            runCommand(step) === "node tools/scripts/cli-smoke.mjs --standin" &&
            scalar(children(step.get("env")).get("SITECMD_CLI_BINARY")) === binary,
        )
      ) {
        failures.push(
          `ci.yml job ${job} must set SITECMD_CLI_BINARY to the ${target} binary on the smoke step.`,
        );
      }
    } else if (!commands.includes(`target/${target}/debug/sitecmd_cli --version`)) {
      failures.push(`ci.yml job ${job} must run the ${target} binary with --version.`);
    }
  }

  failures.push(
    ...linuxPinTargetFailures("module-pin.yml", "verify-pin", workflowJobs("module-pin.yml")),
  );
  const cacheJobs = workflowJobs("cache.yml");
  failures.push(...linuxPinTargetFailures("cache.yml", "warm-engine-pin", cacheJobs));
  const rows = includeRowsForRunner(cacheJobs.get("warm-engine-pin"));
  for (const runner of Object.values(runners)) {
    const prefix = enginePinCachePrefix(runner);
    const matches = rows.filter(
      (row) => scalar(row.get("os")) === runner || scalar(row.get("prefix")) === prefix,
    );
    if (
      matches.length !== 1 ||
      scalar(matches[0].get("os")) !== runner ||
      scalar(matches[0].get("prefix")) !== prefix
    ) {
      failures.push(`cache.yml job warm-engine-pin must warm ${runner} with prefix ${prefix}.`);
    }
  }
  const cacheSteps = workflowJobSteps(cacheJobs).get("warm-engine-pin") ?? [];
  if (rustCachePrefix(cacheSteps) !== "${{ matrix.prefix }}") {
    failures.push("cache.yml job warm-engine-pin must use matrix.prefix as its cache prefix.");
  }
  return failures;
}

export function releasePinStepIsComplete(job) {
  const step = job
    .split(/^ {6}- /m)
    .find((step) => step.startsWith("name: Verify the embedded engine pin\n"));
  return Boolean(
    step &&
    unconditionalWorkflowStep(step) &&
    step.includes('          node tools/scripts/verify-engine-pin.mjs "$binary"\n') &&
    step.includes(
      [
        '          if [ "$TARGET" = darwin-universal ]; then',
        '            lipo "$binary" -thin x86_64 -output cli-check/sitecmd-x86_64',
        "            chmod +x cli-check/sitecmd-x86_64",
        "            node tools/scripts/verify-engine-pin.mjs cli-check/sitecmd-x86_64",
        "          fi",
      ].join("\n"),
    ),
  );
}
