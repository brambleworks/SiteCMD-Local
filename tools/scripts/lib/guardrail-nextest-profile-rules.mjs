import { commandWords } from "./ci-step-pins.mjs";
import {
  readJobs,
  runCommand,
  scalar,
  workflowFields,
  workflowJobSteps,
} from "./guardrail-workflow-yaml.mjs";
import { tomlFields, tomlText, tomlTokens } from "./toml-fields.mjs";

const CONFIG = "apps/desktop/src-tauri/.config/nextest.toml";
const RELEASE_FILTER = "not test(/(^|::)standin_/)";
const RELEASE_TEST_COMMAND = "cargo nextest run --locked --no-fail-fast --workspace --profile";

function requestedProfiles(steps) {
  const profiles = new Set();
  for (const step of steps) {
    const run = (runCommand(step) ?? "").replace(/\\\r?\n/g, " ");
    for (const [command, ...args] of commandWords(run)) {
      const [subcommand, nested] = args[0]?.startsWith("+") ? args.slice(1) : args;
      const invokesNextest =
        subcommand === "nextest" || (subcommand === "llvm-cov" && nested === "nextest");
      if (command !== "cargo-nextest" && !(command === "cargo" && invokesNextest)) continue;
      for (let index = 0; index < args.length; index++) {
        const arg = args[index];
        if (arg === "--" || arg.startsWith("#")) break;
        const profile = arg === "--profile" ? args[++index] : arg.match(/^--profile=(.*)$/)?.[1];
        if (profile !== undefined) profiles.add(profile.replace(/^(['"])(.*)\1$/, "$2"));
      }
    }
  }
  return profiles;
}

function readConfig(read) {
  try {
    return read(CONFIG);
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
    return "";
  }
}

function configuredProfiles(source) {
  const tokens = [...tomlTokens(source)]
    .map(([token]) => token)
    .filter((token) => !token.startsWith("#"));
  const profiles = new Set();
  for (const [index, token] of tokens.entries()) {
    if (token !== "[" || (index > 0 && tokens[index - 1] !== "\n")) continue;
    const [table, dot, profile, close, next] = tokens.slice(index + 1, index + 6);
    if (tomlText(table) === "profile" && dot === "." && close === "]" && (!next || next === "\n")) {
      profiles.add(tomlText(profile));
    }
  }
  return profiles;
}

export function nextestProfileFailures(read, workflow, steps) {
  const requested = requestedProfiles([...steps.values()].flat());
  if (requested.size === 0) return [];
  const configured = configuredProfiles(readConfig(read));
  return [...requested]
    .filter((profile) => !configured.has(profile))
    .map(
      (profile) =>
        `${workflow} uses nextest profile ${profile}, but ${CONFIG} has no [profile.${profile}] table.`,
    );
}

export function releaseNextestProfileFailures(read, source) {
  const steps = workflowJobSteps(readJobs(workflowFields(source)));
  const failures = nextestProfileFailures(read, "release.yml", steps);
  const preflight = steps.get("preflight") ?? [];
  for (const [name, profile] of [
    ["Rust tests", "release-real"],
    ["Replay workspace tests with the stand-in", "ci"],
  ]) {
    const step = preflight.find((step) => scalar(step.get("name")) === name);
    if (
      !step ||
      step.has("if") ||
      scalar(step.get("working-directory")) !== "apps/desktop/src-tauri" ||
      runCommand(step) !== `${RELEASE_TEST_COMMAND} ${profile}`
    ) {
      failures.push(
        `release.yml preflight step "${name}" must run the workspace with nextest profile ${profile}.`,
      );
    }
  }
  const filters = new Map(
    tomlFields(readConfig(read))
      .filter(
        ({ path }) => path.length === 3 && path[0] === "profile" && path[2] === "default-filter",
      )
      .map(({ path, value }) => [path[1], value]),
  );
  if (filters.get("release-real") !== RELEASE_FILTER) {
    failures.push(`${CONFIG} must filter standin_ tests in profile release-real.`);
  }
  if ([filters.get("ci"), filters.get("default")].some((value) => value && value !== "all()")) {
    failures.push(`${CONFIG} must keep the stand-in replay unfiltered.`);
  }
  return failures;
}
