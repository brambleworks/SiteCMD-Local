import { describe, expect, it } from "vitest";
import {
  expectGuardrailFailure,
  guardrailFailuresFor,
  mustMutate,
  realRead,
  rules,
} from "./guardrail-test-support.mjs";

const { releaseWorkflowSafetyFailures, standinTestFailures } = rules;
const workflow = ".github/workflows/release.yml";
const config = "apps/desktop/src-tauri/.config/nextest.toml";
const filter = "default-filter = 'not test(/(^|::)standin_/)'";

describe("release workspace test selection", () => {
  it.each([
    [workflow, "--profile release-real", "--profile ci", 'step "Rust tests"'],
    [
      workflow,
      "--profile ci",
      "--profile release-real",
      'step "Replay workspace tests with the stand-in"',
    ],
    [config, filter, "# " + filter, "must filter standin_ tests in profile release-real"],
    [
      config,
      filter,
      "default-filter = 'package(sitecmd-engine-host)'",
      "must filter standin_ tests in profile release-real",
    ],
    [config, "[profile.ci]", "[profile.ci]\n" + filter, "must keep the stand-in replay unfiltered"],
  ])("rejects a test selection change in %s (%s to %s)", (path, before, after, diagnostic) => {
    expectGuardrailFailure(
      releaseWorkflowSafetyFailures,
      (overlay) => overlay.set(path, mustMutate(realRead(path), before, after)),
      diagnostic,
    );
  });
});

describe("stand-in fixture test names", () => {
  const root = "apps/desktop/src-tauri/src/cli";

  it("accepts the workspace's fixture test names", () => {
    expect(guardrailFailuresFor(standinTestFailures, () => {})).toBe("");
  });

  it.each([
    ["lane_tests.rs", "standin_local_scan_needs_no_sign_in"],
    ["autofix/brief.rs", "standin_lists_a_module_finding_with_its_keyed_identity"],
  ])("requires the prefix in %s for %s", (file, name) => {
    const path = `${root}/${file}`;
    const unmarked = name.slice("standin_".length);
    expectGuardrailFailure(
      standinTestFailures,
      (overlay) => overlay.set(path, mustMutate(realRead(path), `fn ${name}(`, `fn ${unmarked}(`)),
      `test ${unmarked} references stand-in fixtures and must start with standin_.`,
    );
  });
});
