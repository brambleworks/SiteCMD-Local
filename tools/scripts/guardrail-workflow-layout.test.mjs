import { expect, it } from "vitest";
import { mustMutate, realRead, ROOT, rules } from "./guardrail-test-support.mjs";
import { repoGuardrailFailures } from "./check-repo-guardrails.mjs";
import { workflowLayoutFailures } from "./lib/guardrail-workflow-layout-rules.mjs";

const RELEASE = ".github/workflows/release.yml";
const CI = ".github/workflows/ci.yml";

function failuresAfter(file, before, after) {
  const overlay = new Map([[file, mustMutate(realRead(file), before, after)]]);
  return rules.overlayIo(ROOT, overlay);
}

// Bug: each other rule reads a workflow by its text, so another spelling of the same YAML hid a change.
const NPM_JOB = "  publish-npm:\n";
const PLAIN = "must use plain YAML";
const WRITE = "write access";
it.each([
  ["a quoted key", RELEASE, NPM_JOB, `${NPM_JOB}    "environment": release-publish\n`, PLAIN],
  ["an escape", RELEASE, NPM_JOB, `${NPM_JOB}    name: "release\\x2dpublish"\n`, PLAIN],
  ["an anchor", RELEASE, NPM_JOB, `${NPM_JOB}    env: &shared\n`, PLAIN],
  ["an alias", RELEASE, NPM_JOB, `${NPM_JOB}    env: *shared\n`, PLAIN],
  ["a tag", RELEASE, NPM_JOB, `${NPM_JOB}    name: !!str npm\n`, PLAIN],
  ["a flow mapping", RELEASE, NPM_JOB, `${NPM_JOB}    env: { A: b }\n`, PLAIN],
  ["a value on the next line", RELEASE, NPM_JOB, `${NPM_JOB}    name:\n      npm\n`, PLAIN],
  ["a value over two lines", RELEASE, NPM_JOB, `${NPM_JOB}    name: npm\n      publish\n`, PLAIN],
  ["a dash alone", RELEASE, "    steps:\n", "    steps:\n      -\n        run: true\n", PLAIN],
  ["a folded command", RELEASE, "run: pnpm engine:fetch", "run: >\n          pnpm x", PLAIN],
  ["an ignored failure", CI, "    steps:\n", "    continue-on-error: true\n    steps:\n", "hides"],
  [
    "an ignored failure beside a block",
    RELEASE,
    "    steps:\n",
    "    steps:\n      - run: |\n          true\n        continue-on-error: true\n",
    "hides",
  ],
  ["passed-on secrets", RELEASE, NPM_JOB, `${NPM_JOB}    secrets: inherit\n`, "name each secret"],
  ["an indexed secret", RELEASE, "secrets.GITHUB_TOKEN", "secrets['A']", "as secrets.NAME"],
  ["a secret in capitals", RELEASE, "secrets.GITHUB_TOKEN", "SECRETS.A", "as secrets.NAME"],
  [
    "a secret after a quoted brace",
    RELEASE,
    "secrets.GITHUB_TOKEN",
    "format('}}', secrets['A'])",
    "as secrets.NAME",
  ],
  [
    "an expression without an end",
    RELEASE,
    "${{ secrets.GITHUB_TOKEN }}",
    "${{ 'a }}",
    "to its end",
  ],
  ["every secret at once", RELEASE, "secrets.GITHUB_TOKEN", "toJSON(secrets)", "as secrets.NAME"],
  ["a new write grant", RELEASE, "  preflight:\n", "  preflight:\n    x: write\n", WRITE],
  ["a quoted grant", CI, "  contents: read", '  contents: "write"', WRITE],
  ["a grant after two spaces", CI, "  contents: read", "  contents:  write", WRITE],
  ["a grant in a block", CI, "  contents: read", "  contents: |-\n    write", WRITE],
  ["an unknown grant", CI, "  contents: read", "  contents: ${{ vars.ACCESS }}", WRITE],
  [
    "a quoted workflow-wide grant",
    CI,
    "permissions:\n  contents: read",
    'permissions: "write-all"',
    WRITE,
  ],
  ["a workflow-wide grant", CI, "permissions:\n  contents: read", "permissions: write-all", WRITE],
  ["a conditional release job", RELEASE, NPM_JOB, `${NPM_JOB}    if: always()\n`, "condition on"],
])("refuses %s in a workflow", (_name, file, before, after, message) => {
  const { read, listFiles } = failuresAfter(file, before, after);
  expect(workflowLayoutFailures(read, listFiles).join("\n")).toContain(message);
});

it("runs on the committed workflows as part of the repository guardrails", () => {
  const { read, listFiles } = rules.overlayIo(ROOT);
  expect(workflowLayoutFailures(read, listFiles)).toEqual([]);
  const io = failuresAfter(CI, "    steps:\n", "    continue-on-error: true\n    steps:\n");
  expect(repoGuardrailFailures(io).join("\n")).toContain("must not set continue-on-error");
});
