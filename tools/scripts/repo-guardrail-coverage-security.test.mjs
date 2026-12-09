import { describe, it } from "vitest";
import {
  GUARDRAIL_TEST_TIMEOUT_MS,
  expectGuardrailFailure,
  mustMutate,
  readFixtureFile,
  writeFixtureFile,
  rules,
} from "./guardrail-test-support.mjs";

const { releaseArtifactSafetyFailures } = rules;

describe.concurrent(
  "repo guardrail coverage: security and privileged boundaries",
  { timeout: GUARDRAIL_TEST_TIMEOUT_MS },
  () => {
    it("fails when an Unreleased changelog list has a blank line between entries", () => {
      // A loose list in CHANGELOG.md failed the engine's release checks once its pin moved here.
      expectGuardrailFailure(
        releaseArtifactSafetyFailures,
        (fixtureRoot) => {
          const changelog = readFixtureFile(fixtureRoot, "CHANGELOG.md");
          writeFixtureFile(
            fixtureRoot,
            "CHANGELOG.md",
            mustMutate(
              changelog,
              "## [Unreleased]\n",
              "## [Unreleased]\n\n### Fixed\n\n- First entry.\n\n- Second entry.\n",
            ),
          );
        },
        "CHANGELOG.md's Unreleased entries must be one tight list per heading",
      );
    });

    it("fails when the public history helper stops creating a signed root commit", () => {
      expectGuardrailFailure(
        releaseArtifactSafetyFailures,
        (fixtureRoot) => {
          const script = readFixtureFile(fixtureRoot, "tools/scripts/prepare-public-history.mjs");
          writeFixtureFile(
            fixtureRoot,
            "tools/scripts/prepare-public-history.mjs",
            mustMutate(
              script,
              '["commit-tree", "-S", details.tree, "-m", "Publish SiteCMD source"]',
              '["commit-tree", details.tree, "-m", "Publish SiteCMD source"]',
            ),
          );
        },
        "publication helper must default to a dry run",
      );
    });

    it("fails when the public history helper stops proving exact ref coverage", () => {
      expectGuardrailFailure(
        releaseArtifactSafetyFailures,
        (fixtureRoot) => {
          const scriptPath = "tools/scripts/prepare-public-history.mjs";
          const script = readFixtureFile(fixtureRoot, scriptPath);
          writeFixtureFile(
            fixtureRoot,
            scriptPath,
            mustMutate(
              script,
              '["bundle", "list-heads", backup]',
              '["bundle", "heads-unchecked", backup]',
            ),
          );
        },
        "publication helper must default to a dry run",
      );
    });

    it("fails when a dispatchable workflow's job uses release-publish", () => {
      expectGuardrailFailure(
        releaseArtifactSafetyFailures,
        (fixtureRoot) => {
          writeFixtureFile(
            fixtureRoot,
            ".github/workflows/manual-publish.yml",
            [
              "name: Manual publish",
              "on:",
              "  workflow_dispatch:",
              "jobs:",
              "  publish:",
              "    runs-on: ubuntu-22.04",
              "    permissions:",
              "      id-token: write",
              "    environment:",
              "      name: release-publish",
              "    steps:",
              "      - run: echo publish",
              "",
            ].join("\n"),
          );
        },
        ".github/workflows/manual-publish.yml#publish",
      );
    });

    it("fails when a release helper script reads the stored publish key", () => {
      expectGuardrailFailure(
        releaseArtifactSafetyFailures,
        (fixtureRoot) => {
          writeFixtureFile(
            fixtureRoot,
            ".github/scripts/release/advance-manifest.sh",
            'curl -H "Authorization: Bearer ${RELEASE_ADMIN_KEY}" https://releases.sitecmd.com/api/releases-admin\n',
          );
        },
        "RELEASE_ADMIN_KEY must not return to the release pipeline (found in .github/scripts/release/advance-manifest.sh)",
      );
    });
  },
);
