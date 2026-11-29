import { expect, it } from "vitest";

import { repoGuardrailFailures } from "./check-repo-guardrails.mjs";
import { expectGuardrailFailure, realRead, mustMutate } from "./guardrail-test-support.mjs";
import { projectMetadataReadFailures } from "./lib/guardrail-project-metadata-rules.mjs";

it("rejects project metadata reads that bypass the real bounded project reader", () => {
  const path = "apps/desktop/src-tauri/src/core/project_listing.rs";
  const failures = projectMetadataReadFailures((file) =>
    file === path
      ? mustMutate(
          realRead(file),
          "read_project_path(&self.dir, path, limit)",
          "read_unbounded(path)",
        )
      : realRead(file),
  );
  expect(failures).toContain(
    "Project detection must use shared bounded reads for repository-controlled metadata.",
  );
});

it.each(["cli/init.rs", "core/fix_templates/build_check.rs", "core/fix_templates/hosts.rs"])(
  "the repository guardrail rejects an unbounded metadata read in %s",
  (reader) => {
    const file = `apps/desktop/src-tauri/src/${reader}`;
    expectGuardrailFailure(
      repoGuardrailFailures,
      (overlay) => {
        overlay.set(
          file,
          realRead(file) +
            '\nfn read_manifest_unbounded() {\n    let _ = std::fs::read_to_string("package.json");\n}\n',
        );
      },
      "Project detection must use shared bounded reads for repository-controlled metadata.",
    );
  },
);
