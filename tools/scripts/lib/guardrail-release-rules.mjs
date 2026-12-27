import { workflowJobEnvironments } from "./guardrail-text-utils.mjs";

export function releaseArtifactSafetyFailures(
  read,
  exists,
  listFiles,
  { releaseWorkflow: hasRelease = true } = {},
) {
  const failures = [];
  const check = (condition, message) => {
    if (!condition) failures.push(message);
  };

  // Tauri bundles every app-package binary, so tools belong in examples or sibling crates.
  const appBinDir = "apps/desktop/src-tauri/src/bin";
  const strayAppBins = exists(appBinDir) ? listFiles(appBinDir, (f) => f.endsWith(".rs")) : [];
  check(
    strayAppBins.length === 0,
    `apps/desktop/src-tauri/src/bin must contain no Rust binaries (found: ${strayAppBins.join(", ")}). Put dev tools in apps/desktop/src-tauri/crates/runtime/examples/ and shipped tools in a separate workspace package so tauri-bundler never ships them in the app.`,
  );

  // Only the isolated publisher may upload immutable, hash-verified artifacts.
  const releaseWorkflow = hasRelease ? read(".github/workflows/release.yml") : "";
  const releaseScript = read("tools/scripts/release.mjs");
  const tagReleaseScript = read("tools/scripts/tag-release.mjs");
  const publicHistoryScript = read("tools/scripts/prepare-public-history.mjs");
  const rootPackage = read("package.json");
  const signedReleaseTag =
    // The notes template must end with a newline: verbatim cleanup keeps the
    // message byte-exact, and without the terminator the signature block lands
    // on the last message line where git cannot find it.
    /\["tag",\s*"-s",\s*"--cleanup=verbatim",\s*"-m",\s*`Release \$\{tag\}`,\s*"-m",\s*`\$\{releaseNotes\}\\n`,\s*tag\]/.test(
      tagReleaseScript,
    );
  const connectedClient = read("apps/desktop/src-tauri/src/connected_service.rs");
  const jobSection = (jobName) => {
    const match = releaseWorkflow.match(
      new RegExp(`\\n  ${jobName}:\\n[\\s\\S]*?(?=\\n  [A-Za-z0-9_-]+:\\n|$)`),
    );
    return match?.[0] ?? "";
  };
  const publishJob = jobSection("publish-release");
  const publishProbeJob = jobSection("validate-publish-key");
  const nonPublisherWorkflow = releaseWorkflow.replace(publishJob, "").replace(publishProbeJob, "");
  check(
    !hasRelease ||
      (publishJob.includes("needs: [prepare-candidate, verify-release]") &&
        publishJob.includes("name: release-publish") &&
        publishJob.includes('aws s3api put-object --bucket sitecmd-releases --key "$object_key"') &&
        publishJob.includes("--body \"$local_path\" --if-none-match '*'") &&
        publishJob.includes("(PreconditionFailed) when calling the PutObject operation:") &&
        publishJob.includes('aws s3 cp "s3://sitecmd-releases/$object_key" "$existing"') &&
        publishJob.includes('if [ "$actual_hash" != "$expected_hash" ]') &&
        publishJob.includes("already exists with different bytes") &&
        !publishJob.includes("aws s3api head-object") &&
        !publishJob.includes('aws s3 cp "$local_path"') &&
        !publishJob.includes("uses: actions/checkout@") &&
        !nonPublisherWorkflow.includes("aws s3 cp ") &&
        !nonPublisherWorkflow.includes("aws s3api put-object ") &&
        !nonPublisherWorkflow.includes("${{ secrets.R2_ACCESS_KEY_ID }}") &&
        !nonPublisherWorkflow.includes("${{ secrets.R2_SECRET_ACCESS_KEY }}") &&
        !nonPublisherWorkflow.includes("${{ secrets.R2_ACCOUNT_ID }}") &&
        !nonPublisherWorkflow.includes("audience=https://releases.sitecmd.com") &&
        publishProbeJob.includes("name: release-publish") &&
        !publishProbeJob.includes("${{ secrets.R2_ACCESS_KEY_ID }}") &&
        !publishProbeJob.includes("${{ secrets.R2_SECRET_ACCESS_KEY }}") &&
        !publishProbeJob.includes("${{ secrets.R2_ACCOUNT_ID }}")),
    "release.yml must keep R2 credentials and the releases-audience OIDC token request in the checkout-free publish-release job, after secretless verification, and create release objects conditionally, comparing existing bytes on a precondition failure; only the release-publish-environment validate-publish-key probe may also request that token, and it must hold no R2 credentials.",
  );

  // The releases worker accepts any OIDC token minted in release-publish on a
  // v* tag, so membership of that environment is now the publish credential,
  // and a stored key would be a second, longer-lived way to move `latest`.
  const staticPublishKeyFiles = listFiles(".github", () => true).filter((file) =>
    read(file).includes("RELEASE_ADMIN_KEY"),
  );
  check(
    staticPublishKeyFiles.length === 0,
    `RELEASE_ADMIN_KEY must not return to the release pipeline (found in ${staticPublishKeyFiles.join(", ")}); publishing authenticates with the job's GitHub Actions OIDC token for https://releases.sitecmd.com.`,
  );
  // Any workflow can be dispatched against a tag ref, and an expression could
  // resolve to either publish environment, so both count as membership.
  const workflowFiles = listFiles(".github/workflows", (file) => /\.ya?ml$/.test(file));
  const environmentJobs = (name) =>
    workflowFiles
      .flatMap((file) =>
        workflowJobEnvironments(read(file))
          // GitHub ignores case in an environment name.
          .filter(({ block }) => block.toLowerCase().includes(name) || block.includes("${{"))
          .map(({ job }) => `${file}#${job}`),
      )
      .sort();
  const releaseJobs = (...jobs) => jobs.map((job) => `.github/workflows/release.yml#${job}`);
  const releasePublishJobs = environmentJobs("release-publish");
  check(
    releasePublishJobs.join(",") ===
      (hasRelease ? releaseJobs("publish-release", "validate-publish-key").join(",") : ""),
    `Only release.yml's validate-publish-key and publish-release jobs may use the release-publish environment (found: ${releasePublishJobs.join(", ")}); every job there can mint the OIDC token the releases worker accepts, and an expression environment could resolve to it.`,
  );
  // npm trusted publishing accepts an OIDC token from release.yml in
  // npm-publish, so membership of that environment is the npm credential.
  const npmPublishJobs = environmentJobs("npm-publish");
  check(
    npmPublishJobs.join(",") === (hasRelease ? releaseJobs("publish-npm").join(",") : ""),
    `Only release.yml's publish-npm job may use the npm-publish environment, and it must use no other (found: ${npmPublishJobs.join(", ")}); npm's trusted publisher accepts an OIDC token from any job there, and an expression environment could resolve to it.`,
  );
  const storedNpmTokenFiles = listFiles(".github", () => true).filter((file) =>
    /\b(?:NPM_TOKEN|NODE_AUTH_TOKEN)\b/.test(read(file)),
  );
  check(
    storedNpmTokenFiles.length === 0,
    `A stored npm token must not return to the release pipeline (found in ${storedNpmTokenFiles.join(", ")}); publish-npm authenticates through npm trusted publishing with its GitHub Actions OIDC token.`,
  );
  check(
    signedReleaseTag &&
      tagReleaseScript.includes('if (branch !== "main")') &&
      tagReleaseScript.includes('"refs/remotes/origin/main"') &&
      tagReleaseScript.includes("if (head !== originMain)") &&
      !tagReleaseScript.includes('git", ["push"'),
    "tools/scripts/tag-release.mjs must create a signed annotated tag with verbatim changelog notes only from a clean main commit that exactly matches origin/main, and it must never push.",
  );
  check(
    releaseScript.includes("prepareChangelogRelease") &&
      releaseScript.includes('const CHANGELOG_FILE = "CHANGELOG.md"') &&
      releaseScript.includes("fs.writeFileSync(path.join(ROOT, CHANGELOG_FILE)") &&
      releaseScript.includes('branch === "main" || !branch.startsWith("release/")') &&
      !releaseScript.includes("--allow-branch") &&
      !releaseScript.includes("--no-git") &&
      !releaseScript.includes('gitRun("commit"') &&
      !releaseScript.includes('gitRun("tag"'),
    "tools/scripts/release.mjs must prepare version and changelog changes only on a clean release/* branch; it must never commit, tag, or permit a main-branch override.",
  );
  check(
    rootPackage.includes('"release:tag": "node ./tools/scripts/tag-release.mjs"') &&
      rootPackage.includes(
        '"publication:prepare": "node ./tools/scripts/prepare-public-history.mjs"',
      ) &&
      publicHistoryScript.includes('["status", "--porcelain", "--untracked-files=all"]') &&
      publicHistoryScript.includes('["symbolic-ref", "--short", "HEAD"]') &&
      publicHistoryScript.includes("if (!options.apply) return") &&
      publicHistoryScript.includes("--confirm-rewrite-main") &&
      publicHistoryScript.includes('["bundle", "create", backup, "--all", "HEAD"]') &&
      publicHistoryScript.includes('["bundle", "verify", backup]') &&
      publicHistoryScript.includes('["bundle", "list-heads", backup]') &&
      publicHistoryScript.includes(
        "local refs changed while the private bundle was being created",
      ) &&
      publicHistoryScript.includes(
        '["commit-tree", "-S", details.tree, "-m", "Publish SiteCMD source"]',
      ) &&
      publicHistoryScript.includes('"verify-commit", commit') &&
      publicHistoryScript.includes('["update-ref", "refs/heads/main", commit, details.head]') &&
      publicHistoryScript.includes('["update-ref", "refs/heads/main", details.head, commit]') &&
      publicHistoryScript.includes('["tools/scripts/check-publication-history.mjs", commit]') &&
      !publicHistoryScript.includes('["push"') &&
      !publicHistoryScript.includes('["tag", "-d"') &&
      !publicHistoryScript.includes('["branch", "-D"'),
    "the publication helper must default to a dry run, require a clean main and explicit confirmation, verify an external all-ref backup, create and verify an exact-tree signed root commit, move main with compare-and-swap plus rollback, run the history gate, and never push or delete refs.",
  );
  check(
    connectedClient.includes('option_env!("SITECMD_CONNECTED_ENDPOINT")') &&
      (!hasRelease ||
        releaseWorkflow.includes('SITECMD_CONNECTED_ENDPOINT: "https://connect.sitecmd.com"')),
    "release.yml must bake SITECMD_CONNECTED_ENDPOINT (https://connect.sitecmd.com) into the shipped CLI so connected commands can reach the service.",
  );

  const unreleased = (read("CHANGELOG.md").split("## [Unreleased]\n")[1] ?? "").split("\n## ")[0];
  check(
    unreleased
      .split("\n### ")
      .slice(1)
      .every((section) => !/\n\n(?=- )/.test(section.slice(section.indexOf("\n- ") + 1).trim())),
    "CHANGELOG.md's Unreleased entries must be one tight list per heading; a blank line between entries makes a loose list the engine's release checks refuse.",
  );

  return failures;
}
