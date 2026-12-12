import {
  children,
  readJobs,
  scalar,
  workflowFields,
  workflowSteps,
} from "./guardrail-workflow-yaml.mjs";

export const MACOS_ENTITLEMENTS = ".github/scripts/release/macos-entitlements.plist";
export const MACOS_ENTITLEMENT_CHECK = ".github/scripts/release/check-macos-entitlements.sh";
const SIGN_SCRIPT = ".github/scripts/release/sign-cli.sh";
const expectedPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.security.cs.allow-unsigned-executable-memory</key>
  <true/>
</dict>
</plist>`;
const normalizePlist = (source) => source.trim().replace(/>\s+</g, "><");

export function macosSigningFailures(read) {
  const failures = [];
  if (normalizePlist(read(MACOS_ENTITLEMENTS)) !== normalizePlist(expectedPlist)) {
    failures.push(`${MACOS_ENTITLEMENTS} must grant only unsigned executable memory.`);
  }
  const signingCommand = [
    '  codesign --force --options runtime --timestamp --keychain "$KC" \\',
    '    --entitlements "$ENTITLEMENTS" \\',
    '    --sign "$APPLE_SIGNING_IDENTITY" "$DIST/sitecmd"',
  ].join("\n");
  const signerScript = read(SIGN_SCRIPT);
  if (!signerScript.includes(`\n${signingCommand}\n`)) {
    failures.push(`${SIGN_SCRIPT} must pass the macOS entitlements plist to codesign.`);
  }
  const plistPreflight = [
    'if [[ "$TARGET" == darwin-* ]]; then',
    `  ENTITLEMENTS="$GITHUB_WORKSPACE/${MACOS_ENTITLEMENTS}"`,
    '  test -s "$ENTITLEMENTS"',
  ].join("\n");
  if (!signerScript.includes(`\n${plistPreflight}\n`)) {
    failures.push(`${SIGN_SCRIPT} must check the macOS entitlements plist before keychain setup.`);
  }

  const workflow = readJobs(workflowFields(read(".github/workflows/release.yml")));
  const signer = workflow.get("sign-platforms");
  const checkout = workflowSteps(signer?.get("steps")).find((step) =>
    scalar(step.get("uses"))?.startsWith("actions/checkout@"),
  );
  const paths = children(checkout?.get("with"))
    .get("sparse-checkout")
    ?.body.map((line) => line.trim());
  if (!paths?.includes(MACOS_ENTITLEMENTS)) {
    failures.push("release.yml sign-platforms must check out the macOS entitlements plist.");
  }
  return failures;
}
