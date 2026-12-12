import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";
import { afterAll, beforeAll, expect, it } from "vitest";

import { releaseCliFixture } from "./lib/release-cli-test-fixture.mjs";

const expected = { "com.apple.security.cs.allow-unsigned-executable-memory": true };
const archive = "sitecmd-cli_1.5.0_darwin-universal.tar.gz";
// The verifier extracts an archive and starts lipo, codesign, and plist converter doubles.
const VERIFY_TIMEOUT = 7_000;
let unsigned;

beforeAll(() => {
  unsigned = releaseCliFixture();
  const result = unsigned.build();
  expect(result.status, result.stderr).toBe(0);
});

afterAll(() => unsigned?.clean());

function verify(options, checkResult) {
  const fixture = releaseCliFixture(options);
  try {
    execFileSync("tar", [
      "-czf",
      path.join(fixture.root, archive),
      "-C",
      path.join(unsigned.runnerTemp, "cli-dist"),
      ".",
    ]);
    fixture.prepareVerification();
    const probe = path.join(fixture.root, "version-probe");
    const result = fixture.run("verify-unix-artifacts.sh", {
      EXPECTED_VERSION: "1.5.0",
      VERSION_PROBE: probe,
    });
    checkResult(result, existsSync(probe), fixture.calls());
  } finally {
    fixture.clean();
  }
}

it(
  "reads XML entitlements from both macOS slices regardless of lipo's order",
  () => {
    verify(
      { slices: "x86_64 arm64", entitlements: { arm64: expected, x86_64: expected } },
      (result, ran, calls) => {
        expect(result.status, result.stderr).toBe(0);
        expect(ran).toBe(true);
        expect(
          calls
            .filter(({ name, args }) => name === "codesign" && args.includes("--entitlements"))
            .map(({ args }) => args.slice(0, -1)),
        ).toEqual(
          ["arm64", "x86_64"].map((arch) => [
            "--display",
            "--architecture",
            arch,
            "--entitlements",
            "-",
            "--xml",
          ]),
        );
      },
    );
  },
  VERIFY_TIMEOUT,
);

it(
  "accepts an arm64-only CLI when the smoke requests only arm64",
  () => {
    const fixture = releaseCliFixture({ slices: "arm64", entitlements: { arm64: expected } });
    try {
      const result = fixture.run("check-macos-entitlements.sh", {}, ["fixture-cli", "arm64"]);
      expect(result.status, result.stderr).toBe(0);
      expect(fixture.calls().filter(({ name }) => name === "codesign")).toHaveLength(1);
    } finally {
      fixture.clean();
    }
  },
  VERIFY_TIMEOUT,
);

it.each([
  ["a thin binary", "arm64", "Expected macOS CLI architectures"],
  ["an extra slice", "arm64 x86_64 i386", "Expected macOS CLI architectures"],
  ["a duplicate slice", "arm64 arm64 x86_64", "Expected macOS CLI architectures"],
  ["empty architecture output", "", "Could not read macOS CLI architectures"],
  [
    "unparseable architecture output",
    "arm64 x86_64\nunexpected",
    "Could not read macOS CLI architectures",
  ],
])(
  "refuses %s before executing the macOS release CLI",
  (_, slices, diagnostic) => {
    verify({ slices }, (result, ran, calls) => {
      expect(result.status, result.stderr).toBe(1);
      expect(result.stderr).toContain(diagnostic);
      expect(ran).toBe(false);
      expect(calls.some(({ args }) => args.includes("--entitlements"))).toBe(false);
    });
  },
  VERIFY_TIMEOUT,
);

it.each([
  ["missing entitlement data", "arm64", null],
  ["an empty dictionary", "x86_64", {}],
  [
    "an additional entitlement",
    "x86_64",
    { ...expected, "com.apple.security.get-task-allow": true },
  ],
  [
    "a disabled entitlement",
    "x86_64",
    { "com.apple.security.cs.allow-unsigned-executable-memory": false },
  ],
  [
    "a string entitlement",
    "arm64",
    { "com.apple.security.cs.allow-unsigned-executable-memory": "true" },
  ],
])(
  "refuses %s on %s before executing the macOS CLI",
  (_, arch, badEntitlements) => {
    const entitlements = { arm64: expected, x86_64: expected, [arch]: badEntitlements };
    verify({ entitlements }, (result, ran) => {
      expect(result.status, result.stderr).toBe(1);
      expect(result.stderr).toContain(`Unexpected macOS CLI entitlements on ${arch}.`);
      expect(ran).toBe(false);
    });
  },
  VERIFY_TIMEOUT,
);
