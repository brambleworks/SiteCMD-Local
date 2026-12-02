import { expect, it } from "vitest";
import { formatAuditFinding } from "./format-rust-audit-finding.mjs";

it("formats a yanked warning with a null advisory", () => {
  const warning = {
    kind: "yanked",
    package: { name: "pin-project-lite", version: "0.2.17" },
    advisory: null,
  };

  expect(formatAuditFinding(warning, "warning")).toBe("yanked pin-project-lite@0.2.17");
});

it("formats an advisory warning with its ID and title", () => {
  const warning = {
    kind: "unmaintained",
    package: { name: "zvariant", version: "5.10.0" },
    advisory: { id: "RUSTSEC-2026-0370", title: "zvariant is unmaintained" },
  };

  expect(formatAuditFinding(warning, "warning")).toBe(
    "RUSTSEC-2026-0370 zvariant@5.10.0: zvariant is unmaintained",
  );
});

it("formats a vulnerability with its ID and title", () => {
  const vulnerability = {
    package: { name: "curve25519-dalek", version: "4.1.3" },
    advisory: { id: "RUSTSEC-2026-0620", title: "Timing leak in the AVX-512 backend" },
  };

  expect(formatAuditFinding(vulnerability, "vulnerability")).toBe(
    "RUSTSEC-2026-0620 curve25519-dalek@4.1.3: Timing leak in the AVX-512 backend",
  );
});

it("formats a finding without an advisory or a kind", () => {
  const vulnerability = {
    package: { name: "curve25519-dalek", version: "4.1.3" },
  };

  expect(formatAuditFinding(vulnerability, "vulnerability")).toBe(
    "vulnerability curve25519-dalek@4.1.3",
  );
});
