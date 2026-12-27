import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { afterEach, expect, it, vi } from "vitest";

vi.mock("node:child_process", async (original) => ({ ...(await original()), spawnSync: vi.fn() }));
vi.mock("node:fs", async (original) => ({ ...(await original()), existsSync: vi.fn() }));

afterEach(() => {
  vi.restoreAllMocks();
  vi.clearAllMocks();
  vi.resetModules();
});

it("refuses the Chrono acceptance when Chrono is active", async () => {
  // A lockfile acceptance can conceal an active Chrono dependency.
  vi.mocked(spawnSync).mockReturnValue({ status: 0, stdout: "sitecmd v2.0.0\nchrono v0.4.45\n" });
  const error = vi.spyOn(console, "error").mockImplementation(() => {});
  const exit = vi.spyOn(process, "exit").mockImplementation(() => {
    throw new Error("exit");
  });

  await expect(import("./audit-rust-deps.mjs")).rejects.toThrow("exit");
  expect(exit).toHaveBeenCalledWith(1);
  expect(error).toHaveBeenCalledWith(
    "RUSTSEC-2026-0543: chrono is active in the Rust workspace dependency graph.",
  );
  expect(spawnSync).toHaveBeenCalledExactlyOnceWith(
    "cargo",
    expect.arrayContaining([
      "tree",
      "--locked",
      "--workspace",
      "--all-features",
      "--target",
      "all",
      "--edges",
      "normal,build,dev",
    ]),
    expect.any(Object),
  );
});

it("fails when Cargo cannot resolve the workspace graph", async () => {
  // Cargo can return a partial graph without Chrono before failing.
  vi.mocked(spawnSync).mockReturnValue({ status: 1, stdout: "sitecmd v2.0.0\n" });
  const error = vi.spyOn(console, "error").mockImplementation(() => {});
  const exit = vi.spyOn(process, "exit").mockImplementation(() => {
    throw new Error("exit");
  });

  await expect(import("./audit-rust-deps.mjs")).rejects.toThrow("exit");
  expect(exit).toHaveBeenCalledWith(1);
  expect(error).toHaveBeenCalledWith(
    "Cannot verify the Rust workspace dependency graph for RUSTSEC-2026-0543.",
  );
});

it("fails on an advisory in any lockfile that a release builds from", async () => {
  // Bug: only the workspace lockfile was audited, not the one for the signature verifier.
  vi.mocked(spawnSync).mockImplementation((_command, args) => {
    if (args[0] === "tree") return { status: 0, stdout: "sitecmd v2.0.0\n" };
    const vulnerable = args.includes(".github/updater-verifier/Cargo.lock");
    const list = vulnerable ? [{ advisory: { id: "RUSTSEC-0000-0001" }, package: {} }] : [];
    return { status: 0, stdout: JSON.stringify({ vulnerabilities: { list }, warnings: {} }) };
  });
  const error = vi.spyOn(console, "error").mockImplementation(() => {});
  vi.spyOn(process, "exit").mockImplementation(() => {
    throw new Error("exit");
  });

  await expect(import("./audit-rust-deps.mjs")).rejects.toThrow("exit");
  expect(error).toHaveBeenCalledWith("Rust dependency vulnerabilities found:");
  expect(error).toHaveBeenCalledWith(expect.stringContaining("RUSTSEC-0000-0001"));
});

it("audits every Cargo.lock and every npm dependency", () => {
  // Bug: `pnpm audit --prod` covered nothing, because every dependency here is a development one.
  const tracked = execFileSync("git", ["ls-files", "*Cargo.lock"], { encoding: "utf8" });
  const script = readFileSync(new URL("./audit-rust-deps.mjs", import.meta.url), "utf8");
  const unaudited = tracked
    .split("\n")
    .filter((file) => file && !file.includes("/testdata/") && !script.includes(`"${file}"`));
  expect(unaudited).toEqual([]);
  const manifest = readFileSync(new URL("../../package.json", import.meta.url), "utf8");
  expect(JSON.parse(manifest).scripts["audit:deps:js"]).toBe("pnpm audit");
});

it("stops when an audit.toml could hide an advisory", async () => {
  // Bug: cargo-audit reads its ignore list from the repository's .cargo/audit.toml.
  vi.mocked(existsSync).mockReturnValue(true);
  vi.mocked(spawnSync).mockReturnValue({ status: 0, stdout: "sitecmd v2.0.0\n" });
  const error = vi.spyOn(console, "error").mockImplementation(() => {});
  vi.spyOn(process, "exit").mockImplementation(() => {
    throw new Error("exit");
  });

  await expect(import("./audit-rust-deps.mjs")).rejects.toThrow("exit");
  expect(error).toHaveBeenCalledWith(expect.stringContaining(".cargo/audit.toml"));
  expect(existsSync).toHaveBeenCalledWith(new URL("../../.cargo/audit.toml", import.meta.url));
});
