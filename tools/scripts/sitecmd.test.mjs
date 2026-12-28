import { EventEmitter } from "node:events";
import { mkdtempSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { buildCli, cliArguments, isEntryPoint, run } from "./sitecmd.mjs";

const build = () => "/built/sitecmd_cli";

describe("checkout CLI", () => {
  it.each([
    [[]],
    [["--version"]],
    [["scan", "--url", "https://example.com"]],
    [["audit", "path with spaces", "--output", "$(touch nope);report.json", "--"]],
  ])("forwards %j to the shipped CLI and strips only pnpm's separator", (args) => {
    expect(cliArguments(args)).toEqual(args);
    expect(cliArguments(["--", ...args])).toEqual(args);
  });

  it("never starts Cargo in the caller's folder", () => {
    // Bug: Cargo ran the programs that a scanned project's `.cargo/config.toml` named.
    const messages = ['{"reason":"compiler-artifact","executable":null}', '{"executable":"/x"}'];
    const launch = vi.fn(() => ({ status: 0, stdout: `${messages.join("\n")}\n` }));
    expect(buildCli(launch)).toBe("/x");
    const [command, args, options] = launch.mock.calls[0];
    const workspace = fileURLToPath(new URL("../../apps/desktop/src-tauri", import.meta.url));
    expect(command).toBe("cargo");
    expect(args).toContain("--locked");
    expect(options.cwd).toBe(workspace);
    expect(options.env.RUSTUP_TOOLCHAIN).toMatch(/^\d+\.\d+\.\d+$/);
    expect(() => buildCli(() => ({ status: 101, stdout: "" }))).toThrow("didn't build");
  });

  it.each([0, 1, 2])("runs the built CLI in the caller's folder with status %i", async (status) => {
    const child = new EventEmitter();
    const launch = vi.fn(() => child);
    const result = run(["audit", "."], { build, launch });
    child.emit("exit", status, null);
    await expect(result).resolves.toBe(status);
    expect(launch.mock.calls).toEqual([[build(), ["audit", "."], { stdio: "inherit" }]]);
  });

  it("reports launch failures and removes signal listeners", async () => {
    const before = process.listenerCount("SIGINT");
    const child = new EventEmitter();
    const result = run(["--version"], { build, launch: () => child });
    child.emit("error", new Error("cargo is unavailable"));
    await expect(result).rejects.toThrow("cargo is unavailable");
    expect(process.listenerCount("SIGINT")).toBe(before);
  });
});

it("runs when started through a linked bin", () => {
  // Bug: the entry check compared path.resolve(argv[1]) with this file, so a
  // globally linked `sitecmd` exited 0 having run nothing.
  const script = fileURLToPath(new URL("./sitecmd.mjs", import.meta.url));
  const directory = mkdtempSync(path.join(tmpdir(), "sitecmd-bin-"));
  try {
    const link = path.join(directory, "sitecmd");
    symlinkSync(script, link);
    expect(path.resolve(link)).not.toBe(script);
    expect(isEntryPoint(link)).toBe(true);
    expect(isEntryPoint(script)).toBe(true);
    expect(isEntryPoint(path.join(directory, "missing"))).toBe(false);
    expect(isEntryPoint(undefined)).toBe(false);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
