#!/usr/bin/env node

import { spawn, spawnSync } from "node:child_process";
import { readFileSync, realpathSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, "..", "..");

/** Drop the separator that pnpm passes on, and keep the shipped CLI's arguments. */
export function cliArguments(input) {
  const args = [...input];
  if (args[0] === "--") args.shift();
  return args;
}

/**
 * Build the CLI and return its executable. Cargo runs programs that a `.cargo/config.toml` in its
 * working directory names, so it never starts in the caller's, which can be a project to scan.
 */
export function buildCli(launch = spawnSync) {
  const workspace = path.join(repoRoot, "apps", "desktop", "src-tauri");
  const manifest = path.join(workspace, "crates", "cli", "Cargo.toml");
  const toolchain = readFileSync(path.join(workspace, "rust-toolchain.toml"), "utf8").match(
    /^channel\s*=\s*"([^"]+)"/m,
  )?.[1];
  if (!toolchain) throw new Error("The repository Rust toolchain pin is missing.");
  const build = ["build", "--locked", "--quiet", "--message-format=json-render-diagnostics"];
  const { error, status, stdout } = launch("cargo", [...build, "--manifest-path", manifest], {
    cwd: workspace,
    encoding: "utf8",
    env: { ...process.env, RUSTUP_TOOLCHAIN: toolchain },
    maxBuffer: 64 * 1024 * 1024,
    stdio: ["ignore", "pipe", "inherit"],
  });
  if (error) throw error;
  if (status !== 0) throw new Error("The CLI didn't build.");
  const messages = stdout.split("\n").filter((line) => line.startsWith("{"));
  const built = messages.map((line) => JSON.parse(line)).find(({ executable }) => executable);
  if (!built) throw new Error("Cargo named no CLI executable.");
  return built.executable;
}

/** Run one command and propagate errors, exit status, and cancellation. */
export async function run(input, { build = buildCli, launch = spawn } = {}) {
  const child = launch(build(), cliArguments(input), { stdio: "inherit" });
  const interrupt = () => child.kill("SIGINT");
  const terminate = () => child.kill("SIGTERM");
  process.on("SIGINT", interrupt);
  process.on("SIGTERM", terminate);
  try {
    return await new Promise((resolve, reject) => {
      child.once("error", reject);
      child.once("exit", (code, signal) => resolve(code ?? (signal === "SIGINT" ? 130 : 143)));
    });
  } finally {
    process.off("SIGINT", interrupt);
    process.off("SIGTERM", terminate);
  }
}

/** Whether node was asked to run this file, directly or through a symlink such
 *  as a linked `sitecmd` bin, which path.resolve alone does not follow. */
export function isEntryPoint(argv1, filename = __filename) {
  if (!argv1) return false;
  try {
    return realpathSync(argv1) === realpathSync(filename);
  } catch {
    return false;
  }
}

if (isEntryPoint(process.argv[1])) {
  try {
    process.exitCode = await run(process.argv.slice(2));
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
