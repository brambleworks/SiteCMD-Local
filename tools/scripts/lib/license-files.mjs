import { existsSync, readdirSync, realpathSync, statSync } from "node:fs";
import path from "node:path";

const LICENSE_FILE_STEMS = ["license", "licence", "copying", "notice"];

function isLicenseFileName(name) {
  const lower = name.toLowerCase();
  return LICENSE_FILE_STEMS.some((stem) => {
    if (lower === stem) return true;
    if (!lower.startsWith(stem)) return false;
    return [".", "_", "-"].includes(lower.charAt(stem.length));
  });
}

/** A package's license files. Their text gets published, so a file outside the package is refused. */
export function candidateLicenseFiles(directory, explicitPath) {
  const root = realpathSync(directory);
  const names = readdirSync(root).sort().filter(isLicenseFileName);
  const candidates = new Set();
  for (const name of explicitPath ? [explicitPath, ...names] : names) {
    const file = path.resolve(root, name);
    if (!existsSync(file) || !statSync(file).isFile()) continue;
    if (!realpathSync(file).startsWith(root + path.sep)) {
      throw new Error(`${directory} names a license file outside the package: ${name}`);
    }
    candidates.add(file);
  }
  return [...candidates];
}
