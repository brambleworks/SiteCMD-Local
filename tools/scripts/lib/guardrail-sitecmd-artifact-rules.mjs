import path from "node:path";

import { stripComments, stripNonCode } from "./guardrail-source-text.mjs";

const TEST_CFG = /^[ \t]*#\[cfg\((test|all\([\w, ]+\))\)\]/gm;
const PATH_ATTRIBUTE = /\s*#\[path\s*=\s*"([^"]+)"\]/y;
const MODULE_ITEM = /\s*mod\s+(\w+)\s*([;{])/y;
const ARTIFACT_SOURCE =
  /(?:\.sitecmd(?:[/"\\])|\b(?:last-scan\.json|config\.json|issues\.json|issues\.md|rules\.md)\b|\bfind_config_dir\s*\()/;
const FILE_ACCESS =
  /\b(?:read_to_string|fs\s*::\s*(?:read|write)|File\s*::\s*(?:open|create))\s*\(/g;

function moduleEnd(code, start) {
  let depth = 1;
  for (let index = start; index < code.length; index += 1) {
    if (code[index] === "{") depth += 1;
    if (code[index] === "}") depth -= 1;
    if (depth === 0) return index + 1;
  }
  return code.length;
}

// A cfg attribute, an optional path attribute, then the module item, matched in steps.
function testModules(text, code) {
  const modules = [];
  for (const cfg of text.matchAll(TEST_CFG)) {
    if (!code.startsWith(cfg[0], cfg.index)) continue;
    const afterCfg = cfg.index + cfg[0].length;
    PATH_ATTRIBUTE.lastIndex = afterCfg;
    const pathAttribute = PATH_ATTRIBUTE.exec(text);
    MODULE_ITEM.lastIndex = pathAttribute ? PATH_ATTRIBUTE.lastIndex : afterCfg;
    const item = MODULE_ITEM.exec(text);
    if (item) {
      modules.push({
        index: cfg.index,
        end: MODULE_ITEM.lastIndex,
        condition: cfg[1],
        fileName: pathAttribute?.[1],
        name: item[1],
        delimiter: item[2],
      });
    }
  }
  return modules;
}

function productionSource(source, file, testFiles) {
  const code = stripNonCode(source, file);
  const modules = testModules(stripComments(source, file), code).reverse();
  for (const { index, end, condition, fileName, name, delimiter } of modules) {
    if (
      condition !== "test" &&
      !condition
        .slice(4, -1)
        .split(",")
        .map((value) => value.trim())
        .includes("test")
    ) {
      continue;
    }
    if (delimiter === "{") {
      source = source.slice(0, index) + source.slice(moduleEnd(code, end));
    } else {
      const directory = path.posix.dirname(file);
      const moduleDirectory = file.endsWith("/mod.rs") ? directory : file.slice(0, -3);
      testFiles.add(
        fileName ? path.posix.join(directory, fileName) : `${moduleDirectory}/${name}.rs`,
      );
    }
  }
  return source;
}

function firstArgumentEnd(code, start) {
  let depth = 0;
  for (let index = start; index < code.length; index += 1) {
    const token = code[index];
    if (depth === 0 && (token === "," || token === ")")) return index;
    if ("([{".includes(token)) depth += 1;
    if (")]}".includes(token)) depth -= 1;
  }
  return code.length;
}

function usesDirectArtifactAccess(source, file) {
  const paths = stripComments(source, file);
  const code = stripNonCode(source, file);
  const artifactVariables = new Set(["sitecmd_dir"]);
  const referencesArtifact = (expression) =>
    ARTIFACT_SOURCE.test(expression) ||
    (expression.match(/\b\w+\b/g) ?? []).some((word) => artifactVariables.has(word));

  for (const binding of code.matchAll(/\blet\s+(?:mut\s)?\s*(\w+)\s*=\s*[^;]+;/g)) {
    if (referencesArtifact(paths.slice(binding.index, binding.index + binding[0].length))) {
      artifactVariables.add(binding[1]);
    }
  }
  return [...code.matchAll(FILE_ACCESS)].some((call) => {
    const start = call.index + call[0].length;
    return referencesArtifact(paths.slice(start, firstArgumentEnd(code, start)));
  });
}

export function sitecmdArtifactFailures(read, listFiles) {
  const files = listFiles(
    "apps/desktop/src-tauri/src/cli",
    (file) => file.endsWith(".rs") && !/(?:\/tests(?:\/|\.rs$)|_tests\.rs$)/.test(file),
  );
  const testFiles = new Set();
  const sources = files.map((file) => [file, productionSource(read(file), file, testFiles)]);
  return sources
    .filter(([file, source]) => !testFiles.has(file) && usesDirectArtifactAccess(source, file))
    .map(
      ([file]) =>
        `${file} must use the shared bounded readers and atomic writer for .sitecmd artifacts.`,
    );
}
