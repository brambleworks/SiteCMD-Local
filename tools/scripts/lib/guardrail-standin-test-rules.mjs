import { stripComments, stripNonCode } from "./guardrail-source-text.mjs";

const WORKSPACE = "apps/desktop/src-tauri";
const TEST_FUNCTION =
  /#\[\s*(?:tokio::)?test\b[^\]]*\]\s*(?:#\[[^\]]*\]\s*)*(?:async\s+)?fn\s+(\w+)\s*\([^)]*\)\s*(?:->\s*[^{;]+?)?\{/g;
const FIXTURE_LITERAL =
  /\bstandin\.rule\b|Synthetic module guidance|\bfixture-(?:findings|evidence)\.txt\b|\b(?:spin|grow|trap)\.txt\b|"(?:version: )?standin"/;
const FIXTURE_HELPER = /\bstandin_\w+\s*\(/;

function bodyEnd(code, start) {
  let depth = 1;
  for (let index = start; index < code.length; index++) {
    if (code[index] === "{") depth++;
    if (code[index] === "}" && --depth === 0) return index;
  }
  return code.length;
}

export function standinTestFailures(read, listFiles) {
  const failures = [];
  for (const root of ["src", "crates"]) {
    for (const file of listFiles(`${WORKSPACE}/${root}`, (file) => file.endsWith(".rs"))) {
      const source = read(file);
      if (!FIXTURE_LITERAL.test(source) && !FIXTURE_HELPER.test(source)) continue;
      const code = stripNonCode(source, file);
      const text = stripComments(source, file);
      for (const test of code.matchAll(TEST_FUNCTION)) {
        const name = test[1];
        if (name.startsWith("standin_")) continue;
        const start = test.index + test[0].length;
        const end = bodyEnd(code, start);
        if (
          FIXTURE_LITERAL.test(text.slice(start, end)) ||
          FIXTURE_HELPER.test(code.slice(start, end))
        ) {
          failures.push(
            `${file} test ${name} references stand-in fixtures and must start with standin_.`,
          );
        }
      }
    }
  }
  return failures;
}
