import { stripComments, stripNonCode } from "./guardrail-source-text.mjs";

const WORKSPACE = "apps/desktop/src-tauri";
const TEST_ATTRIBUTE = /#\[\s*(?:tokio::)?test\b/g;
const FUNCTION_NAME = /\bfn\s+(\w+)/g;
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
      for (const attribute of code.matchAll(TEST_ATTRIBUTE)) {
        FUNCTION_NAME.lastIndex = attribute.index;
        const test = FUNCTION_NAME.exec(code);
        if (!test) continue;
        const name = test[1];
        if (name.startsWith("standin_")) continue;
        const open = code.indexOf("{", test.index + test[0].length);
        if (open === -1) continue;
        const start = open + 1;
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
