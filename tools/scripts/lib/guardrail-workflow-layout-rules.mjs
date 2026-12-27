// The other workflow rules read YAML by its text, so each file keeps to one plain layout.
const COMMENT = String.raw`(?:\s+#.*)?`;
const KEY = String.raw`[\w.-]+:`;
const QUOTED = String.raw`"[^"\\]*"|'[^']*'`;
const PLAIN = String.raw`[^\s"'#&*!|>%@\x60{}[\],?:-](?:[^#]|(?<=\S)#)*`;
const FLOW = String.raw`\{\}|\[[^\][{}&*!\\]*\]`;
const VALUE = `(?:${QUOTED}|${PLAIN}|${FLOW}|\\$\\{\\{.*\\}\\})`;
const LINE = new RegExp(`^ *(?:- )?(?:${KEY}(?:\\s+${VALUE})?|(?<=- )${VALUE})${COMMENT}$`);
// The text of a block starts to the right of its key, which can follow a dash.
const BLOCK = new RegExp(`^( *(?:- )?)${KEY} (?:\\||\\|-|>-)$`);
const PERMISSION = /^( *)([\w-]+):\s*(.*?)(?:\s+#.*)?$/;
const EXPRESSION = /\$\{\{(?:'[^']*'|[^'}]|\}(?!\}))*\}\}/g;
const FLOW_START = new RegExp(`^ *${KEY} *\\[$`);

const WRITE_ACCESS = new Set([
  "ci.yml codeql-upload security-events",
  "release.yml publish-npm id-token",
  "release.yml publish-release attestations",
  "release.yml publish-release contents",
  "release.yml publish-release id-token",
  "release.yml validate-publish-key id-token",
  "weekly-advisories.yml report issues",
]);

/** The lines outside block scalars, each with its number. A multi-line list counts as one line. */
function structureLines(source) {
  const lines = [];
  let blockIndent = null;
  let list = null;
  for (const [index, line] of source.split("\n").entries()) {
    const indent = line.search(/\S/);
    if (indent === -1) continue;
    if (blockIndent !== null) {
      if (indent > blockIndent) continue;
      blockIndent = null;
    }
    if (/^ *#/.test(line)) continue;
    if (list) {
      list.text += ` ${line.trim()}`;
      if (line.trim() === "]") list = null;
      continue;
    }
    const entry = { number: index + 1, text: line };
    lines.push(entry);
    if (FLOW_START.test(line)) list = entry;
    const block = BLOCK.exec(line);
    if (block) blockIndent = block[1].length;
  }
  return lines;
}

function accessFailures(file, structure) {
  const failures = [];
  let job = null;
  let inJobs = false;
  let grants = null;
  for (const { number, text } of structure) {
    const top = /^([\w-]+):/.exec(text)?.[1];
    if (top) {
      inJobs = top === "jobs";
      job = null;
    }
    if (inJobs) job = /^ {2}([\w-]+):/.exec(text)?.[1] ?? job;
    const [, indent, key, raw] = PERMISSION.exec(text) ?? ["", "", "", ""];
    if (grants !== null && text.search(/\S/) <= grants) grants = null;
    const value = raw.replaceAll(/["']/g, "").trim();
    const reads =
      grants === null && key !== "permissions"
        ? !/^(?:write|write-all|admin)\b/.test(value)
        : /^(?:read|none|read-all|\{\}|)$/.test(value) && !(grants !== null && value === "");
    if (key === "permissions" && value === "") grants = indent.length;
    const access = reads ? null : key;
    if (access && !WRITE_ACCESS.has(`${file} ${job} ${access}`)) {
      failures.push(`${file}:${number} gives ${job ?? "every job"} write access: ${access}.`);
    }
    if (file === "release.yml" && /^ {4}if:/.test(text)) {
      failures.push(`${file}:${number} puts a condition on ${job}, which can skip a release gate.`);
    }
  }
  return failures;
}

export function workflowLayoutFailures(read, listFiles) {
  const failures = [];
  const files = listFiles(".github", (file) =>
    /^\.github\/(?:workflows\/[^/]+|actions\/.+\/action)\.ya?ml$/.test(file),
  );
  for (const path of files) {
    const source = read(path);
    const file = path.replace(".github/workflows/", "");
    const structure = structureLines(source);
    for (const { number, text } of structure) {
      if (!LINE.test(text) && !BLOCK.test(text)) {
        failures.push(
          `${file}:${number} must use plain YAML: unquoted keys, one-line values, and no anchors, tags or escapes.`,
        );
      }
      if (/^ *(?:- )?continue-on-error:/.test(text)) {
        failures.push(
          `${file}:${number} must not set continue-on-error, which hides a failed check.`,
        );
      }
      if (/^ *(?:- )?secrets:/.test(text)) {
        failures.push(`${file}:${number} must name each secret instead of passing them on.`);
      }
    }
    const expressions = [...source.matchAll(EXPRESSION)];
    if (expressions.length !== source.split("${{").length - 1) {
      failures.push(`${file} has an expression that can't be read to its end.`);
    }
    for (const [expression] of expressions) {
      if (/\bsecrets\b/i.test(expression.replaceAll(/\bsecrets\.[A-Z][A-Z\d_]*\b/g, ""))) {
        failures.push(`${file} must read a secret as secrets.NAME: ${expression}`);
      }
    }
    failures.push(...accessFailures(file, structure));
  }
  return failures;
}
