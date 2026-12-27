/**
 * Blanks lines whose first non-space character is `#`, so a YAML comment
 * cannot forge or hide a marker for `orderedBefore`. Line count and the
 * newlines between lines are preserved, so relative ordering of the
 * remaining content is unaffected.
 */
function withoutHashCommentLines(source) {
  return source
    .split("\n")
    .map((line) => (/^[ \t]*#/.test(line) ? "" : line))
    .join("\n");
}

export function orderedBefore(source, first, second) {
  const searchable = withoutHashCommentLines(source);
  const firstIndex = searchable.indexOf(first);
  if (firstIndex === -1) return false;
  const secondIndex = searchable.indexOf(second);
  if (secondIndex === -1) return false;
  return firstIndex < secondIndex;
}

function lineNumberFor(source, index) {
  return source.slice(0, index).split("\n").length;
}

/** The text from a function's name to its body. A type can hold `;` or `{` inside brackets. */
function functionSignature(code) {
  const start = code.search(/\bfn\s+\w+/);
  if (start === -1) return "";
  let depth = 0;
  for (let at = start; at < code.length; at += 1) {
    if (depth === 0 && "{;".includes(code[at])) return code.slice(start, at);
    if ("([{<".includes(code[at])) depth += 1;
    if (")]}".includes(code[at]) || (code[at] === ">" && !"-=".includes(code[at - 1]))) depth -= 1;
  }
  return code.slice(start);
}

/** Each `instrument` attribute in Rust code without strings, with the function's parameters. */
export function tracingInstrumentAttributes(code) {
  return [...code.matchAll(/#\[\s*(?:tracing\s*::\s*)?instrument\b/g)].map(({ index }) => {
    let end = index + 1;
    for (let depth = 0; end < code.length; end += 1) {
      if (code[end] === "[") depth += 1;
      if (code[end] === "]") depth -= 1;
      if (depth === 0) break;
    }
    const signature = functionSignature(code.slice(end));
    return {
      text: code.slice(index, end + 1),
      parameters: [...signature.matchAll(/(\w+)\s*:(?!:)/g)].map(([, name]) => name),
      line: lineNumberFor(code, index),
    };
  });
}

/** Removes JavaScript comments without treating comment markers in strings as comments. */
export function stripJsComments(source) {
  let out = "";
  let quote = null;
  for (let index = 0; index < source.length; index += 1) {
    const char = source[index];
    const next = source[index + 1];
    if (quote) {
      out += char;
      if (char === "\\") {
        out += next ?? "";
        index += 1;
      } else if (char === quote) {
        quote = null;
      }
      continue;
    }
    if (char === '"' || char === "'" || char === "`") {
      quote = char;
      out += char;
      continue;
    }
    if (char === "/" && next === "/") {
      while (index < source.length && source[index] !== "\n") index += 1;
      out += "\n";
      continue;
    }
    if (char === "/" && next === "*") {
      index += 2;
      while (index < source.length && !(source[index] === "*" && source[index + 1] === "/")) {
        index += 1;
      }
      index += 1;
      out += " ";
      continue;
    }
    out += char;
  }
  return out;
}

/** Reads a balanced object-literal value expression for `key`. */
export function workflowJobEnvironments(workflow) {
  const lines = workflow.split("\n");
  const indent = (line) => line.length - line.trimStart().length;
  const meaningful = (line) => line.trim() !== "" && !line.trimStart().startsWith("#");
  const found = [];
  const start = lines.findIndex((line) => /^jobs:\s*(?:#|$)/.test(line));
  if (start === -1) return found;
  let [job, jobIndent, keyIndent] = [null, null, null];
  for (let i = start + 1; i < lines.length; i += 1) {
    const line = lines[i];
    if (!meaningful(line)) continue;
    const depth = indent(line);
    if (depth === 0) break;
    jobIndent ??= depth;
    if (depth === jobIndent) {
      [job, keyIndent] = [line.trim().replace(/:.*$/, ""), null];
      continue;
    }
    keyIndent ??= depth;
    if (depth !== keyIndent || !/^environment\s*:/.test(line.trimStart())) continue;
    let block = line.trim();
    while (i + 1 < lines.length && (!meaningful(lines[i + 1]) || indent(lines[i + 1]) > depth)) {
      i += 1;
      block += `\n${lines[i]}`;
    }
    found.push({ job, block });
  }
  return found;
}

export function workflowBlock(source, key, indent = 0) {
  const prefix = " ".repeat(indent);
  const keys = [key, `"${key}"`, `'${key}'`].map((name) => `${prefix}${name}:`);
  const lines = source.split("\n");
  const start = lines.findIndex((line) => keys.some((name) => line.startsWith(name)));
  if (start === -1) return "";
  const end = lines.findIndex(
    (line, index) =>
      index > start &&
      line.trim() &&
      !line.trimStart().startsWith("#") &&
      !line.startsWith(`${prefix} `) &&
      !line.startsWith(`${prefix}- `),
  );
  return lines.slice(start, end === -1 ? undefined : end).join("\n");
}

export function unconditionalWorkflowStep(step) {
  return !/^ {8}(?:if|continue-on-error):/m.test(`        ${step}`);
}

export function workflowStepIndex(source, runLine) {
  return source
    .split(/^ {6}- /m)
    .slice(1)
    .findIndex(
      (step) =>
        unconditionalWorkflowStep(step) &&
        `        ${step}`.split("\n").includes(`        ${runLine}`),
    );
}
