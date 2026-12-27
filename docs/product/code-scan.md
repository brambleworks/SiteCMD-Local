# Code Scan reference

`sitecmd audit` runs Code Scan against a source checkout. This page covers the rule
list, the engine module, suppressions and fingerprints, and how secrets are graded.
The [CLI documentation](https://sitecmd.com/docs/cli) covers every command and option.

## Running an audit

```bash
sitecmd audit .
sitecmd audit . --format review --output guardrails-review.md
sitecmd audit . --format github --fail-on high
sitecmd audit . --inspect-local-databases
```

Relative `--output` paths are resolved beneath the working directory. A report
isn't written through a symbolic link inside the project or the working directory,
however the path is spelled. Use an absolute path to write outside the working
directory. Report paths must name a regular file or a new file.

`--baseline` accepts a previous JSON audit report up to 64 MiB. The CLI validates
the baseline before scanning the checkout. `--output` can't name the baseline
file, because the next run would then accept this run's new findings.

## Incomplete coverage

When Code Scan can't read part of the project, for example a file over its
size limit, files past the first 5,000 or a Git index lookup that failed, the
report says so. A Git LFS pointer counts too, because the checkout doesn't have
the real file. In GitHub Actions, set `lfs: true` on `actions/checkout`. JSON output
includes a `coverage` array with each affected project-relative path and the
reason. The other formats show a warning with counts by reason.

Code Scan follows Git on ignore rules: a `.gitignore` rule never hides a file that
is in git's index.

## Folders Code Scan doesn't read

Code Scan skips these folders wherever they appear, because they normally hold
dependencies, build output or editor settings:

- `.git`, `.next`, `.open-next`, `.nuxt`, `.svelte-kit`, `.turbo`, `.vercel`
- `node_modules`, `vendor`, `dist`, `build`, `coverage`, `target`
- `__pycache__`, `.venv`, `venv`
- `.ddev`, `.docker`, `.idea`, `.vscode`, `.vagrant`
- any folder whose name ends in `.disabled`

It also skips Drupal and WordPress core and their uploaded files, `public/build`,
`public/vendor`, nested repositories, submodules, and symbolic links.

When any of these paths is in git's index, the reports and the gate summary say
so. JSON output lists every one in `skippedScopes.committedPaths`, folders first.
The other formats name the first 12. The scan still counts as complete, so review
code that a pull request adds there yourself.

## How secrets are graded

Live provider-format secrets are graded Critical in code only when the file is
in git's index. Untracked and ignored files retain their existing grade. When
tracking cannot be established, including missing git, a timeout, or a
foreign-owned checkout rejected by git, the audit keeps the existing grade
without reporting a tracking error. The hardened runner ignores global and
system git configuration, including their `safe.directory` entries.

## Listing Code Scan rules

`sitecmd rules [--format text|json]` lists every Code Scan rule from the same
registry the audit uses, sorted by `producerRuleId`. It reads no project and
requires no account or connection.

```bash
sitecmd rules
sitecmd rules --format text
sitecmd rules --format json
```

Use `sitecmd rules --help` or `sitecmd rules -h` for usage.

The default text output is a plain table. JSON output is exactly one object
with `version` (the CLI version) and a `rules` array. Every rule contains:

| Field             | Meaning                                                                                                                                |
| ----------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `producerRuleId`  | The producer slug carried by audit findings.                                                                                           |
| `checkId`         | `code_scan.<producerRuleId>`, matching audit findings for every current registry rule.                                                 |
| `category`        | The category key carried by audit findings, one of the ten category keys.                                                              |
| `defaultSeverity` | The effective severity after the audit's built-in policy, or `null` when the registry leaves severity to the emitter.                  |
| `severitySource`  | `"fixed"` when the registry pins the grade; `"per_finding"` when the detector chooses the grade from evidence or at its emission site. |

No titles are emitted because the registry has no title field. Published audit
titles identify the rule without including source-derived wording. Rules without
a fixed registry grade are
shown as `null` with `severitySource: "per_finding"`; use each audit finding's
`severity` for its actual grade. Fixed rules have `severitySource: "fixed"`
and a non-null `defaultSeverity` matching the normalized audit grade. The text
table includes both fields as columns.
Allowed `category` values, in canonical order, are `security`, `domain_https`,
`email`, `seo`, `ai_visibility`, `performance`, `accessibility`, `privacy`,
`polish`, and `reliability`. Their labels are Security, Domain and HTTPS, Email,
SEO, AI Visibility, Performance, Accessibility, Privacy and Policies, Polish,
and Reliability. Web Scan uses the same keys with `sitecmd scan --categories
security,email` and `sitecmd fix --category email`. Non-null `defaultSeverity`
values are `critical`, `high`,
`medium`, and `low`. Text output prints null literally, for example:

```text
producerRuleId	checkId	category	defaultSeverity	severitySource
agent-instructions-stub	code_scan.agent-instructions-stub	reliability	null	per_finding
```

Successful listings exit 0. Invalid formats or arguments exit 2.

## The embedded engine

`sitecmd engine info [--json] [--save <path>]` prints the embedded engine's version,
SHA-256, ABI, import count, and exports. Use `--save` to write the embedded module
to a file.

## Acknowledging Code Scan findings

Commit reviewed suppressions in `.sitecmd/config.json`. A suppression may match
an exact canonical rule, a gitignore-style project-relative path, an occurrence
fingerprint from JSON output, or a combination of those fields. Add `severity` to
`match` to accept findings only up to that severity. An entry can't match on
`severity` alone. Without `severity`, an entry accepts the least severe findings
that it matches. Published
fingerprints use rule, normalized path, and the finding's ordinal within that
rule and file, ordered from the least severe and then by line. They use the `sitecmd/v3:sha256:` prefix and the
SARIF key `sitecmd/v3`; earlier baselines and suppressions must be regenerated.
Unrelated line shifts preserve fingerprints. Baselines and suppressions compare
per-rule, per-file counts, including line-less findings: growth reports extra
findings and shrinkage reports stale entries. A baseline doesn't accept a finding
that is more severe than the one it lists. A suppression's `count` defaults
to 1 per matching rule and file; fingerprint entries always have count 1.
Every entry requires a reason; `expires` is optional and uses `YYYY-MM-DD`.
An entry last applies on its `expires` date. After that, `--fail-on` counts its
findings again, even if the `--baseline` report lists them, until you fix them
or delete the entry.

```json
{
  "version": 1,
  "url": "https://example.com",
  "name": "Example",
  "code_scan": {
    "suppressions": [
      {
        "match": {
          "path": "examples/**",
          "rule": "code_scan.tls-verification-disabled",
          "severity": "high"
        },
        "reason": "The insecure client is an instructional fixture."
      }
    ]
  }
}
```

Suppression counts remain visible in every report, and ignored findings do not
count toward `--fail-on`. JSON output includes active-finding fingerprints,
full `ignoredFindings` records, and the state of every configured suppression.
Unmatched and expired entries are reported as stale policy so obsolete
acknowledgements can be removed. The same policy is applied before `sitecmd
gate` or a connected CI submission builds its code snapshot.
