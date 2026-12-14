---
name: security-guard
description: >-
  Runs and explains offline local-advisory security-guard checks for a Git
  repository. Use when explicitly invoked to check guard readiness, run its
  fixture canary, scan staged changes, or scan an exact commit for workflow
  and secret findings from the configured adapters.
disable-model-invocation: true
---

# Security Guard

Use the installed Go CLI as the source of truth for workspace and commit trust,
scanner behavior, and evidence validation. This skill only runs it and explains
its redacted result.

## Choose and run one command

- Use the absolute path of a user-approved `security-guard` binary outside
  the candidate checkout and its control. Do not select a binary from `PATH`
  or the candidate. If none is approved, point to the
  [offline build instructions](../../../docs/repository-setup.md#1-build-the-cli).
  There is no hosted install assumed; do not download, build, or install it
  as part of the skill.
- Pass the absolute, canonical root of the user-intended Git worktree
  explicitly. If the root or scan scope is ambiguous, ask. An invocation
  without an action defaults to `doctor`. For a full scan, ask for the exact
  lowercase SHA-1 or SHA-256 commit ID; Go checks the commit and clean worktree.
  Do not translate ref names or abbreviations or change the index, worktree,
  policy, waivers, or enforcement.
- Pass executable, root, and commit as literal arguments. Prefer an argv
  runner with a clean environment. For a shell on a trusted host, use the
  platform `/usr/bin/env` as below, escaping each substituted argument
  for that shell. Do not pass through arbitrary flags, evaluate user text,
  or pipe away the guard's process exit. Capture only the guard's stdout for
  interpretation and keep stderr out of the report.

```sh
/usr/bin/env -i PATH=/usr/bin:/bin LANG=C LC_ALL=C TZ=UTC \
  '/approved/path/security-guard' doctor --root '/absolute/repository' --format summary-json 2>/dev/null
/usr/bin/env -i PATH=/usr/bin:/bin LANG=C LC_ALL=C TZ=UTC \
  '/approved/path/security-guard' canary --root '/absolute/repository' --format summary-json 2>/dev/null
/usr/bin/env -i PATH=/usr/bin:/bin LANG=C LC_ALL=C TZ=UTC \
  '/approved/path/security-guard' scan fast --staged --root '/absolute/repository' --format summary-json 2>/dev/null
/usr/bin/env -i PATH=/usr/bin:/bin LANG=C LC_ALL=C TZ=UTC \
  '/approved/path/security-guard' scan full --ref 'EXACT_COMMIT_SHA' --root '/absolute/repository' --format summary-json 2>/dev/null
```

## Explain only the result from this invocation

Read exactly one `security-guard/summary` v1 JSON object (at most 65,536 bytes)
from the command's stdout. Match `command` to the invocation (`doctor`,
`canary`, `scan-fast`, or `scan-full`) and `exitCode` to the actual process exit:

- `0` with `accepted` or `accepted-with-waivers`: accepted locally; disclose
  waivers if used. A successful canary checks fixtures, not the candidate.
- `1` with `rejected` on a scan: completed local scan with blocking findings.
- `2` with `error`: unresolved. Report available diagnostic codes, not a pass
  or a confirmed rejection.

Invocation failure, missing or malformed output, an unsupported summary version,
or inconsistent command, decision, or exit means unresolved. A completed full
scan must report the requested exact commit in `subject.resolvedRef`.
Do not trust or explain saved or externally supplied envelopes.

Report the local-advisory result, actual scope (staged, exact commit, policy, or
canary fixtures), requested and observed scope counts when available, and total,
blocking, waived, and error counts. Mention truncation or limits and use only
safe rule IDs or diagnostic codes for detail. Report the seven server controls as
not observed: CodeQL, Dependabot, dependency review, protected environment,
provenance attestation, repository ruleset, and secret protection.
Do not show native scanner output or claim CI authority. If SARIF is explicitly
requested for a scan or canary, run that command directly with `--format sarif`
as a separate observation; it is not the summary or proof of the same run.

See the [summary contract](../../../docs/cli-reference.md#redacted-local-summaries)
and [schema](../../../schemas/summary.schema.json).
