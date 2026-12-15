# security-guard CLI reference

This reference describes the implemented source preview. For installation
and policy files, see [repository setup](repository-setup.md). The
[design contract](../DESIGN.md) also describes features that are not implemented.

## Commands

```text
security-guard doctor
security-guard canary
security-guard scan fast --staged
security-guard scan full --ref FULL_COMMIT_ID [--scope current-source|full-history]
```

All four commands accept `--root PATH`, `--git PATH --git-sha256 HEX`, and
`--format human|json|summary-json`. Scans and canary also accept `sarif`.
`--root` defaults to the current directory. Output defaults to `human` on
a terminal and `json` otherwise, except for an opted-in
[full advisory audit](full-advisory.md). See `security-guard <command> --help`
(for a scan, include the mode before `--help`).

- `doctor` loads policy from `HEAD`, checks the repository object format,
  verifies the configured tools and versions, and validates Gitleaks policy
  when configured. It does not install anything or scan the candidate.
- `canary` exercises clean, known-bad, and failure cases with disposable
  fixtures for each configured scanner. It does not scan the candidate.
- `scan fast --staged` compares `HEAD` with the exact staged tree. Zizmor
  checks added or changed workflow files that survive in that tree. Gitleaks
  checks all regular tracked files in the staged tree, including unchanged
  files. Unstaged edits and untracked files are not scanned.
- `scan full --ref FULL_COMMIT_ID` takes policy from current `HEAD` and checks
  the exact requested commit. Zizmor checks every tracked workflow in
  `.github/workflows/`; Gitleaks defaults to `current-source`, scanning
  regular tracked files. Gitleaks current-source scans do not follow
  symlinks or enter submodules.
- `scan full --scope full-history` requires Gitleaks, a non-shallow clone,
  a clean worktree, and `--ref` equal to the full current `HEAD` ID. It scans
  Gitleaks history reachable from that commit, not all branches or reflogs.
  Zizmor, if configured, still checks workflows at the requested commit.

### Full advisory audit

The optional trusted config member `fullAdvisorySuiteSha256` enables both
supported loopback control reports for ordinary current-source `scan full`.
With the default output, the versioned audit report nests the existing
scanner summary and adds separately reported,
unauthenticated evidence. An absent report is `not-observed`, with no change
to the scan decision or exit code. See [setup and the example](full-advisory.md).

### CI prototype

`scan ci` exists to exercise exact commits, merge-base selection, and event
inputs. Its required arguments are `--base FULL_COMMIT_ID
--candidate FULL_COMMIT_ID --event PATH --git PATH --git-sha256 HEX`. The event
file must be permission-restricted and outside the scanned repository.
It is `unverified-event`, never provider-authenticated evidence. Gitleaks
uses the merge-base-to-candidate range here; that scope is not a supported
local scan mode. `scan ci` always exits `2` with authority `unavailable`,
even when those inputs validate. It does not support `summary-json`.

There are no `setup`, `explain`, or waiver authoring commands.
`waivers verify` is explicitly unsupported. Saved or externally supplied
envelopes are not accepted as trusted evidence.

## Exit codes and reports

- `0`: `accepted` (no blocking findings) or `accepted-with-waivers`. Doctor
  and canary return `0` when their respective checks pass.
- `1`: `rejected` (the scan completed and has blocking findings).
- `2`: `error` (the guard could not establish a complete result). An error
  takes precedence even if another scanner completed with findings.

Human, JSON, and SARIF render the same validated evidence model. A separate
invocation in a different format is a new run, not proof of the same subject
or digest. Native scanner output, source snippets, and detected secret
values are not kept in the report. SARIF is checked against the embedded
[local SARIF profile](../schemas/sarif-2.1.0-profile.schema.json); validation
against the full official OASIS schema is not implemented.

### Redacted local summaries

Use `--format summary-json` on `doctor`, `canary`, or either local scan. It
emits one redacted JSON line, including on unresolved runs when stdout is
writable. See the [schema](../schemas/summary.schema.json); Go also validates
cross-field invariants beyond the schema. An opted-in full advisory audit
without an explicit format wraps this summary under `scan`.

- The 65,536-byte cap includes the newline. The first 128 findings in
  fingerprint order and first 64 distinct diagnostic codes in lexical order
  are retained, with truncation flags. Counts are computed before truncation.
- No host or repository paths, finding messages, snippets, or native
  stdout/stderr are emitted. The subject reports a root digest and counts and
  digests of requested and observed scope. For Gitleaks, observed scope
  describes the completed adapter batch, not independent per-file scan receipts.
- A full scan reports its resolved commit only after verification, including
  when a later adapter fails. Early errors without verified scope report
  `unresolved`.
- The summary identifies the measured guard, Git, and locked adapter
  executables whose version probes were attempted. A failed adapter version
  probe retains its measured executable digest, with unresolved version and
  trust. Uninvoked executables are not listed. Failures before bootstrap
  leave guard/tool measurements unresolved. These measurements do not
  establish publisher provenance.
- The evidence digest is SHA-256 of the canonical underlying Go evidence
  before its trailing newline. For scan and ordinary error envelopes,
  `runDigest` is the underlying envelope's run identity; for doctor and canary
  it is their evidence digest. The emergency response is a fixed exit-`2`
  fallback with the precomputed digest of its canonical error envelope, not
  proof of a completed run.
- A successful canary reports `passed: true`, `candidateScanned: false`, and
  three ordered summary cases: `clean` accepted, `known-bad` rejected (with
  rule ID and fingerprint), and `failure` unresolved (`process-spawn-failed`).
  With multiple scanners, the known-bad fingerprint is a digest of the actual
  per-adapter findings. A failed canary exits `2` without completed cases.
- CodeQL, Dependabot, dependency review, protected environment, provenance
  attestation, repository ruleset, and secret protection are `not-observed`.

## Git and worktree requirements

Local mode uses `/usr/bin/git` when it is root-owned and non-writable by
group or others. The guard measures its digest and version and rechecks the
digest around each invocation. To supply an approved alternative, pass the
absolute executable path with `--git` and its expected lowercase SHA-256
with `--git-sha256`. No environment variable selects Git, scanners, or policy.
The Git config, subprocess, and lazy-fetch surface was audited against
`git version 2.54.0 (Apple Git-157)`; Git is measured, not version-pinned.
Maintaining that audit claim across a Git upgrade requires rechecking that surface.

For `summary-json`, `--root` must be an absolute, clean, existing directory
path with no symlink components; the same rule applies to the current
directory if `--root` is omitted. `XDG_CACHE_HOME` and `XDG_CONFIG_HOME` are
rejected for this format, in addition to the shared Git and loader environment
checks. Other formats resolve relative and symlink root aliases before
applying the original Git checks. Registered linked worktrees are supported
when their Git metadata points back to the same worktree; arbitrary `.git`
redirects are not.

Full scans require a clean index and worktree with no non-ignored untracked
files and accept only full lowercase SHA-1 or SHA-256 commit IDs matching the
repository's object format. Names, abbreviations, and revision expressions
are not accepted. The guard rechecks clean status and `HEAD` at completion.

Fast scans open and hash the original index, use a private copy and object
directory to capture the staged tree, and bind exclusions to a single
porcelain-v2 status inventory. The original index and object directory are
not written. The guard rechecks the original index, object-directory metadata,
status and excluded content before completion. Unmerged entries, split
indexes, and pre-existing object-store alternates fail closed.

The manifest records changes without rename detection (a rename is a deletion
and addition). Paths must be valid UTF-8, already NFC, safe, and collision-free.
Changed or full-scope workflow symlinks and submodules fail the scan. Reads
are by Git object ID; consumed commit, ancestry, tree, and blob bytes are
rehash-verified for the repository's object format. The guard rejects replace
refs, grafts, unsafe metadata, command-selecting Git config, and lazy-fetch
configuration. See the [Git and process boundary](../DESIGN.md#tool-locks-and-process-creation)
for the detailed checks and userspace limits.

## Scanner policy and waivers

The trusted Git revision supplies the config, tool lock, adapter definitions,
referenced scanner policy files, and waivers. Config, locks, definitions,
tool execution, and evidence use the same order: Zizmor, then Gitleaks.
Existing Zizmor-only version-1 policy does not need migration. Gitleaks is an
explicit addition and requires its own lock, definition, policy files,
and scope limits.

The guard verifies the installed scanner bytes against the platform lock,
checks the version output, and executes a verified private copy. It starts
scanner processes with direct argument vectors and a minimal environment.
Process time, output, finding counts, and known input bytes are bounded;
temporary-file polling and process-group handling do not provide a kernel
quota or contain detached sessions.

Zizmor 1.32.0 analyzes each workflow independently with no network,
repository configuration, or inline ignores. It uses `json-v1`, minimum
severity `low`, and minimum confidence `medium`. It accepts the bounded
`Normal`, `KeyOnly`, and `Subfeature` location forms observed in this version.

Gitleaks 8.30.1 uses `dir` for current source and `git` for history.
Archive traversal is disabled; decoding depth is capped at five. The report
redacts the native `Secret` field. Native `Match` and metadata are bounded
in memory and discarded; evidence retains fixed messages, safe locations
and identities, and a source-context digest with the complete match removed.
Candidate `.gitleaksignore` and `gitleaks:allow` do not suppress findings.

### Durable trusted-base waivers

An eligible exception applies only when committed in trusted policy and
the finding's reviewed subject is unchanged (same path, Git object, bytes,
and file mode). The strict v1 waiver binds the repository, exact
adapter/version and rule/category, fingerprint, semantic subject digest,
path/scope, policy digest, reviewed blob hash, approver, reason,
compensating controls, follow-up, and dates. Validity is at most 90 days.
New waivers should include `evidenceSha256`. A legacy Zizmor waiver lacking
it only applies when the normalized evidence digest recomputes from its
exact rule, path, and semantic route.

Waivers live under `.security-guard/waivers/`. `policyDigest` covers the
config (including waiver references and approver authority), lock, schema
IDs, adapter definitions, and scanner policy bindings, excluding waiver
bytes. `policyBundleDigest` includes all trusted file/blob identities,
including the waiver bytes.
Candidate policy changes produce `policy-self-modification`, not newly
effective policy. Secret findings, errors, policy-integrity findings, and
critical and high findings are not waivable. The sole high-severity
exception is exact Zizmor `dangerous-triggers` evidence classified as
non-exploitable by typed trusted policy with matching compensating controls.

An applied waiver keeps the finding visible with its waiver ID, owner,
and expiry; SARIF uses external accepted suppression metadata. An otherwise
complete scan reports `accepted-with-waivers`, not clean.

### Custom-build Gitleaks policy

The stock build accepts no suppressions. Disabled rules, unapproved allowlists,
external imports, legacy ignore controls, and unknown suppression fields
cannot weaken the run. A separately reviewed build may bind one exact
TOML/history pair by setting the linker string
`github.com/ebarron/security-guard/internal/guard.reviewedGitleaksPolicySHA256`.
The value is the lowercase SHA-256 of
`security-guard/gitleaks-policy-pair/v1:<SHA256 of raw TOML>:<SHA256 of raw JSON>`
with no terminating newline. This is build-time approval, not a way for repo
policy or runtime flags to approve suppressions. It also requires adapter
digest bindings, an authorized owner, bounded issue and expiry dates,
exact commit/path/line bindings, and a real `8.30.1` control-versus-trusted
suppression difference containing exactly the reviewed fingerprints.
Treat custom builds as different executables; those approvals are not part
of the stock source preview.

## Build and verify

Use the [offline build instructions](repository-setup.md#1-build-the-cli)
and the same Go environment for verification. The module cache must also
contain the dependencies needed by the tests and `go mod tidy`:

```sh
go generate ./schemas
go mod tidy -diff
go test -count=1 ./...
go vet ./...
```

`go generate` writes the published schemas from `schemas/schemas.go`.
Runtime startup and tests regenerate and byte-compare the embedded and
published schemas before compiling the pinned offline JSON Schema 2020-12
validator. The default tests use disposable repositories and fake tools,
without scanner downloads. Follow the [harness verification guide](../harness/README.md#offline-and-race-verification)
for the exhaustive race and `CGO_ENABLED=0` shards and optional real-tool
comparisons. Optional real-Zizmor behavioral parity uses an approved
absolute executable and digest in `SECURITY_GUARD_TEST_ZIZMOR` and
`SECURITY_GUARD_TEST_ZIZMOR_SHA256`.

The source build is not a tagged or authenticated release. Runtime evidence
records the executable, Go build/module identity, Git, policy, and scanner
measurements, not publisher provenance. Provider-authenticated evidence,
OS isolation, adoption parity in a materially different real repository
with two categories, and CI enforcement are not established by the preview.
