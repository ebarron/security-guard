# security-guard

This is the public source development preview of an offline local-advisory
security CLI. The module is `github.com/ebarron/security-guard`; its command is
`cmd/security-guard`. It implements a deterministic multi-adapter core, the
zizmor 1.32.0 absolute-zero path, a pinned offline Gitleaks 8.30.1 path, and
generic durable trusted-base finding waivers. See the [draft design](DESIGN.md).

**Readiness status:** independent adversarial review approved durable
local-advisory waiver readiness in the originating prototype. This is not a
tagged or authenticated release, authoritative CI, or a decision-parity claim
for any consumer. Provider-authenticated evidence, OS isolation, adoption
parity, and two-category validation in a materially different real repository
remain open.

The shared Git config/subprocess/lazy-fetch classifier was audited against the
measured `git version 2.54.0 (Apple Git-157)`. Runtime evidence records the Git
version but does not pin it. Every future Git version upgrade requires a fresh
audit of Git's configuration, subprocess, and lazy-fetch surface before this
readiness may be retained.

Every completed local run is explicitly `local-advisory`. `scan ci` is
implemented only far enough to exercise exact commit/event/merge-base evidence
and always exits `2` with authority `unavailable`: provider-authenticated event
acquisition and an operating-system sandbox do not exist in this slice.
Existing direct checks remain authoritative.

## Build and verify

Check out a reviewed full commit ID in a trusted directory outside the
repository being scanned. From that source root, with the required Go
toolchain and exact `go.sum` dependencies already available, run:

```sh
export GOWORK=off GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOENV=off
export GOPRIVATE= GONOPROXY= GONOSUMDB= GOINSECURE= GOFLAGS=

go generate ./schemas
go mod tidy -diff
go test -count=1 ./...
go vet ./...

go test -race -count=1 -run '^Test[A-F]' ./internal/guard
go test -race -count=1 -run '^Test[G-M]' ./internal/guard
go test -race -count=1 -run '^Test[N-S]' ./internal/guard
go test -race -count=1 -run '^Test[T-Z]' ./internal/guard
go test -race -count=1 ./cmd/... ./harness ./harness/testbin/... \
  ./schemas ./internal/testbin/...

CGO_ENABLED=0 go test -count=1 -run '^Test[A-F]' ./internal/guard
CGO_ENABLED=0 go test -count=1 -run '^Test[G-M]' ./internal/guard
CGO_ENABLED=0 go test -count=1 -run '^Test[N-S]' ./internal/guard
CGO_ENABLED=0 go test -count=1 -run '^Test[T-Z]' ./internal/guard
CGO_ENABLED=0 go test -count=1 ./cmd/... ./harness ./harness/testbin/... \
  ./schemas ./internal/testbin/...

CGO_ENABLED=0 go build -trimpath -buildvcs=false \
  -ldflags='-s -w -buildid=' -o security-guard ./cmd/security-guard
```

The process-heavy internal package is verified in four disjoint test-name
shards under both race instrumentation and `CGO_ENABLED=0`; the final command
covers every remaining package exactly once. Recheck the partition whenever a
nonstandard test name is added.

`go generate` writes every published schema from `schemas/schemas.go`.
Runtime startup and tests independently regenerate and byte-compare the
embedded/published schemas before compiling the pinned offline JSON Schema
2020-12 validator.
The default tests build a deterministic fake zizmor binary and use disposable
repositories; scanner/canary execution does not fetch or use the network.
The disposable-repository suite lives under [`harness/`](harness/README.md);
it covers the production boundary, a fixed-path assumption probe, pinned root
Zizmor integration, and optional real-tool Gitleaks adapter comparisons. It
does not validate operational coverage in a second real repository.

The clean `CGO_ENABLED=0` command is a reproducibility-oriented development
build, not an immutable release claim. An unversioned `(devel)` main module,
modified VCS state, or local module replacement remains advisory and is
recorded conservatively. A future release process must prove reproducibility
and bind version/commit, checksums, provenance, and runner policy before
stronger identity is possible.

## CLI

```sh
security-guard doctor --root /absolute/repository --format human

security-guard scan fast --staged \
  --root /absolute/repository --format json

security-guard scan full \
  --ref 0123456789abcdef0123456789abcdef01234567 \
  --root /absolute/repository --format json

security-guard scan full \
  --ref 0123456789abcdef0123456789abcdef01234567 \
  --scope full-history \
  --root /absolute/repository --format json

security-guard scan ci \
  --base 0123456789abcdef0123456789abcdef01234567 \
  --candidate 89abcdef0123456789abcdef0123456789abcdef \
  --event /trusted/outside-repository/event.json \
  --git /trusted/absolute/git \
  --git-sha256 64_LOWERCASE_HEX \
  --root /absolute/repository --format sarif

security-guard canary --root /absolute/repository --format human
```

### Redacted local summaries

```sh
security-guard doctor --root /absolute/repository --format summary-json
security-guard canary --root /absolute/repository --format summary-json
security-guard scan fast --staged --root /absolute/repository --format summary-json
security-guard scan full --ref 0123456789abcdef0123456789abcdef01234567 \
  --root /absolute/repository --format summary-json
```

`summary-json` emits one redacted JSON line, including on unresolved runs,
when stdout can be written. Its published contract is
[`summary.schema.json`](schemas/summary.schema.json). Go also checks
cross-field invariants, such as count consistency, beyond what the standalone
schema validates. The 65,536-byte cap includes the
newline; the first 128 findings (ordered by fingerprint) and first 64
distinct diagnostic codes (ordered lexically) are retained, with truncation
flags. Counts describe the underlying evidence before truncation. No host
or repository paths, finding messages, snippets, or native stdout/stderr
are emitted. The subject reports a digest of the root and counts and digests
of requested and observed scope. For Gitleaks, `observedScope` describes the
completed adapter batch, not independent per-file scan receipts. In a
current-source scan, both scope lists are verified, but their paths only
contribute counts and digests to the summary. A token-shaped filename in
those lists alone does not prevent a path-free summary. Findings and other
run metadata still pass the normal checks; path-bearing formats still
reject sensitive values in the full envelope. A full scan
reports its resolved commit only once that identity has been verified,
including when a later adapter fails. Early errors without verified scope
say `unresolved`.

The summary identifies the measured guard, Git, and locked adapter
executables whose version probes were attempted. A failed adapter version probe
retains the measured executable digest, with unresolved version and trust;
uninvoked executables are not listed. A failure before runtime bootstrap leaves
guard and tool measurements unresolved. These measurements do not establish
publisher provenance. The evidence digest is SHA-256 of the canonical
underlying Go evidence (before its trailing newline). For scan and ordinary
error envelopes, `runDigest` is the underlying envelope's run identity; for
doctor and canary it is their evidence digest. The emergency response is a
fixed exit-2 fallback, not proof of a completed run. It carries the
precomputed digest of the canonical emergency error envelope.

A successful canary reports `passed: true`, `candidateScanned: false`, and
exactly three ordered cases: `clean` accepted, `known-bad` rejected (with rule
ID and fingerprint), and `failure` unresolved (`process-spawn-failed`). With
multiple adapters, the known-bad fingerprint is a digest of the actual per-adapter
canary findings. If the canary cannot establish this result, it exits 2 and
does not report completed cases. Every summary reports these seven controls
as `not-observed`: CodeQL, Dependabot, dependency review, protected
environment, provenance attestation, repository ruleset, and secret protection.

Unsupported commands/options fail closed. There is no `explain` or saved
envelope input; a schema-shaped object supplied by someone else is not trusted
evidence. Scans and canary support existing `human|json|sarif`; doctor supports
`human|json`. SARIF is a separate direct invocation. Do not equate the
subject or digests of a SARIF rerun with those of a summary. `scan ci` has
no summary format, cannot establish authority, and always exits 2.

### Use from Cursor

The project [security-guard skill](.cursor/skills/security-guard/SKILL.md)
only runs when explicitly invoked. In Cursor Chat, enter `/security-guard`
and state the action, target worktree, and approved executable path. For a full
scan, include the exact commit ID.

There is no published binary release. To build a binary, use the
offline [build command](#build-and-verify) from a trusted copy of this source
with cached dependencies. Replace its `-o security-guard` argument with
`-o '/absolute/trusted/path/security-guard'` outside the worktree being audited,
then give the skill that path. The skill does not build, fetch, or install
anything. The target needs its own trusted committed policy and the reviewed
locked adapter tools in the guard's system cache. Example policy files are not
runnable.

### Exit status and trust

Exit values are `0` for a complete local advisory acceptance, `1` for complete
blocking findings, and `2` for
trust/configuration/history/tool/execution/evidence/rendering errors.
An otherwise complete run with only valid waivers returns
`accepted-with-waivers` and exit `0`, never `accepted` or clean. No output
claims enforcement. `waivers verify` remains explicitly unsupported because
the prototype cannot yet provide an independent source/authority verification
command; no waiver authoring command exists.

Local mode defaults to `/usr/bin/git` only when it is root-owned and
non-writable. It hashes and versions that platform executable and rechecks the
digest around every invocation. Any explicit Git path must be absolute and
paired with the expected SHA-256 supplied by the invoker. The CI prototype
requires that pair even though it cannot establish authority. No environment
variable selects Git, tools, or policy.
Potential loader control before Go `main` is a release/runner concern; static
`CGO_ENABLED=0` releases are required where the target supports them.
For `summary-json`, the root must be an absolute, clean, existing directory
with no symlink in its path. If `--root` is omitted, the current directory
must itself meet that requirement. The guard binds the exact worktree and
its `.git` control entry; registered linked worktrees are supported when
their metadata points back to the same worktree. Arbitrary `.git` redirects
are rejected. In addition to the existing Git and loader environment checks,
the summary interface rejects `XDG_CACHE_HOME` and `XDG_CONFIG_HOME`. The
legacy formats continue to resolve relative and symlink root aliases before
applying the original Git checks. Full scans in every format require a clean
worktree and a complete lowercase SHA-1 or SHA-256 commit ID in the repository's
measured object format; names, abbreviations, revisions, and injected suffixes
are not accepted.

Every production Git invocation goes through one runner that prepends
`--no-replace-objects`, sets `GIT_NO_REPLACE_OBJECTS=1` and
`GIT_NO_LAZY_FETCH=1`, sets `GIT_OPTIONAL_LOCKS=0`, disables system attributes with
`GIT_ATTR_NOSYSTEM=1`, and uses the existing minimal environment. Caller
`GIT_CONFIG*`, repository/worktree/object-directory, alternate-directory,
replace-base, and replace-toggle variables are rejected. Only the guard's
private staged-index object/index paths are accepted as internal overrides.
Every invocation also disables paging, forces `core.fsmonitor=false`, and
forces `core.hooksPath=/dev/null`. Production, fixture, and parity runners use
one generic key classifier over complete local/worktree config key lists.
It rejects filters (`clean`, `smudge`, `process`), signing programs and
activation, config-based and filesystem hooks, fsmonitor, external
diff/textconv, editors, pagers, credential/transport helpers, merge/diff
tools, trailer/pack commands, browser/man helpers, included config, and the
other command-selecting keys documented by the installed Git. Partial-clone,
promisor, lazy-fetch filter, protocol-allow, transport-proxy/auth,
upload/receive-pack, and remote-helper controls also fail trust. Config bytes
are identity-bound during a run. Diff operations also disable external diff.
Missing objects fail locally instead of selecting any configured transport.

Disabling replacement semantics is not treated as sufficient evidence. Before
and after each Git operation, the runner resolves and binds the canonical
worktree, Git directory, common directory, and `.git` control path; rejects
symlinks, path escape, and identity changes; and fails exit `2` if it observes
loose, packed, or alternate-backend `refs/replace`, grafts, repository object
alternates, HTTP alternates, or unsafe metadata paths. The private staged
snapshot's intentional alternate points only to the already-validated original
object directory and remains allowed.

Consumed commits, ancestry commits, trees, policy/workflow blobs, and staged
workflow blobs are rehashed in Go as canonical Git objects and compared with
their claimed object IDs using the repository's actual SHA-1 or SHA-256 object
format. Tree and ancestry closure are bounded, and consumed objects are
reverified before successful evidence returns. Persistent loose-object
rewrites fail trust. The parity harness likewise retains every consumed
commit/tree/blob identity, reruns the selected workflow and fixed-blob mapping,
then rehashes every retained object at its final barrier.

## Exact staged subject

Fast mode:

- opens the original index without following symlinks and hashes it;
- copies it into private storage, points `GIT_INDEX_FILE` at the copy, points
  `GIT_OBJECT_DIRECTORY` at private storage, and uses
  `GIT_ALTERNATE_OBJECT_DIRECTORIES` for the original objects;
- rejects unresolved entries and captures `git write-tree` without writing new
  objects or index state into the original repository;
- uses raw `-z`, no-renames manifests for every changed path, status, mode, and
  old/new object ID, including deletions and non-workflow paths;
- requires both nonzero IDs and all-zero add/delete sentinels to have the exact
  length of the measured repository object format in initial parsing and
  finalized evidence validation;
- reads workflow bytes only by captured object ID;
- captures one raw porcelain-v2 `-z` status stream against the copied index,
  digests it, derives unstaged/untracked exclusions from that stream, binds
  each excluded path's type/metadata/content digest, and requires status and
  excluded content to remain identical through final status/index barriers;
- caps the index before allocation, verifies its file identity around the
  read, and rechecks original index hash/metadata and original object-directory
  metadata at completion; and
- rejects split indexes and pre-existing object-database alternates in this
  slice.

Paths must be valid UTF-8, already NFC, safe repository-relative names, and
collision-free. Changed workflow symlinks and gitlinks/submodules are rejected.
Renames are deliberately represented as delete plus add.
These are bounded userspace consistency observations, not an atomic filesystem
snapshot or protection against a hostile same-user process. That stronger
property requires the future OS sandbox/runner boundary and is one reason CI
authority remains unavailable.

## Exact clean/ref full subject

`scan full --ref FULL_LOWERCASE_OBJECT_ID` is the supported full-scope local-advisory
mode in this slice. It always loads config, lock, adapter definitions, and
waivers from immutable current `HEAD`; the exact `--ref` commit supplies only
candidate subjects. It requires `HEAD`, the index, tracked files, and all
nonignored untracked files to remain clean and stable. Dirty pre-checkin full
scans fail closed instead of approximating a snapshot.

The scanner recursively enumerates every tracked workflow in the candidate
commit and reads each by Git object ID. It binds path, regular-file mode
(`100644` or `100755`), object type, object ID, bytes, scope, candidate tree,
and the complete no-renames manifest from trusted `HEAD` to `--ref`.
Workflow symlinks and gitlinks/submodules fail closed. Invalid UTF-8, non-NFC,
unsafe, duplicate, or partial workflow scope also fails. A final clean-status
and `HEAD` barrier detects concurrent repository changes.

This exact-ref mode can evaluate an unchanged workflow already in trusted
`HEAD`, so a durable waiver can apply end to end. A changed, mode-changed,
renamed, copied, added, deleted, symlinked, or gitlinked candidate subject
cannot reuse that waiver. The broader contract's dirty working-tree
pre-checkin full snapshot remains future work.

## Adapter order and aggregate decisions

Configured adapters use one stable order: zizmor, then Gitleaks. Config,
definition paths, tool locks, execution records, doctor output, and canary
groups must use that order. Each adapter has its own verified executable,
request/response, scope, lifecycle status, and diagnostic codes. One adapter
failure does not erase completed findings from another adapter. Aggregate
precedence remains error/exit `2`, rejected/exit `1`, then accepted or
accepted-with-waivers/exit `0`. `scan ci` remains authority `unavailable` and
always exits `2`.

Existing version-1 one-Zizmor configs and envelopes remain valid. New
multi-adapter and Gitleaks fields are optional in the version-1 schemas, and
are omitted in one-Zizmor compatibility mode; identical effective one-Zizmor
inputs therefore retain their canonical bytes and run digest. No migration is
needed for that policy shape. Adding Gitleaks is an explicit trusted-policy
change that adds a second definition, lock, policy-file bindings, source
limits, adapter records, and findings.

## Tool and process boundary

Trusted base policy locks zizmor by platform tuple, artifact identity,
executable SHA-256, and exact `zizmor 1.32.0` probe. The scanner opens the
locked file without following the final symlink, verifies the opened inode,
copies the exact bytes into restrictive private storage, reverifies the copy,
and executes only that copy.

Gitleaks uses the same lock/copy/process boundary with exact `8.30.1` version
output. It is never downloaded at runtime. The adapter invokes argv directly
with no shell, inherited credentials, proxy variables, or host environment.
Current source uses `gitleaks dir`; CI uses the exact merge-base-to-candidate
range; explicit full-history mode rejects shallow history and uses
`gitleaks git` rooted at the exact trusted `HEAD`, rejecting any finding
outside that ancestry. Trusted TOML and bounded historical-exception bytes are
digest-bound by the adapter definition. The stock CLI accepts no suppressions.
Disabled rules, rule-local or unapproved global
allowlists, external configuration/imports, legacy ignore controls, unknown
suppression fields, candidate `.gitleaksignore`, and candidate
`gitleaks:allow` comments cannot weaken the run. A reviewed custom build may
bind one exact TOML/history pair by setting the linker string
`github.com/ebarron/security-guard/internal/guard.reviewedGitleaksPolicySHA256`.
The value is the lowercase SHA-256 of
`security-guard/gitleaks-policy-pair/v1:<SHA256 of raw TOML>:<SHA256 of raw JSON>`
with no terminating newline. This is explicit build-time approval, not a way
for repository policy, an environment variable or a CLI option to approve a
suppression. It does not replace adapter digest bindings, an authorized
trusted-policy owner, bounded issue/expiry dates, exact commit/path/line
bindings, or a real `8.30.1` control-versus-trusted suppression difference
containing exactly the reviewed fingerprints. Review custom builds as a
different executable; their approvals are not part of this source preview.

Gitleaks `--redact` must redact the native `Secret` field. Its native `Match`
and other metadata are bounded in memory and discarded during normalization;
none are persisted or rendered. The adapter emits only fixed messages,
validated location/identity fields, and a digest of source context with the
complete finding span removed.

Disposable real-tool parity compares current-source, exact PR-range,
full-history, deletion, and rename behavior with direct Gitleaks 8.30.1
invocations. The guard adds bounded Git-derived selection, an exact trusted
history ref, and machine-report, decode/archive, ignore-isolation, process,
and evidence controls. These are scope/security differences, not finding
baselines.

Each workflow file is invoked independently with `--offline`, `--no-config`,
`--no-ignores`, and `json-v1`. The adapter accepts only the typed, bounded
`Normal`, `KeyOnly`, and `Subfeature` location/route forms observed in zizmor
1.32.0. One adapter deadline covers all files. File count/bytes, aggregate
workflow bytes, argv, stdout+stderr, findings, and process-group termination
grace are hard local process bounds. Known index, subject, and copied-tool
bytes are reserved under one run root before writes.

Temporary-file polling and aggregate run-root observation are explicitly
`best-effort-advisory`, not a kernel quota or hard containment guarantee.
Child environments are explicit and minimal. A sentinel reserves the original
process-group identity; after every outcome the group receives termination,
grace, then kill, and all monitor/sentinel goroutines are awaited before the
identity can be reused.
The internal sentinel argv/environment pair alone has no privilege: internal
mode also requires inherited pipe descriptors with the expected directions
and a launch-bound nonce challenge/response/acknowledgement handshake.
Missing, malformed, EOF, mismatched, or timed-out handshakes fall through the
normal unsupported-command path and exit `2`. Even after a valid handshake,
hold-pipe EOF or error falls through and exits `2`; no internal sentinel path
voluntarily returns success. Legitimate parent cleanup explicitly terminates,
kills, and reaps the sentinel instead of treating hold EOF as success.

This is bounded process handling, not same-user isolation. A child that creates
a detached session and closes inherited handles can escape process-group
control. Polling is not a kernel storage quota. Local advisory runs may proceed
because the adapter bytes are trusted and locked; authoritative CI remains
unavailable until an OS sandbox/network boundary addresses these gaps.

## Evidence

Strict JSON rejects duplicate keys, normalized-key collisions, unknown trusted
properties, unsafe paths, duplicate platform tuples, and incompatible adapter
definitions. Trusted input and finalized run/error values are checked at
runtime against the exact embedded/published schemas plus semantic validators.
Canonical JSON drives ordering and digests. Runtime identity includes the
executable hash, a digest of actual Go build information, main/dependency
module identities and sums (retaining original and replacement identity while
hashing local replacement paths), allowlisted build settings, Git path
identity/digest/version/object format, and whether the main module is
conservatively recognized as a release build. A development build remains
advisory.

Human, JSON, and SARIF consume one validated envelope. Findings, errors,
decision, authority, and all external controls (`not-observed`) have parity.
SARIF paths are canonically URI-encoded and validated against an embedded
strict local profile plus offline positive/negative conformance fixtures. The
official OASIS schema is referenced but is not embedded, so official full
schema validation remains future work. Native output, source text, request
content, stderr/stdout, secrets, and host/private paths are not retained.
Pre-policy failures and recovered panics use the same typed unresolved error
model and exit `2`.

## Durable trusted-base waivers

Config names a sorted, bounded set of waiver files under the fixed
`.security-guard/waivers/` namespace. Config, locks, adapter definitions, and
waivers are loaded only from the immutable trusted base. `policyDigest` covers
the config (including waiver references, approver authority, and any typed
high-severity classification), lock, schema IDs, and adapter definitions but
excludes waiver bytes. `policyBundleDigest` covers every trusted file/blob
identity, including waiver bytes.

The strict v1 waiver binds one repository, adapter/version, rule/category,
finding fingerprint, semantic subject digest, safe path and exact scope,
reviewed subject blob SHA-256, optional exact evidence SHA-256, policy digest,
restrictive safe identifiers for waiver/owner/approver metadata, authorized approver,
reason, sorted exact compensating controls, follow-up, issue time, and expiry.
Validity is at most 90 days. Unknown fields, wildcards, unsafe paths, duplicate
or conflicting fingerprints, indefinite validity, and unauthorized approvals
fail closed.

The migration target for newly authored waivers is to include
`evidenceSha256`. A legacy version-1 Zizmor waiver without it remains
applicable only when the finding's deterministic normalized evidence digest
recomputes from its exact rule/path/semantic-route binding. Other adapters
cannot use that legacy path.

Applicability additionally requires the trusted-base subject and candidate
subject to exist with equal regular-file mode, object type, Git object ID, and
the exact reviewed blob SHA-256. Candidate-added, changed, mode-changed,
renamed, copied, or deleted subjects cannot benefit. Candidate waiver/config/
lock/adapter/schema changes are reported as `policy-self-modification`; only
the base policy generation judges that candidate.

Secrets, tool/config/execution/evidence/scope/freshness failures,
policy-integrity findings, critical findings, and high findings are not
waivable. The sole current high-severity exception is an exact zizmor
`dangerous-triggers` finding whose trusted config classifies one semantic route
as non-exploitable using typed adapter evidence and the exact controls repeated
by the waiver. No other high finding is enabled.

Applied findings remain in canonical evidence with disposition `waived` and a
safe waiver ID, owner, and expiry. Human, JSON, and SARIF preserve the same
decision, counts, fingerprints, and waiver identities; SARIF emits external
accepted suppression metadata without waiver rationale or source evidence.

Optional real-Zizmor behavioral parity uses an explicitly supplied approved
absolute path and digest (`SECURITY_GUARD_TEST_ZIZMOR` and
`SECURITY_GUARD_TEST_ZIZMOR_SHA256`). Tests never fetch a binary; behavioral
parity is not authenticated release provenance.

## Policy fixtures and limitations

The example config, adapter, lock, and waiver files show schema shape only.
Zero/example digests and `example.invalid` make the lock and waiver
deliberately non-runnable as a policy generation. An adopter needs
independently reviewed tool locks and repository/approval identities.

Not implemented in this slice: provider-authenticated event acquisition,
protected-environment approval, waiver verification CLI, OS sandbox/kernel
network isolation, ratchets, baselines, dirty-tree full snapshot, external
approval, a production root Gitleaks harness executor, authenticated release,
workflow integration, or enforcement. The supplied CI event file is permission-checked
and identity-bound but explicitly reported as `unverified-event`; it is never
provider evidence.
