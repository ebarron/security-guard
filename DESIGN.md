# security-guard v0.1 design contract

This is the draft target contract, not an implementation inventory. The
public source preview provides local-advisory Go, Zizmor and Gitleaks
execution, schemas, an explicit Cursor skill, and disposable fixtures. See
[the README](README.md) for onboarding, the [CLI reference](docs/cli-reference.md)
for implemented options, and [the harness](harness/README.md) for verification.
The contract is not frozen, no authoritative CI or enforcement is available,
and no tagged/authenticated release exists.

## 1. Normative language and outcomes

`MUST` and `MUST NOT` are required for conformance. `SHOULD` and `SHOULD NOT`
permit a documented exception. `MAY` is optional. "Candidate" means the
content being judged. "Trusted base" means an immutable revision selected by
the invoking authority, not by candidate content. "Required adapter" means an
adapter whose result is necessary for the selected profile.

### Goals

Security-guard MUST:

- give developers fast, deterministic security feedback and give CI a
  fail-closed, exact-subject decision;
- load policy, baselines, waivers, adapter definitions, and tool locks from a
  trusted source when making an authoritative decision;
- orchestrate pinned security tools without hiding their identity, coverage,
  data freshness, errors, or independent authority;
- normalize findings once and render the same decision as human text, JSON,
  and SARIF;
- preserve zero-finding categories and monotonically reduce explicitly
  accepted legacy/noisy debt;
- make missing tools, stale evidence, partial scope, parser failures, and
  candidate policy changes visible and non-clean;
- keep all evidence secret-safe; and
- complement, never replace, publisher-bound and server-side controls.

### Non-goals

Security-guard v0.1 MUST NOT:

- claim that a repository or release is secure;
- replace GitHub rulesets, managed CodeQL, dependency review, Dependabot,
  dependency graph, secret scanning or push protection, protected
  environments, exact-head human acknowledgement, registry controls, or
  provenance/attestation issuance and verification;
- execute approvals, merge, commit, push, publish, rotate, revoke, dismiss,
  deploy, or modify repository settings;
- reimplement test-guard's test-integrity engine or ux-guard's catalogs,
  patterns, journeys, visuals, accessibility, or UX baselines;
- turn application-specific behavior, parser, race, browser, authentication,
  or remediation tests into generic adapters without a reusable contract;
- infer a clean result from another check's absence, skip, age, or green
  summary; or
- combine independent authoritative controls into one purported all-green
  status.

## 2. Threat model, trust, and authority

### Protected decisions and attacker objectives

The protected assets are the selected policy, tool and advisory-data identity,
scope completeness, normalized findings, ratchet ceiling, waivers, output
decision, and exact subject binding. An attacker may try to:

- change policy, baselines, waivers, schemas, workflows, adapters, or tool
  arguments in the same candidate they are intended to weaken;
- omit files, history, platforms, manifests, dependencies, or adapter output;
- substitute a tool, database, parser, cache entry, or external status;
- exploit shell expansion, paths, symlinks, environment variables, output
  parsing, resource exhaustion, or network fallback;
- forge an approval, reuse approval for a different head, grow legacy debt, or
  make a removed finding recur; or
- place a secret in scanner output, logs, JSON, SARIF, cache, artifacts, or a
  model prompt.

Candidate-controlled inputs include all candidate files and Git objects,
staged and working-tree content, filenames, modes and symlinks, lockfiles,
manifests, images and SBOMs being scanned, PR-authored text, and output from
candidate-executed processes. Repository-local configuration, adapter code,
baseline, waiver, schema, and workflow changes are candidate-controlled until
they exist in a selected trusted base. A candidate MUST NOT select its own
base, policy source, approval source, network mode, executable, or required
scope in trusted CI.

### Trust zones

- **Z0 — server authority:** repository rulesets, protected environments,
  provider-owned checks, secret protection, dependency services, release
  identity, registry policy, and attestation services. Security-guard cannot
  create or emulate this authority.
- **Z1 — trusted orchestrator:** an immutable security-guard release plus
  policy resolved from the trusted base by trusted workflow code. Only Z1 may
  produce an authoritative security-guard decision.
- **Z2 — verified execution inputs:** tool artifacts, adapter binaries,
  advisory databases, and caches whose exact identities satisfy the trusted
  lock and freshness policy. Verification grants only the declared purpose,
  not general trust.
- **Z3 — candidate:** candidate Git/worktree content and every process or
  output influenced by it. It is data, not policy or approval.
- **Z4 — evidence consumers:** terminals, CI summaries, JSON/SARIF uploaders,
  caches, artifacts, and the Cursor skill. They consume redacted results and
  MUST NOT strengthen their authority.
- **Z5 — external services:** registries, advisory feeds, and provider APIs.
  Their responses require bounded timeouts, identity/freshness checks, and
  explicit network authorization.

Local runs are developer feedback even when policy is base-resolved; the user
can control the host. Trusted CI authority additionally requires an immutable
CLI, server-selected base and candidate, trusted workflow invocation, verified
tools, and externally enforced required status.

### Authority matrix

- The security-guard CLI owns config validation, trusted policy resolution,
  adapter orchestration, normalization, comparison, redaction, rendering, and
  its own decision.
- A trusted repository maintainer may place durable policy or exceptions into
  a base revision through normal protected review. Candidate content has no
  approval authority.
- An external approver may grant an exact-head waiver or policy-change
  acknowledgement only through a server-owned channel whose evidence binds
  the candidate and policy.
- Adapters report observations. They MUST NOT decide the aggregate result,
  approve waivers, change baselines, or claim server authority.
- The Cursor skill explains and invokes the CLI. A model response is never
  policy, approval, or enforcement evidence.
- GitHub and equivalent providers remain authoritative for managed controls.
  Security-guard MAY ingest their signed/API evidence for visibility, but
  ingestion MUST retain provider, check, subject, timestamp, and freshness,
  and MUST NOT replace an independently required provider status.

### Server-only controls

The following MUST remain independently configured and visible: branch/tag
rulesets and required publishers; managed CodeQL; dependency review,
Dependabot, and dependency graph; secret scanning and push protection;
protected-environment/exact-head HIL; release permissions and OIDC identity;
registry admission/promotion; and provenance/SBOM attestation issuance and
verification. Offline runs MUST label these controls `not-observed`, not
`clean`. Missing or stale server evidence is exit `2` when a profile explicitly
requires an evidence adapter.

## 3. CLI contract

All commands MUST support `--format human|json`; scan, canary, explain, and
waiver verification MUST also support `--format sarif` where findings are
possible. JSON is the canonical machine interface. Human output is the
default only on an interactive terminal.

```text
security-guard doctor [--profile NAME] [--network deny|allow]
security-guard scan fast (--staged | --base REF [--candidate REF])
                    [--profile NAME] [--network deny|allow]
security-guard scan full [--ref FULL_OBJECT_ID]
                    [--profile NAME] [--network deny|allow]
security-guard scan ci --base FULL_OBJECT_ID --candidate FULL_OBJECT_ID
                    [--event PATH] [--profile NAME] [--network deny|allow]
security-guard canary [--adapter ID] [--profile NAME]
security-guard explain (--run PATH | --fingerprint SHA256)
security-guard waivers verify [--candidate FULL_OBJECT_ID] [--profile NAME]
```

- `doctor` MUST validate configuration, schemas, trusted-source resolution,
  platform support, tool locks/checksums, executable versions, adapter
  compatibility, database identity/freshness, permissions, and profile scope.
  It MUST be read-only and MUST NOT fetch or install tools.
- `scan fast --staged` MUST scan the exact staged manifest relative to `HEAD`;
  unstaged content MUST be excluded and reported. `scan fast --base` MUST scan
  the exact `merge-base(base,candidate)..candidate` change plus any
  adapter-declared context. The default candidate is `HEAD`.
- `scan full` MUST scan every scope required by the profile. Its subject is a
  canonical manifest of tracked and non-ignored, non-symlink-followed
  working-tree files; ignored files and configured exclusions MUST be
  reported. It loads policy from `HEAD`, so working-tree policy edits cannot
  judge themselves. It is the pre-checkin mode.
- The current prototype supports the narrower exact clean/ref form
  `scan full --ref FULL_OBJECT_ID`. Policy always comes from immutable current `HEAD`;
  candidate subjects come only from that exact commit. The index, tracked
  worktree, and nonignored untracked set must be empty of changes before and
  after evaluation. Every tracked candidate workflow is read by object ID with
  exact path, mode, object type, bytes, and scope. A dirty-tree full snapshot
  is not approximated and remains future work.
- The prototype staged implementation rejects unresolved index entries,
  captures `git write-tree`, then computes a raw `--no-renames` manifest from
  `HEAD` to that immutable tree. CI computes the same manifest form from its
  unique merge base to candidate. Renames/copies are deliberately represented
  as delete plus add. Every path/status/mode/old-new object ID is retained,
  including non-workflow changes; workflow bytes are read only by captured
  object ID. Path bytes require fatal UTF-8 and already-NFC safe spelling.
- `scan ci` MUST accept only full commit object IDs, verify that both exist,
  compute and record their merge base, and reject missing history. The trusted
  workflow, not candidate content, MUST supply all arguments. It MUST scan the
  candidate commit while loading the current target-base policy. Whether the
  base is an ancestor and any virtual-merge identity MUST be recorded.
- The prototype requires `--event` to name a permission-restricted evidence
  file outside the repository whose strict schema binds GitHub
  numeric/node/slug identity, Git object format, base, and candidate. This is
  an unverified input boundary, not provider evidence or an attestation
  verifier. Zero or multiple merge bases fail; no virtual merge is implemented.
  `scan ci` therefore always returns authority `unavailable` and exit `2` in
  this slice even when all represented commit/event inputs validate.
- `canary` MUST run disposable clean, known-bad, and failure fixtures without
  scanning or modifying the candidate. A passed canary means the expected
  outcomes occurred; it is not a candidate security decision.
- `explain` MUST operate on a redacted canonical envelope and trusted rule
  metadata. It MUST NOT rescan, fetch data, expose raw native output, or invent
  a rationale.
- `waivers verify` MUST validate schema, signatures/provider evidence, trust
  source, exact subject, policy digest, approver, and expiry. Evidence that
  requires a network but is checked offline is `unavailable`, never valid.

### Offline and network behavior

Every profile and adapter MUST declare network `deny` or `required`; there is
no opportunistic mode. Fast mode defaults to `deny`. A CLI flag MAY tighten
`allow` to `deny` but MUST NOT loosen trusted policy. A trusted profile may
permit `allow` only for adapters declared network-required.

No command may silently fetch a tool, refresh a database, query a provider, or
fall back from unavailable live data to a different cache. A locked cached
artifact MAY be used when its checksum, database identity, and freshness pass.
A scan MAY retrieve only the exact locked artifact or data snapshot when both
the profile and `--network allow` authorize retrieval; the source and verified
identity are recorded. If required network or data is unavailable, the run
exits `2`. Candidate and base comparisons MUST use the same immutable tool and
database snapshots. Proxy and credential variables are absent unless
explicitly allowlisted by trusted policy; values are never emitted.

## 4. Configuration and execution contract

### Versioned schemas and canonical policy

Public schemas MUST use JSON Schema draft 2020-12 and immutable versioned IDs.
At minimum v0.1 publishes schemas for config, lock, policy manifest, adapter
request/response, run envelope, finding, ratchet baseline, waiver, and SARIF
properties. Schema files live with the CLI release and are selected by
`version: 1`; a candidate-provided schema cannot redefine validation.

Configuration MAY be YAML or JSON. YAML MUST be the YAML 1.2 JSON-compatible
subset: duplicate keys, merge keys, aliases, custom tags, non-string mapping
keys, and ambiguous implicit scalar types are rejected. Parsed input is
validated, normalized to canonical JSON with Unicode NFC strings and
lexicographically ordered object keys, and digested with SHA-256. Unknown
properties are rejected.

The trusted policy set consists of config, tool lock, adapter definitions,
ratchet ledger, waiver set, and their immutable schema versions. Two digests
avoid self-reference:

- `policyDigest` covers config, lock, schema IDs, adapter definitions, and
  policy rules, but excludes waiver and ratchet documents. Waivers and
  ratchet entries bind this digest.
- `policyBundleDigest` covers a manifest of every trusted policy file and its
  byte digest, including waivers and ratchet entries.

Trusted CI MUST resolve the set from the exact server-selected base tree.
Local staged scans resolve it from `HEAD`; explicit diff scans resolve it from
the supplied trusted base. Candidate policy files may be validated and shown
as diagnostics but MUST NOT judge that candidate. If no complete trusted
policy generation exists, the authoritative decision is unavailable and exits
`2`; bootstrap output MUST say that external review is required.

### Tool locks and process creation

The lock MUST bind each tool/adapter ID to version, provider, supported
platform tuple, artifact URL or OCI reference, SHA-256 or immutable OCI digest,
archive member, executable digest, and expected version probe. Mutable tags,
unpinned package ranges, PATH-first substitution, and checksum-on-first-use
are forbidden. A cache key MUST include all locked identity fields.

Built-in adapters SHOULD own native-tool invocation. Protocol adapters MUST use
an executable from the trusted lock. Every process MUST be spawned directly
with an absolute executable and an argument vector; shell strings, `sh -c`,
`eval`, command concatenation, and candidate-defined executables are
forbidden. Configurable `argv` is an array whose elements are exactly one of
`{"literal":"..."}` or `{"variable":"candidateRoot"}`. Only documented
variables may be expanded, each to one argument; interpolation and splitting
are forbidden.

Child environments start empty except for fixed safe values such as
`LANG=C.UTF-8`, `LC_ALL=C.UTF-8`, `TZ=UTC`, and a private temporary/home
directory. Trusted policy MAY allowlist named host variables or literal
values. `PATH`, loader variables, language startup variables, Git config
overrides, proxy variables, and credentials are not inherited by default.
Reports record variable names and value digests where needed, never values.

The prototype's Git bootstrap is an explicit exception boundary, not an
immutable-tool claim. Local mode may use only a root-owned, non-writable
`/usr/bin/git`, whose digest and exact version are measured and rechecked around
every invocation. A trusted invoker may instead supply an explicit absolute Git
path together with its expected SHA-256; authoritative mode requires that pair.
The report records a non-secret path identity, digest, version, object format,
and trust class. It executes the verified platform path because a byte-for-byte
copy of an Apple platform binary is not necessarily executable after
relocation. Native tool executables do not use this exception: verified locked
bytes are copied to a private restrictive location, reverified, and only that
copy executes. No environment variable selects Git, the tool root, policy, or
evaluation time. Loader/Git/language startup variables that could alter child
execution are rejected in production, and prototype private directories use
fixed `/tmp` rather than host `TMPDIR`. Dynamic-loader influence before Go
`main` is a release/runner concern; releases use `CGO_ENABLED=0` where the
target supports it. This boundary is bounded and recorded but is not immutable
release execution.

All production Git operations use one central runner. It applies both
`--no-replace-objects` and `GIT_NO_REPLACE_OBJECTS=1`, sets
`GIT_NO_LAZY_FETCH=1`, disables optional locks, system attributes, and paging,
forces `core.fsmonitor=false` and
`core.hooksPath=/dev/null`,
and rejects caller `GIT_CONFIG*`, Git-dir/worktree/object-dir/alternate-dir,
replace-ref-base, and replacement-toggle variables. The only accepted internal
Git overrides are the private staged index, object directory, and its
already-validated original-object alternate.

Replacement disabling is defense in depth, not acceptance. The prototype
resolves and binds the canonical worktree, Git directory, common directory,
and `.git` control path before evidence reads. It rejects symlink/path escape
or identity change and exits `2` if loose, packed, or alternate-ref-backend
`refs/replace`, legacy grafts, repository object/HTTP alternates, or unsafe
metadata paths are present. Checks bracket every Git operation. These are
strong local consistency checks, but without a protected OS mount namespace a
hostile same-user process could still perform a transient change entirely
between userspace observations; authoritative CI still requires the future
runner/sandbox boundary.

Repository-local/worktree configuration is enumerated and checked by one
generic classifier shared by production, fixture, and parity runners.
Filters (`clean`, `smudge`, `process`), signing programs or activation,
config-based and filesystem hooks, fsmonitor, external diff/textconv,
interactive diff filters, editors, pagers, credential/transport helpers,
merge/diff tools, trailer/pack commands, browser/man helpers, included config,
partial-clone/promisor/lazy-filter activation, permissive protocol controls,
transport proxy/auth controls, upload/receive-pack overrides, remote helpers,
and other documented command-selecting keys are trust errors. Config bytes are
identity-bound, and diff commands independently disable external diff
execution. Every object read also disables Git lazy fetch, so a missing
promisor object fails locally instead of selecting a transport. Consumed
commits and ancestry, tree closure,
policy/workflow blobs, and staged workflow blobs are hashed in Go using
canonical Git object framing and compared with their claimed object IDs under
the repository's actual SHA-1 or SHA-256 format. Closure size/count is bounded,
and consumed objects are reverified before successful evidence returns.

Each adapter MUST have a wall timeout, termination grace period, maximum
stdout/stderr bytes, maximum findings, and temporary-storage limit. Timeout or
limit exhaustion terminates the process tree and exits `2` for a required
adapter. Candidate symlinks are described as symlinks and MUST NOT be followed
outside the canonical subject root.

The local prototype places copied Git state, subject bytes, the copied tool,
and process temp under one run root; known fixed bytes are reserved before
writes. Its periodic temporary-file and aggregate-root observation is
best-effort advisory evidence, not a kernel quota. The process-group monitor,
sentinel, grace, and kill lifecycle is deterministic for the original process
group, but a child that creates a detached session can escape. Both a hard
quota and detached-session containment require the future OS sandbox, so this
prototype boundary cannot support authoritative CI.

The sentinel's internal argv/environment pair is not sufficient to enter
internal mode. The child first validates inherited read/write pipe descriptor
types and directions, then completes a launch-bound nonce
challenge/response/acknowledgement handshake. Missing or invalid descriptors,
EOF, mismatch, timeout, or setup failure falls through normal CLI dispatch and
the unsupported internal argv exits `2`. Hold-pipe EOF or error after a fully
valid handshake also falls through to that typed exit-`2` path; no internal
sentinel path voluntarily returns success. Only a completed parent handshake
can hold the original process-group identity, and legitimate cleanup explicitly
terminates, kills, and reaps that process rather than using hold EOF as success.

The staged prototype also uses status/index/status/index barriers and
type/metadata/content digests for reported unstaged or untracked exclusions.
Those userspace checks detect tested same-path replacement but are not an
atomic filesystem snapshot and do not provide hostile same-user isolation.
Split indexes and pre-existing object-database alternates are rejected rather
than assigned semantics in this slice.

### Scope, freshness, and redaction

Each profile MUST define its candidate universe, adapter applicability,
required adapters, required scopes, and exclusions. An adapter response MUST
echo requested scope and report examined, excluded, not-applicable, and
unexamined scope. `not-applicable` is valid only when a trusted applicability
rule proves it; it is not a skip. Any unexplained or partial required scope is
exit `2`.

Network/data adapters MUST report source, immutable snapshot or response
digest, tool-native database version, update time, retrieval time when
provided, and policy maximum age. Missing, future-dated beyond clock skew,
stale, or unverifiable data is exit `2`. Freshness evaluation time is an
explicit run input and part of run identity; fixtures use a fixed value.

Evidence is allowlist-based. A finding MAY contain rule metadata, normalized
location, semantic subject, remediation URI, and a non-sensitive summary.
Native stdout, source excerpts, matched text, entropy windows, request/response
bodies, tokens, credentials, and environment values MUST NOT be retained.
Secret adapters MUST replace the detected span before deriving a context hash;
only that digest, detector ID, and safe location may leave the adapter. All
logs, caches, JSON, SARIF, artifacts, and skill prompts follow the same rule.
There is no unsafe verbose mode.

## 5. Canonical evidence model

### Run envelope

The canonical object has `kind: "security-guard/run"`, `version: 1`, and these
required sections:

- `identity`: repository identity; mode/profile/network; explicit evaluation
  time; candidate kind, commit when present, canonical content digest and tree
  identity; exact base and merge-base commits; ancestry/virtual-merge facts;
  CLI release and executable digest; schema versions; `policyDigest` and
  `policyBundleDigest`; and policy source commit plus file/blob digests.
- `inputs`: requested and excluded scope, Git diff/manifest digest, lock
  digest, allowlisted environment-name manifest, and external event digest.
- `adapters`: ordered records containing adapter/protocol version, executable
  and native-tool identities, argv digest, timeout, network declaration,
  database identity/freshness, requested/observed scope, lifecycle result, and
  redacted diagnostics.
- `findings`: canonical normalized findings.
- `comparison`: zero-policy, ratchet transitions, and waiver applications.
- `externalControls`: independently named observed/not-observed provider
  controls; these never contribute an implicit clean result.
- `errors`: typed config, trust, tool, execution, parser, scope, freshness,
  history, evidence, or rendering errors.
- `decision`: `accepted`, `accepted-with-waivers`, `rejected`, or `error`, with
  counts and blocking references.
- `artifacts`: format, relative path, schema, and SHA-256 for derived outputs.

A completed scan MUST have exact non-null candidate, policy, tool, database,
and scope identity for every applicable required adapter. A preflight failure
uses explicit `unresolved` identity records and an `error` decision rather
than invented values. Volatile transport metadata is outside the canonical
envelope. A run digest is SHA-256 over canonical JSON excluding only its own
digest field. The same complete inputs, including evaluation time and data
snapshot, MUST produce byte-equivalent canonical JSON.

### Finding model and fingerprints

Each finding MUST include:

- `fingerprintVersion`, `fingerprint`, adapter ID/version, stable `ruleId`,
  category, severity (`critical|high|medium|low|note`), confidence
  (`high|medium|low|unknown`), and safe title/message;
- one or more normalized locations or artifact/package/image subjects, plus a
  canonical `scope` set;
- a typed semantic `identity` map used for fingerprinting;
- evidence kind and SHA-256 of already-redacted evidence;
- help/remediation URI when known; and
- comparison state and disposition references, never embedded waiver prose.

The v1 fingerprint is:

```text
sha256(canonical-json({
  fingerprintVersion: 1,
  adapterNamespace,
  adapterFingerprintMajor,
  ruleId,
  category,
  repositoryRelativePathOrArtifactIdentity,
  semanticIdentity
}))
```

Severity, confidence, message wording, line/column numbers, policy disposition,
and raw evidence are excluded so movement and severity changes remain
detectable. Semantic identity is adapter-specific and schema-validated: for
dependencies it includes ecosystem, package, advisory, and manifest; for
images it includes immutable digest/platform and vulnerability/policy ID; for
source rules it includes a stable symbol or redacted-context digest. Secret
identity uses detector, safe path, and context-with-match-removed digest; raw
or hashed secret bytes are forbidden. If a safe stable identity cannot be
formed, the adapter fails evidence normalization with exit `2`.

Paths use `/`, are repository-relative, Unicode NFC, and contain no `.` or
`..` segments. Findings sort by fingerprint, then location and rule ID using
bytewise UTF-8 order. Adapters, errors, scopes, and artifacts sort by their
stable IDs. Locale and native-tool emission order cannot affect output.

### Human, JSON, and SARIF parity

All renderers MUST consume one validated in-memory envelope; none may
recompute policy. Human output MUST state subject, policy/tool/data identity,
scope and exclusions, decision, waived/legacy counts, every blocking
fingerprint, and every error. JSON is the full envelope.

SARIF MUST validate as SARIF 2.1.0. Every canonical finding is one SARIF result
with the same rule ID, severity mapping, locations, and
`partialFingerprints.securityGuardFingerprint`. Valid waivers use SARIF
suppression metadata. Execution/configuration errors are invocation
notifications, never security results or a successful invocation. SARIF
properties include run digest and decision. A parity test MUST prove equal
finding fingerprints, states, counts, and decision across all three formats.

## 6. Exit semantics

- Exit `0`: decision is `accepted` or `accepted-with-waivers`. Output MUST
  distinguish those states and list each applied waiver and expiry.
- Exit `1`: the run completed with adequate evidence and has blocking
  findings, forbidden debt, or an unwaived ratchet regression.
- Exit `2`: configuration, trust resolution, missing history, required-tool
  absence/checksum mismatch, crash, timeout, parser/protocol incompatibility,
  partial scope, stale/missing data, approval verification, evidence
  normalization, or rendering failed.

Precedence is `2` over `1` over `0`. Required adapters cannot be silently
skipped. An optional adapter may be absent only if the trusted profile declares
it optional; it still appears as `not-run` and cannot support a clean claim.

## 7. Adapter protocol and lifecycle

Protocol adapters receive one UTF-8 JSON request on stdin and return exactly
one UTF-8 JSON response on stdout. Both use versioned schemas. Stderr is a
bounded, redacted diagnostic channel. The request binds run digest seed,
candidate/base/merge-base identities, read-only subject root, private temp
root, requested scope, policy/config subset digest, network mode, evaluation
time, and tool/database locks. It MUST NOT contain secrets.

The response binds request digest, adapter and native-tool identity, completion
status, observed scope, database identity, normalized candidate findings, and
redacted diagnostics. Adapters MUST NOT return a policy decision. Unknown
versions/properties, extra stdout, mismatched request digest, duplicate
fingerprints, unsafe paths, incomplete scope, or unredacted evidence fail the
adapter.

Lifecycle is fixed:

1. resolve trusted policy and validate all schemas;
2. resolve subject identity, history, scope, and policy-change inventory;
3. verify tool/adapter lock, platform, cache, environment, and data freshness;
4. prepare read-only subject and private output/temp locations;
5. invoke with direct argv, allowlisted environment, network rule, and limits;
6. parse and validate protocol/native output;
7. normalize, redact, fingerprint, deduplicate, and assert scope completeness;
8. compare zero/ratchet policy and verify waivers;
9. build and validate the canonical envelope; and
10. render formats and return the defined exit code.

Candidate categories for built-in adapters are secrets; source/static and
workflow analysis; dependency/advisory analysis; image, IaC, SBOM, and
artifact analysis; and policy/evidence integrity. Adapter-specific policy MUST
remain narrow. Managed CodeQL, dependency review/Dependabot, GitHub secret
protection, rulesets, exact-head HIL, and provenance/attestation remain
separate authorities and statuses. Security-guard's status means only that its
own contract completed; it MUST name independent controls as separate and MUST
NOT summarize them as a universal security pass.

## 8. Zero policy and monotonic ratchet

### Policy classes

Every category is explicitly `absolute-zero` or `ratchet`; omission is a
configuration error. Clean/high-confidence categories MUST be absolute-zero.
Any active unwaived finding blocks, and reaching zero permanently disables a
legacy ceiling. A ratchet is allowed only for reviewed legacy/noisy categories
named by trusted policy.

Ratchet entries contain only fingerprint, adapter/category/rule identity,
maximum severity, maximum canonical scope, owner, rationale, first-seen
trusted commit, and `policyDigest`. They never contain raw evidence or secret
material. Baseline growth is not a scan operation.

The following can never enter a ratchet: secret findings or raw secret
material; required-tool/scanner/parser failures; stale, missing, or partial
required data; exploitable critical/high vulnerabilities; candidate
policy/waiver/baseline/schema/workflow self-modification; or any category that
has reached zero. Errors are not findings and cannot be baselined or waived.
Exploitability MUST come from typed adapter evidence under trusted policy;
unknown exploitability is treated as exploitable for baseline eligibility.

### Comparison algorithm

Trusted CI MUST evaluate ratcheted categories for both exact base and candidate
with identical CLI, policy, adapter, tool, database, and scope identities.
Identity incompatibility is exit `2`, not a finding delta.

For each category:

1. Validate the trusted ledger and reject forbidden entries.
2. Let `L` be ledger fingerprints, `B` exact-base findings, and `C` candidate
   findings. The effective ceiling is `E = L ∩ B`; a ledger entry absent from
   `B` is stale and cannot authorize recurrence.
3. A fingerprint in `C - E` is `new` and blocks. Counts never offset it.
4. For `C ∩ E`, compare severity and canonical scope with the exact-base
   finding and ledger maxima. Any severity increase or scope set that is not a
   subset is `worsened` and blocks.
5. Unchanged eligible findings are `persisting/legacy-accepted`; lower severity
   or narrower scope is `improved`; `E - C` is `resolved`.
6. Valid waivers are then applied only to eligible findings and never to
   execution/evidence errors. Remaining blocking states determine the result.

Because the next run recomputes `E` from its new exact base, a removal lowers
the ceiling automatically even if a stale ledger entry remains. Reintroduction
is therefore new. Ledger cleanup SHOULD remove stale entries in a separately
reviewed change but is not required for shrinkage.

Comparison states are `new`, `persisting`, `worsened`, `improved`, and
`resolved`. Dispositions are independently `active`, `legacy-accepted`,
`waived`, or `blocking`; renderers MUST not collapse the two concepts.

### Historical Gitleaks debt

Current source, PR range, and full history are distinct decisions. The default
build does not approve any suppression pair. A specifically reviewed build can
bind an exact trusted TOML/history pair as documented in the
[CLI reference](docs/cli-reference.md#custom-build-gitleaks-policy).
The policy must also bind exact paths, rules, commit and line identities,
authorized owners and dates. The exact native control-versus-trusted difference
must equal the governed fingerprints at the immutable policy ref. Extra or
missing suppressed findings fail closed. Current-source/range evidence must not
be read as a full-history result.

## 9. Waivers and approval trust

A v1 waiver MUST contain: kind/version and waiver ID; grant type; repository
identity; exact adapter/version, rule/category, finding fingerprint and
semantic subject digest; exact safe path and scope; the exact reviewed subject
blob SHA-256; `policyDigest`; owner; approver identity and approval authority;
substantive reason; exact compensating controls; follow-up reference; issued
time; mandatory expiry; and external evidence identity/digest when applicable.
Wildcard identities or paths, unknown fields, candidate-selected policy paths,
raw evidence, secrets, or unbounded values are forbidden. The prototype
maximum validity is 90 days. Expiration immediately blocks.

Two grant forms are supported:

- A **durable trusted-base exception** binds exact finding subjects and the
  governing `policyDigest`, lives in a protected base, and applies only after
  the exception has independently merged. It may apply to unchanged
  descendants until expiry. The PR adding or widening it is evaluated with the
  previous trusted set and cannot benefit from it.
- An **external exact-head approval** lives in a server-owned system, binds the
  exact repository plus candidate commit/content digest, policy digest,
  fingerprints, scope, approver, and expiry, and is fetched by trusted CI. A
  new head invalidates it.

Embedding an exact candidate digest in a candidate waiver file creates a
self-reference: changing the file changes the candidate digest. Treating the
file as approval would also let the candidate approve itself. V0.1 therefore
forbids candidate-effective waivers. Durable exceptions become trusted only
in a later base; immediate exceptions require external exact-head evidence.
Candidate changes to policy, locks, adapters, ratchets, waivers, schemas, or
trusted integration are always reported as policy self-modification and
require external HIL. HIL may authorize merging the change but does not allow
the changed policy to judge that same head.

The prototype implements only the durable trusted-base form. Config carries
the bounded waiver-file references, authorized approver identities/authorities,
and typed high-severity classifications. Waiver bytes are excluded from
`policyDigest` to avoid self-reference, while their base path, Git object ID,
and SHA-256 are included in `policyBundleDigest`. Duplicate IDs or finding
fingerprints, conflicting entries, malformed times, overlong validity,
wrong-policy/repository bindings, unauthorized approvals, or forbidden classes
fail trusted-policy loading with exit `2`.

Applicability requires exact equality for every waiver binding plus an
evaluation time in `[issuedAt, expiresAt)`. Both the trusted-base and candidate
subject must exist, be the same supported regular-file mode and object type,
have the same Git object ID, and have the reviewed blob SHA-256. A
candidate-added, changed, mode-changed, renamed, copied, or deleted subject
cannot benefit. Errors, secrets,
policy-integrity/self-modification, config/tool/execution/evidence/scope/
freshness failures, critical findings, and high findings are not waivable.
The sole current high exception is exact zizmor `dangerous-triggers` evidence
whose trusted config classifies that semantic route as `non-exploitable` and
binds the exact compensating controls. This does not enable any other high
finding.

A valid application preserves the finding with disposition `waived`, records
only safe waiver ID/owner/expiry metadata, emits SARIF external accepted
suppression metadata, and produces `accepted-with-waivers` only when complete
local-advisory evidence has no other blockers or errors. `waivers verify`
remains explicitly unsupported until the CLI can independently verify trusted
source, policy, expiry, subject, and authority; there is no authoring command.

## 10. Cursor skill frontend

The Cursor skill is UX over the installed/pinned CLI. It SHOULD:

1. discover repository root and the trusted config without installing tools;
2. run `doctor`;
3. ask the user to choose staged/diff, full, or explain scope only when not
   already specified;
4. invoke JSON output, preserve the CLI exit code, and summarize subject,
   scope, decision, active/waived/legacy/error counts, and remediation;
5. use `explain` for rule details rather than interpreting native output; and
6. rerun the same command after authorized repairs.

The skill MUST NOT weaken policy, change required scope/network mode, create or
grow a ratchet, add/edit/approve a waiver, expose secret evidence, install or
substitute tools, commit, push, label, approve, merge, publish, or claim
enforcement without explicit authorization. Authorization to repair code does
not authorize policy or approval changes. The skill MUST treat exit `2` as an
error, must not paste raw scanner output into prompts, and must say when a run
is local/advisory.

## 11. Canary and acceptance matrix

Every adapter MUST have a clean fixture, one known-bad fixture with expected
rule/fingerprint class, missing-tool and wrong-checksum cases, crash/timeout,
malformed/oversized output, incomplete scope, and a redaction assertion. Data
adapters additionally require fresh, stale, future-dated, missing, offline,
and wrong-database cases. Diff adapters require add/modify/delete/rename,
untracked/staged boundaries, missing history, and base/candidate mismatch.

The core suite MUST prove:

- clean complete evidence -> accepted/exit `0`;
- only valid waivers -> accepted-with-waivers/exit `0`;
- one zero-policy or ratchet regression -> rejected/exit `1`;
- mixed finding plus required execution failure -> error/exit `2`;
- candidate policy/baseline/waiver/tool-lock change cannot affect its judge;
- new fingerprint, severity increase, and scope expansion each block;
- removal lowers the next base ceiling and recurrence blocks;
- forbidden ratchet entries are rejected;
- expired, wrong-policy, wrong-subject, stale-head, unauthorized, and
  candidate-authored waivers fail;
- human/JSON/SARIF have identical decisions and finding identities;
- repeated identical inputs produce identical canonical bytes and ordering;
- secret canaries leave no match in stdout, stderr, files, cache, SARIF,
  artifacts, or skill input; and
- missing/stale external authority is never rendered as clean.

Before enforcement, each adopted adapter MUST show parity with its direct
invocation on representative clean and known-bad revisions using the same
tool/database identity. Every mismatch requires disposition. Canary evidence
MUST be captured from trusted CI, including schema validation and a real SARIF
upload, without making security-guard a proxy for independent controls.

## 12. Adoption, compatibility, release, and rollback

### Generic phases

1. Review and freeze this contract plus the open decisions.
2. Implement schemas, canonicalization, trust resolution, and a synthetic
   protocol adapter.
3. Implement one offline zero-policy adapter and all output/error canaries.
4. Add independent adapter workstreams, Cursor skill UX, and second-repository
   fixtures while direct checks remain authoritative.
5. Run local and trusted-CI advisory parity; investigate every mismatch.
6. Make only security-guard's own status required after parity and red failure
   canaries. Keep provider controls independently required.
7. Validate materially different configuration and at least two adapter
   categories in a second repository.
8. Before tagging an authenticated release, finish validation and publish
   checksums, provenance and compatibility evidence. An advisory source
   preview may be inspected or consumed by exact commit while those gates
   remain open.

### Versioning and rollback

The CLI uses SemVer; schemas and adapter protocol have independent integer
versions. Unknown major/protocol/schema versions fail with exit `2`. A schema
field or semantic change requires a new schema version; compatible CLI minor
releases may add adapters or render-only features without changing an existing
decision. Fingerprint algorithm changes require a new
`fingerprintVersion` plus an explicit reviewed migration; silent churn is
forbidden.

CI and local bootstrap MUST pin an immutable release/commit and verify binary
checksums or OCI digests. Actions MUST be full-SHA pinned. The release must
publish schemas, checksums, provenance, compatibility fixtures, and migration
notes together with CLI and skill.

Rollback selects the previous immutable release and a policy generation it can
validate. It MUST NOT reinterpret newer evidence or fall back to candidate
code. Direct checks remain available through initial enforcement so a guard
rollback does not remove security coverage. A rollback or policy restoration
is itself a reviewed trusted-policy change.

## 13. Preview differences and remaining gates

- Go owns validation and scope selection. The additive `summary-json` format
  provides bounded redacted summaries for `doctor`, `canary`, `scan fast`, and
  `scan full`; see the [CLI reference](docs/cli-reference.md) for root/ref
  requirements and exit agreement.
  The explicitly invoked skill consumes only live Go results. Saved-envelope
  explanation and waiver verification/authoring are not implemented.
- External controls are `not-observed`. `scan ci` cannot establish authority
  and exits 2. SARIF is a separate direct observation using a strict local
  profile; authenticated collection or an actual provider upload is not proven.
- The pinned root harness exercises synthetic Zizmor scenarios. Optional
  real-tool comparisons and multi-adapter tests are not a two-category
  operational validation in a materially different real repository.
- Adopter parity, provider-authenticated event/evidence acquisition, remote
  freshness, approved OS/resource/network isolation and tagged release with
  provenance remain open. Direct checks stay independent throughout adoption.
