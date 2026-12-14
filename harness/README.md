# Repository-neutral validation harness

This directory validates `security-guard` against disposable repositories
without changing the production guard or importing application code. It does
not download tools, create production policy, or claim provider authority.

The evidence is intentionally split into three layers.

## Evidence layers

### 1. Production boundary

`repository_test.go` builds the actual `cmd/security-guard` binary with
`CGO_ENABLED=0`. `production_boundary_test.go` launches that binary as a
subprocess with only documented CLI options.

These tests retain all production checks. On an unprivileged Darwin host the
fixed production cache, `/Library/Application Support/security-guard/tools`,
is unavailable, so adapter execution cannot succeed. The production-boundary
suite instead proves:

- unsupported commands/options and dangerous environment variables fail
  closed;
- no hidden tool-root flag or environment override exists;
- the missing production cache returns `tool-root-missing`;
- exact SHA-1/SHA-256, linked-worktree, dirty-tree, full/ref, and staged
  subjects reach the expected boundary;
- add/delete/rename, tracked modification, mode change, unstaged, and
  untracked evidence is preserved before the tool failure;
- multiple repository identities remain distinct; and
- fixed author/committer dates make independently generated fixture commits
  identical.

Production evidence is checked for repository, tool, temporary-path, and
secret-canary leakage.

### 2. Adapter test layer

`zizmor_contract_test.go` directly executes the repository-built fake Zizmor.
This is protocol/test-layer evidence, not production guard parity. The fake
rejects every argv variation and accepts only the exact ordered contract:

```text
--offline --no-config --no-ignores --strict-collection --no-progress
--color never --format json-v1 --min-severity low
--min-confidence medium SUBJECT
```

Every field in each adapter contract scenario is bound to an executed result:
command, marker, exit, decision, error, adapter ID, and adapter version. The
executor registration owns an exact mandatory scenario/capability set
independently of `contract.json`. Missing, extra, or weakened metadata fails
before execution; negative tests coherently delete each blocking, malformed,
timeout, and secret case. Both direct and root execution consume that
executor-owned set. Metadata for an adapter with no registered executing
implementation fails the suite. Timeout tests kill the process group, verify
the child is gone, and recursively check fixture artifacts.

The neutrality probe materializes both a deeply nested neutral workflow and
the deliberate fixed-repository-assumption sentinel `.github/workflows/ci.yml`.
Workflow paths are discovered from the real Git tree and scanned through this
same adapter path. Normal discovery covers the nested path; injecting the
sentinel-only selector produces `repository-assumption-detected` from observed
scan evidence.

### 3. Root-provisioned production integration

An opt-in test executes the actual Linux/ARM64 `cmd/security-guard` binary as
root inside this locally available, immutable image ID:

```text
sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb
```

The test uses `--pull=never`, `--network=none`, a read-only root filesystem,
all capabilities dropped, `no-new-privileges`, PID/memory/CPU limits, and
private tmpfs mounts. The tool is copied into the real Linux production cache
`/opt/security-guard/tools` as root. Repository and binaries are read-only
bind mounts.

The image reports exactly `git version 2.54.0`, matching the reviewed Git
version, and `/usr/bin/git` is independently bound to SHA-256
`bcbd198c0f82e788da87293cebffc5b0fa39784ad1b9e32c83dfe9b12b86b50e`.
Preflight rejects image-ID, Linux/ARM64 platform, Git-version, or executable
digest drift. Relevant guard evidence includes caller `GIT_CONFIG*` rejection,
execution-capable configuration and subprocess-argument tests, and
`GIT_NO_LAZY_FETCH=1`; the container's network namespace is also disabled.
This binds the tested Linux build but does not establish image provenance or
portability to AMD64. The exact ARM64 image must already exist locally and the
Docker runtime must execute ARM64 without an unreviewed image substitution.

This layer runs clean, known-bad, malformed, timeout, and secret-canary
scenarios through the production binary. It also checks missing/wrong/insecure
tool-cache failures and human/JSON/SARIF parity for blocking,
accepted-with-waiver, and exit-2 error results. Waiver parity includes IDs,
disposition, counts, suppression metadata, and external controls. Active
waiver dates are generated from the execution time within the bounded policy
window; separate expired and not-yet-valid production cases must remain
blocking.

The host production boundary validates bounded `summary-json` failure output.
The root integration additionally observes accepted, rejected,
accepted-with-waiver, and error summaries directly from the production binary.
It validates schema, exit agreement, redaction, external controls, and the
65,536-byte bound. SARIF remains a separate direct invocation; the harness does
not treat a SARIF rerun as proof of summary subject or digest identity.

For timeout, a unique writable `/tmp` bind is reserved for the guard. The fake
adapter's child records its PID and process-group ID and proves liveness while
the guard is still running. The container remains alive after guard exit so
the test can inspect that PID and process group before Docker teardown, then
walk the writable tree recursively to reject leftover guard-private artifacts.

Run it only when the exact image already exists locally:

```sh
SECURITY_GUARD_ROOT_INTEGRATION=1 \
CGO_ENABLED=0 GOWORK=off GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local \
GOENV=off GOPRIVATE= GONOPROXY= GONOSUMDB= GOINSECURE= GOFLAGS= \
go test -count=1 -run '^TestRootProvisionedProductionIntegration$' ./harness
```

No image pull, alternate-architecture image, tag fallback, or network fallback
is allowed. If Docker or that exact image is unavailable, this layer is an
explicit unexecuted blocker; it must not be represented as production adapter
parity.

## External repository contract

An external fixture supplies:

1. A Git repository and committed `.security-guard/config.json`.
2. The named lock, adapter definitions, and waivers from the trusted base.
3. Pre-materialized offline tool bytes bound by executable SHA-256 and exact
   version probe.
4. A discoverable `fixtures/adapters/<adapter>/contract.json`.
5. An adapter-specific executor in a separate `_test.go` file whose code owns
   the exact mandatory scenario/capability set.

Broad ignores, baselines, wildcard waivers, candidate-controlled policy,
runtime downloads, and provider-authority assertions are not accepted.

## Offline and race verification

Set the offline environment once for every command in this section:

```sh
export GOWORK=off GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOENV=off
export GOPRIVATE= GONOPROXY= GONOSUMDB= GOINSECURE= GOFLAGS=
```

Default CGO-disabled harness run:

```sh
CGO_ENABLED=0 go test -count=1 ./harness
```

Race execution keeps Go's default package timeout. The internal guard package
contains enough process-heavy tests for one monolithic race invocation to
exceed that limit, so CI must use these disjoint, exhaustive test-name shards
rather than raising the timeout:

```sh
go test -race -count=1 -run '^Test[A-F]' ./internal/guard
go test -race -count=1 -run '^Test[G-M]' ./internal/guard
go test -race -count=1 -run '^Test[N-S]' ./internal/guard
go test -race -count=1 -run '^Test[T-Z]' ./internal/guard
go test -race -count=1 ./cmd/... ./harness ./harness/testbin/... \
  ./schemas ./internal/testbin/...
```

Use the equivalent exhaustive partition for CGO-disabled evidence:

```sh
CGO_ENABLED=0 go test -count=1 -run '^Test[A-F]' ./internal/guard
CGO_ENABLED=0 go test -count=1 -run '^Test[G-M]' ./internal/guard
CGO_ENABLED=0 go test -count=1 -run '^Test[N-S]' ./internal/guard
CGO_ENABLED=0 go test -count=1 -run '^Test[T-Z]' ./internal/guard
CGO_ENABLED=0 go test -count=1 ./cmd/... ./harness ./harness/testbin/... \
  ./schemas ./internal/testbin/...
```

In each mode, the ranges partition every currently listed internal test
exactly once by the first letter after `Test`. The remaining-package command
excludes `internal/guard` and covers every other module package exactly once.
The test list must be rechecked if a nonstandard name is added. Race runs
instrument the Go test processes and existing in-process internal guard tests.
The production-boundary subprocess is deliberately rebuilt as the
reproducible CGO-disabled production binary; it is not race-instrumented, and
`TestLaunchedProductionBinaryIsCGODisabledAndNotRaceEvidence` enforces that
evidence classification.

Go network resolution is disabled in every build. The default host layer does
not itself provide kernel network isolation. The opt-in container layer does
provide Docker network denial for the production adapter execution.

## Gitleaks adapter comparison and harness seam

`gitleaks_parity_test.go` compares the adapter with a previously approved
local Gitleaks 8.30.1 executable. Set `SECURITY_GUARD_TEST_GITLEAKS` to its
absolute path and `SECURITY_GUARD_TEST_GITLEAKS_SHA256` to the approved digest,
then run:

```sh
CGO_ENABLED=0 go test -count=1 -run '^Test(GitleaksDisposableDirectToolParity|RealGitleaks)' ./harness
```

These are real-tool, adapter-level observations on disposable repositories:
current source, range, history, deletion, rename, and rejection of unapproved
suppression settings. The contract-driven production/root layer still
executes only Zizmor. Contract discovery rejects Gitleaks metadata until a
registered executor owns its complete mandatory scenario set. Neither layer
establishes two-category coverage in a second real repository.

Gitleaks can add:

1. `fixtures/adapters/gitleaks/contract.json`;
2. a Gitleaks-specific repository-pinned offline test tool; and
3. a separate `_test.go` executor that calls `registerAdapterExecutor`.

No Zizmor fixture or central adapter list needs modification. A Gitleaks
contract without executing scenarios fails automatically.
