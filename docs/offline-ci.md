# Standalone offline regression CI

The [Offline regressions workflow](../.github/workflows/ci.yml) runs on
ordinary pull requests and pushes to `main`. It tests Security Guard; it
does not run privileged `pull_request_target` jobs, accept credentials from
the repository, or make `security-guard scan ci` authoritative.

## What runs

Six Linux/ARM64 jobs use the same [local runner script](../scripts/offline-ci.sh).
Provisioning can fetch the digest-pinned Go 1.27.5 image, modules pinned
by `go.sum`, and the two public scanner archives from the reviewed
[starter lock](../examples/onboarding.tools.lock.json). It does not run
a scanner. Each test container starts with networking disabled and
read-only source, archives, and module cache. It verifies the complete
lock SHA-256, each archive, each extracted executable, and exact version
stdout before running Zizmor 1.32.0 and Gitleaks 8.30.1. No logs, native
scanner output, or reports are uploaded as artifacts.

- Four CGO-disabled guard shards run tests starting with `Test[A-F]`,
  `Test[G-M]`, and `Test[N-S]`, then everything those three filters did not
  run. The catch-all includes future examples, fuzz seeds and tests with
  other valid names.
- `packages` vets the module and runs every other package discovered by
  `go list ./...`, including the onboarding starter and disposable harness.
  The runner supplies both locked executables to existing real-tool tests.
  The legacy [exact-image root harness](../harness/README.md#3-root-provisioned-production-integration)
  remains explicitly opt-in: it requires a different, locally provisioned
  image. The hosted jobs do not exercise it or the race detector.
- `full-advisory` builds the CLI from the exact clean checked-out revision.
  It runs the onboarding starter, commits the resulting local policy with
  the one-time audit opt-in, then scans a separate clean clone through the
  real CLI and production tool-cache layout. The fixture has one intentional
  workflow permissions finding, no real secrets or waivers, and a harmless
  path that tests path-free scope rendering. All audits must return exit `1`
  with that same finding and exact requested and observed scope, not a clean
  result. A matching synthetic loopback report shows one `pass` and one
  `fail`, both `reported-unverified`. Missing, wrong-ref and wrong-suite
  reports leave both controls `not-observed`. Ingress TLS, certificate
  renewal, deployment, preproduction and freshness are always
  `not-observed`. The fixture does not run or attest application tests.
- On a same-repository pull request, `advisory-workflow` calls the actual
  [reusable workflow](github-advisory.md) at the same commit, exercising the
  hosted callee identity and disposable fixture lane. It also checks the
  hosted projection with malformed evidence, plain policy, an incorrect
  subject ref, malformed advisory policy and a mismatched scanner digest.
  This lane never checks out or executes a consuming repository. The six
  baseline jobs still run for fork pull requests and pushes to `main`.

## Reproduce and triage

Use Docker capable of running Linux/ARM64 and a clean clone of the revision
you want to test. Use a disposable absolute directory outside the clone for
inputs. Only the first command needs network access:

```sh
(
  set -e
  inputs="$(mktemp -d)"
  bash scripts/offline-ci.sh provision "$inputs"
  for suite in guard-a-f guard-g-m guard-n-s guard-rest packages full-advisory; do
    bash scripts/offline-ci.sh "$suite" "$inputs"
  done
  bash scripts/offline-ci.sh advisory-fixture "$inputs" "$(git rev-parse --verify HEAD)"
)
```

Re-run the named failed suite with the same inputs to diagnose it. A digest
or version mismatch fails before execution; do not clear a mismatch by
accepting new bytes or editing the lock without review. For a tool upgrade,
review the lock and the explicit lock digest in `scripts/offline_ci.py`
together. The replay logs only refs, scope count/digest, expected status and
fixed diagnostics. When an assertion fails, retain that boundary rather
than printing native scanner output or fixture reports.

`actionlint` 1.7.12 predates GitHub.com's `job.workflow_*` contexts and `$/`
same-commit workflow syntax. If using that version, limit lint exceptions
to those documented features; hosted `advisory-workflow` checks both at
runtime.

This covers the standalone onboarding and local advisory regression path.
It is not a second real-repository trial, history or direct-policy parity
for an adopter, an authenticated release, or evidence that deployed
controls are effective. It adds no required checks or enforcement policy.
