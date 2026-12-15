# Full advisory audit

The full advisory audit runs the repository's existing locked scanners and
adds a separate, path-free report of two application test results when
supplied. Security Guard does not run the application tests.

## Enable once

In the reviewed `.security-guard/config.json`, add `fullAdvisorySuiteSha256`
with the lowercase SHA-256 of your reviewed test suite manifest. The
manifest identifies the suite and the cases it runs; use one digest for both
controls. Review and commit the config change. The value comes only from
trusted `HEAD`, never from the audited candidate, artifact, or working tree.
This opts into both controls; it does not add scanners or change their locks.

From a clean checkout the ordinary current-source command is the audit.
There are no evidence flags:

```sh
security-guard scan full --ref "$(git rev-parse --verify HEAD)"
```

In an opted-in repository the default output emits one
[`security-guard/audit` v1 JSON line](../schemas/audit.schema.json).
`scan` is the original local scan summary; `controlEvidence` is separate.
The audit uses the same canonical checkout and path-free scope rules as
`summary-json`. Verified Gitleaks current-source paths are included in scope
counts and digests, not published. Findings and other metadata still get
their normal redaction checks; a redaction failure leaves the controls
`not-observed` and does not become an accepted scan.
Explicit `--format human`, `json`, `summary-json`, and `sarif` remain
scanner-only for existing consumers. The default format is unchanged
without the committed option. Staged scans, full-history scans, and
`scan ci` do not consume this evidence. If a scan fails before loading
trusted policy, the guard cannot determine opt-in and returns its ordinary
scan error.

## Publish a value-free test result

An application test job can place one
[v1 JSON report](../schemas/control-evidence.schema.json) in the Git
directory of the checkout that will run the audit:

```sh
git rev-parse --path-format=absolute --git-path security-guard-control-evidence.json
```

Use a regular file, within 4 KiB, and replace it atomically from a temporary
file in the same directory. The report stays outside the tracked worktree
and is not part of a source scan. Linked worktrees each have their own
location. Do not copy raw logs, requests, headers, cookies, origins, paths,
or other free text. Report `pass` or `fail` only for controls that ran;
omit any control that was not tested. If neither ran, leave no report.

- `direct-https-minimum-tls-1-3`: direct loopback HTTPS tests exercise the
  negotiated minimum: TLS 1.3 succeeds and a connection capped below it
  is rejected. This says nothing about a reverse proxy or live ingress.
- `cookie-auth-mutation-origin`: loopback tests exercise a cookie-authenticated
  state change and verify that a disallowed origin is rejected. This does
  not establish broader CSRF coverage or deployment policy.

The reader checks the version, exact scan commit, configured suite digest,
`loopback` scope, canonical UTC completion time and uniqueness of control
IDs. Claims dated in the future or older than 24 hours at scan start are
not projected. This window checks a **reported timestamp**, not remote
freshness or when a test actually ran.

Matching rows are `reported-unverified`, with the reported `pass` or `fail`.
A missing, malformed, mismatched, or stale report cannot supply rows;
the audit marks them `not-observed` and reports a fixed diagnostic. An
omitted row is also `not-observed`. Even matching metadata is not authenticated
test execution. Preproduction, deployed, ingress TLS, certificate renewal and
external freshness always remain `not-observed`. This report makes no network
requests and cannot change the scanner result or its exit code. A process
exit of `0` does not mean the reported application controls passed.

## Try it on a disposable checkout

Start with a clean clone of a test repository with valid scanner policy and
provisioned locked tools. Set `fixture` to the canonical, absolute path to the
[illustrative report](../examples/control-evidence.fixture.json) from a
reviewed Security Guard source checkout. This example does not run tests.

```sh
suite="$(printf '%s\n' 'synthetic control suite v1' |
  shasum -a 256 | cut -d ' ' -f 1)"
printf '"fullAdvisorySuiteSha256": "%s"\n' "$suite"
```

Add that member to `.security-guard/config.json` and review and commit it.
Try a scan before publishing (both controls `not-observed`), then publish
the synthetic result and repeat:

```sh
ref="$(git rev-parse --verify HEAD)"
security-guard scan full --ref "$ref"

publish_demo() (
  set -eu
  report="$(git rev-parse --path-format=absolute --git-path security-guard-control-evidence.json)"
  temp="$(mktemp "$report.XXXXXX")"
  trap 'rm -f -- "$temp"' EXIT
  now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  jq --arg ref "$1" --arg suite "$suite" --arg now "$now" \
    '.sourceCommit = $ref | .suiteSha256 = $suite | .completedAt = $now' \
    "$fixture" > "$temp"
  mv -- "$temp" "$report"
)

publish_demo "$ref" && security-guard scan full --ref "$ref"
```

The two illustrative rows should be `reported-unverified`, one `pass` and
one `fail`; the scan exit is unchanged by the report. To exercise the
negative path, publish a different full ref (for example
`publish_demo "$(git rev-parse --verify HEAD^)"`) and scan `"$ref"` again.
Expect `source-mismatch` and both controls `not-observed`.
