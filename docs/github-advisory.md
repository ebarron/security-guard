# Automate advisory audits on GitHub Actions

Set this up once to get a redacted audit of each reviewed default-branch
push. The workflow scans the event commit, even if the default branch has
moved by the time the runner starts. It does not scan pull request
candidates, gate merges, or replace your existing CI and security checks.

1. Prepare and **review and commit** your [repo-owned policy and exact tool
   lock](repository-setup.md#2-prepare-repository-policy). The starter's lock
   uses the managed Zizmor 1.32.0 and Gitleaks 8.30.1 builds. A Zizmor-only
   policy using the same locked Linux/ARM64 binary is also supported.
2. Commit the workflow below and replace `REVIEWED_40_HEX_COMMIT` with the
   exact Security Guard commit you reviewed that contains `advisory.yml`.
   Keep the default branch under your repository's review controls. The
   audit treats that branch as trusted; it does not verify its protection
   or the review process.

```yaml
# .github/workflows/security-guard.yml
name: Repository advisory audit

on:
  push:
    branches: [main] # replace main if your default branch differs

permissions:
  contents: read

jobs:
  advisory:
    uses: ebarron/security-guard/.github/workflows/advisory.yml@REVIEWED_40_HEX_COMMIT
```

Default-branch `schedule` and `workflow_dispatch` are also supported if you
choose to declare those triggers. Do not pass secrets. There are no workflow
inputs, per-run flags, or extra scanner install steps. Pull request, tag, and
other-branch events are unsupported. The workflow requires GitHub.com and
its `ubuntu-24.04-arm` hosted runners.

## What ran

The workflow uses [the called job's workflow identity][context] to check
out and build its own exact source, and the caller event identity to check
out the subject. The subject checkout fetches full ancestry but checks out
only the event SHA: Guard verifies the commit parent graph even though it
does not scan historical content. A shallow checkout can fail this
verification. An event whose commit is no longer fetchable fails rather
than falling back to the current branch tip. The workflow rejects a branch
or tag pin to the reusable workflow.
The checkout action is SHA-pinned and persists no credentials. Provisioning
can fetch the digest-pinned Go image, checked Go modules and approved
public archives; it does not fetch or run tools specified by the caller.
The network-disabled container verifies scanner archive and executable
digests and the exact versions against the [managed lock][lock]. The
ordinary Guard CLI then verifies the configured binaries against the
repo-owned lock. Custom scanner builds or versions are not provisioned;
an unsupported lock results in an incomplete audit. The consumer checkout
is mounted read-only and copied as data into a private, container-owned
directory without following symlinks or preserving host ownership. Guard
checks the exact event SHA, Git metadata and objects on that copy; it does
not trust foreign Git ownership or discard Git configuration. Use a
standalone checkout, not a linked worktree. Keep the committed config
within 64 KiB for the hosted format selection.

The job summary shows the exact subject and Guard refs, scope count and
digest, finding counts, and the Guard decision. No artifact or native
scanner output is published:

- Guard `0`: accepted for the observed scope, potentially with reviewed
  waivers if the policy has them.
- Guard `1`: blocking findings were reported by Guard. The advisory job
  still completes successfully; read the summary, not the green check,
  for the audit decision.
- Guard `2`, provisioning failure, timeout, or invalid output: the job
  fails visibly and there is no completed audit. The scan has a
  900-second budget within the 25-minute job limit. The wrapper reports
  elapsed audit time and a fixed diagnostic for scan timeouts; it does not
  publish partial results. A larger checkout may exceed these limits.
  For details reproduce the scan locally at the exact subject with the
  same reviewed Guard source and locked tools.

If the [full advisory preset](full-advisory.md) is committed, the audit uses
the ordinary preset output without overriding its format. A fresh hosted
checkout does not carry the Git-local evidence file. This workflow does not
run application tests or transfer evidence across jobs; expect
`not-observed` until an evidence handoff is separately reviewed. The
offline fixture verifies how the same path reports matching, missing,
wrong-subject, wrong-suite and malformed synthetic evidence. Even matching
results are unauthenticated (`reported-unverified`); they never change
the scanner decision. Ingress TLS, certificate renewal, preproduction,
deployed controls and live freshness are not observed.

The hosted fixture also tests a merge commit after the default branch
advances: depth one fails commit integrity, while a full fetch and exact
checkout verify the original event scope through the ordinary audit code.
It checks the runner-owned mount handoff, rejection of disallowed Git
configuration, and redaction on timeouts or invalid scanner reports.

Only the selected current-source checks are covered. This is not history
coverage, dependency analysis, provider evidence, an attestation, or
authoritative `scan ci`. Keep the job out of required merge rules if you
want an advisory signal.

[context]: https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#example-usage-of-job-context-workflow-identity
[lock]: ../examples/onboarding.tools.lock.json
