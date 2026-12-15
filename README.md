# security-guard

Security Guard checks exact Git snapshots against reviewed policy. It shows
what was scanned, what needs attention, and what couldn't be verified.

Set up [automated advisory audits](docs/github-advisory.md) once: commit a
reviewed profile and tool lock, and add one GitHub Actions workflow call
pinned to a full commit SHA. Default-branch audits then run unattended and
offline, with verified, locked Zizmor and Gitleaks binaries when configured,
and report findings in a redacted summary.

Local audits can also show scoped, unverified loopback test results.
Security Guard's own [offline regression suite](docs/offline-ci.md) runs
automatically on pull requests and pushes to `main`.

[Checks](#checks) · [Getting started](#getting-started) ·
[Daily use](#daily-use) · [Reading a result](#reading-a-result) ·
[CLI reference](docs/cli-reference.md)

## What it does

- Runs configured checks offline on your staged snapshot or an exact commit.
  The tool lock pins scanner versions and checksums; scans never download tools.
- Loads policy from committed `HEAD`, so a staged change can't weaken the
  checks or approve its own exception.
- Combines results in one report without exposing matched secret values.
  Missing tools, incomplete scope, and scan failures are reported as errors,
  even when another check finishes without findings.

This is an **advisory source preview**, not a required CI check.
Keep your existing GitHub and CI security controls in place.

## Checks

The current preview covers three areas:

1. **GitHub Actions workflow security — [Zizmor 1.32.0](https://github.com/zizmorcore/zizmor/blob/v1.32.0/docs/audits.md).**
   Checks `.yml` and `.yaml` workflows under `.github/workflows/` for issues
   such as dangerous triggers (`dangerous-triggers`), excessive token
   permissions (`excessive-permissions`), unsafe expressions
   (`template-injection`), persisted checkout credentials (`artipacked`),
   risky cache use (`cache-poisoning`), and unpinned actions or images
   (`unpinned-uses`, `unpinned-images`). Coverage is limited to offline audits
   of individual workflow files, with minimum severity `low` and minimum
   confidence `medium`.
2. **Exposed credentials — [Gitleaks 8.30.1](https://github.com/gitleaks/gitleaks/blob/v8.30.1/config/gitleaks.toml).**
   When configured, scans regular files in the selected Git tree for
   recognizable secrets such as cloud credentials, API tokens, private keys,
   and generic API-key patterns. History is a separate, opt-in scan.
3. **Policy integrity — built into security-guard.** Flags changes under
   review to protected policy files, including tool locks, scanner
   definitions, and waivers, as `policy-self-modification`. Proposed policy
   does not replace committed policy for that scan.

`doctor` checks setup and `canary` checks that the configured scanners behave
as expected on fixtures. Neither scans your project for findings.

**Dependency vulnerabilities are not checked yet.** The
[draft design](DESIGN.md#7-adapter-protocol-and-lifecycle) includes dependency
and advisory scanning, but the preview does not run `govulncheck` or report
CVEs in your application's dependencies. Keep existing dependency scans,
application code analysis, and provider checks such as CodeQL, Dependabot,
and push protection in place.

## Getting started

You need a GitHub repository, macOS or Linux, Go to build the CLI, and an
administrator who can provision the approved scanners on the scan machine.
There is no published binary. The [source-only starter](docs/repository-setup.md#2-prepare-repository-policy)
prepares initial policy for review; the installed CLI does not configure the
repository or install tools.

Or ask your agent:

> Help me set up security-guard for this repo. Show me which checks would
> apply, prepare the repository policy for review, and tell me what scanner
> binaries need provisioning. Keep our existing CI checks in place.

### 1. Build the CLI

[Build `security-guard` from a reviewed source checkout](docs/repository-setup.md#1-build-the-cli)
outside the repo you intend to scan. The setup guide installs it at
`$HOME/.local/bin/security-guard`, which the examples below use.

### 2. Choose the checks for your repo

Use the [starter](docs/repository-setup.md#2-prepare-repository-policy) for
Zizmor workflow analysis and Gitleaks secret scanning with a pinned tool
lock and no waivers. For Zizmor-only or an existing policy, follow the
[manual profile instructions](docs/repository-setup.md#manual-profile).

### 3. Provision the tools and commit the reviewed policy

Have your administrator [install the locked scanner binaries](docs/repository-setup.md#3-lock-and-provision-the-scanners)
in the system cache. Review and commit the policy files, then use a checkout
with that reviewed policy in `HEAD`. A staged config does not bootstrap the
guard.

### 4. Run the first meaningful check

From the root of your project, with a clean worktree:

```sh
guard="$HOME/.local/bin/security-guard"
repo="$(pwd -P)"
"$guard" doctor --root "$repo" --format human &&
  "$guard" canary --root "$repo" --format human &&
  "$guard" scan full --ref "$(git -C "$repo" rev-parse --verify HEAD)" \
    --root "$repo" --format human
```

`doctor` confirms the policy and tools are usable. `canary` confirms the
expected fixture outcomes. The full scan checks your committed project.
The [clean-checkout example](docs/repository-setup.md#4-review-commit-and-verify)
shows the same checks with path-free summaries and explains how to read them.

## Daily use

### Check what you're about to commit

After staging your changes, run from the project root using the `guard` and
`repo` variables above:

```sh
"$guard" scan fast --staged --root "$repo" --format human
```

Zizmor checks added or changed workflows. If enabled, Gitleaks checks all
tracked regular files as they exist in the staged tree, including unchanged
files. Neither scans unstaged edits or untracked files.

### Check a commit or its history

Use the full-scan command above for all workflows and, if Gitleaks is enabled,
the tracked files at an exact commit. The worktree must be clean. Pass a full
commit ID to scan a different commit; the policy still comes from `HEAD`.

To check for secrets in history, enable Gitleaks, use a non-shallow clone,
and run from a clean checkout:

```sh
"$guard" scan full --ref "$(git -C "$repo" rev-parse --verify HEAD)" \
  --scope full-history --root "$repo" --format human
```

This checks history reachable from current `HEAD`, not every branch.
A clean current-source scan says nothing about deleted secrets in history.

In `summary-json`, verified Gitleaks current-source paths contribute to
scope counts and digests but are not published. A token-shaped filename in
those lists alone does not prevent a path-free summary. Finding paths and
other evidence retain their normal redaction checks. Path-bearing formats
still check the full envelope.

### Show application test evidence in a full audit

The [optional full advisory preset](docs/full-advisory.md) needs one
committed config field. The regular full scan then reports any matching
loopback TLS and cookie-origin regression results alongside its existing
scanner decision. The test claims are unauthenticated; missing evidence
and deployment controls remain `not-observed`. The guard does not run
those tests or probe an endpoint.

### Automate default-branch audits

On GitHub.com, use the [pinned reusable advisory workflow](docs/github-advisory.md)
with your reviewed policy and tool lock. It provisions the supported
scanners and reports the offline current-source decision for the exact
event commit. It is not a PR gate and does not run application tests.

### Use from Cursor

If the [bundled skill](.cursor/skills/security-guard/SKILL.md) is available in
your workspace, invoke it explicitly:

> /security-guard Scan my staged changes in `/absolute/path/to/repo` using
> `/absolute/path/to/security-guard`. Explain what was checked, what needs
> attention, and what couldn't be verified.

For a full scan, include the exact commit ID. The skill uses your approved
binary and explains its result; it does not install or configure tools.

## Reading a result

- **Accepted (`0`):** the scan completed with no blocking findings. If it says
  `accepted-with-waivers`, findings still exist and are listed with approved
  exceptions.
- **Needs attention (`1`):** the scan completed and found a blocking issue.
  Fix the issue and rerun the same scope.
- **Unknown (`2`):** setup, scope, tools, or execution stopped the guard from
  reaching a complete result. Resolve the diagnostic and rerun. Unknown
  never means clean.

A passing scan applies only to the configured checks and scanned scope.
Eligible findings can use separately reviewed, expiring
[waivers](docs/cli-reference.md#durable-trusted-base-waivers) for unchanged
subjects. Secret findings cannot be waived.

## Reference

- [Repository setup and troubleshooting](docs/repository-setup.md)
- [CLI reference, scope, and report formats](docs/cli-reference.md)
- [Draft design contract](DESIGN.md)
- [Published schemas](schemas/)

## Development

See [build and verification commands](docs/cli-reference.md#build-and-verify),
the [disposable-repository harness](harness/README.md), and how to
[reproduce the offline CI jobs](docs/offline-ci.md) with both locked scanners.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
