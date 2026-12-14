# Set up security-guard in your repository

You need a GitHub repository, a macOS or Linux machine (`arm64` or `amd64`),
and an administrator who can provision the scanner binaries in the system
cache. Building the CLI and running the source-only starter require Go 1.25
or newer and the dependencies in `go.sum`.

## 1. Build the CLI

Check out a reviewed full commit ID of security-guard in a trusted directory
outside the repository you want to scan. There is no published binary release.
Make the `go.sum` dependencies available in Go's module cache first. If your
environment permits fetching build dependencies, run
`GOWORK=off GOTOOLCHAIN=local go mod download` from the reviewed checkout
before switching to the offline build below. The built CLI never fetches
scanners or policy.

From the security-guard source root:

```sh
export GOWORK=off GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOENV=off
export GOPRIVATE= GONOPROXY= GONOSUMDB= GOINSECURE= GOFLAGS=

mkdir -p "$HOME/.local/bin"
CGO_ENABLED=0 go build -trimpath -buildvcs=false \
  -ldflags='-s -w -buildid=' -o "$HOME/.local/bin/security-guard" ./cmd/security-guard
```

Use another trusted destination if that path is inside the repo you intend
to scan. The CLI uses the platform `/usr/bin/git` by default; to use a
different approved Git executable, see the [Git options](cli-reference.md#git-and-worktree-requirements).

## 2. Prepare repository policy

The source-only starter prepares a two-scanner profile: Zizmor for GitHub
Actions and Gitleaks for tracked source. It uses the stock default rules,
no waivers or historical exceptions, and the [pinned starter tool lock](../examples/onboarding.tools.lock.json).
It writes only the six policy files into a **new** directory; it cannot
replace existing policy, inspect the target repository, stage a change,
install tools, or make the files trusted.

Collect the repository identity from GitHub (`OWNER/REPO` is a placeholder)
and get the object format from the target checkout:

```sh
repo="$(cd /path/to/your/checkout && pwd -P)"
gh api 'repos/OWNER/REPO' --jq '{numericId: (.id | tostring), nodeId: .node_id, canonicalSlug: .full_name}'
git -C "$repo" rev-parse --show-object-format
```

In the reviewed security-guard source checkout, use the same offline Go
environment as for the build. Substitute the returned values and a reviewed
lowercase Gitleaks policy owner identifier:

```sh
go run ./examples --output "$repo/.security-guard" \
  --repo 'OWNER/REPO' --id 'NUMERIC_ID' --node-id 'NODE_ID' \
  --object-format sha1 --owner 'repo-security-owner'
```

Review the two required checks, the built-in size and execution limits, and
the tool lock. The identity is a local policy declaration, not provider proof.
The starter binds both Gitleaks policy files by digest and validates the
generated schemas offline. If you edit those bound files, update their
digests and review the changes; the stock build does not accept suppression
rules. An existing `.security-guard` directory requires manual review.

### Manual profile

For Zizmor only, or an already configured repository, use the
[Zizmor-only config fixture](../examples/config.fixture.json) or
[two-scanner config fixture](../examples/config.multi-adapter.fixture.json)
as a guide. The fixture identity, artifact locations, and zero digests are
not usable as-is.

In the target repository:

1. Copy your chosen config to `.security-guard/config.json`. Set
   `repository.numericId`, `nodeId`, `canonicalSlug`, and `objectFormat` to
   your repository's values. Start with empty `waiverFiles` and
   `waiverPolicy.authorizedApprovers` lists. Review the configured limits
   against your repository size.
2. Copy the [Zizmor definition](../examples/zizmor.adapter.fixture.json) to
   `.security-guard/zizmor.adapter.json`.
3. If enabling Gitleaks, copy its [definition](../examples/gitleaks.adapter.fixture.json)
   to `.security-guard/gitleaks.adapter.json`. Copy the
   [default-rules TOML](../examples/gitleaks.config.fixture.toml) and
   [empty exceptions file](../examples/gitleaks-history.fixture.json) to
   `.security-guard/gitleaks.toml` and `.security-guard/gitleaks-history.json`.
   Update both `policyFiles` paths and SHA-256 values in the definition
   to match the actual files, and replace the fixture `authorizedOwners` entry
   with the reviewed owner for your repo. Leave the exceptions list empty.
4. Start from the [pinned starter tool lock](../examples/onboarding.tools.lock.json).
   Keep only configured scanners, in the same order as in the config
   (Zizmor then Gitleaks). Review each platform entry your team will use.

The [published schemas](../schemas/) describe the config, adapter definition,
and tool lock fields.

## 3. Lock and provision the scanners

Use the upstream releases for [Zizmor 1.32.0](https://github.com/zizmorcore/zizmor/releases/tag/v1.32.0)
and, if configured, [Gitleaks 8.30.1](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1).
The starter lock identifies the upstream artifacts, archive and extracted
executable SHA-256s, and exact version probes for macOS and Linux on ARM64
and AMD64. Provision each scanner explicitly as an administrator. For the
platform entry in your reviewed lock, retrieve `artifactUrl`, verify its
`artifactSha256`, then extract only `archiveMember` into a fresh temporary
directory (for example, `tar -xOzf "$archive" "$member" > "$scratch/$member"`).
Verify the extracted bytes against `executableSha256` before installation.
Use `shasum -a 256` on macOS or `sha256sum` on Linux. A missing or mismatched
digest is a provisioning failure, not a reason to run unverified binaries.

Have an administrator install the verified executable at its lock entry's
`executablePath`, relative to the system cache:

- macOS: `/Library/Application Support/security-guard/tools`
- Linux: `/opt/security-guard/tools`

For example, the Zizmor lock path `zizmor/1.32.0/darwin-arm64/zizmor`
goes under the macOS cache above. The cache root, scanner directories, and
executables must be root-owned and not writable by group or others. Scanner
paths inside the cache must not be symlinks. `PATH`, Homebrew, and a
repository-local binary are not substitutes for the locked cache entry.

## 4. Review, commit, and verify

Review the initial policy commit with the repository owners. Check out the
reviewed commit so the config, lock, definitions, and any referenced files are
present in your local `HEAD`. Staging the policy files is not enough:
security-guard uses committed `HEAD` policy, not proposed edits.

From a clean checkout of that reviewed commit, use the same trusted CLI and
the provisioned cache. Run this from the target repository root:

```sh
guard="$HOME/.local/bin/security-guard"
repo="$(pwd -P)"
ref="$(git -C "$repo" rev-parse --verify HEAD)" &&
  "$guard" doctor --root "$repo" --format summary-json &&
  "$guard" canary --root "$repo" --format summary-json &&
  "$guard" scan full --root "$repo" --ref "$ref" --format summary-json
```

This sequence stops on the first nonzero exit and prints one
[path-free summary](cli-reference.md#redacted-local-summaries) per invocation.
`doctor` verifies setup and `canary` checks fixtures, not the target. In the
full-scan summary, check the exact ref, requested and observed scope, findings,
diagnostics, and `exitCode`: `0` is accepted for the observed scope, `1`
means blocking findings, and `2` means no complete decision. This example
does not check history, authenticate provider controls, or enable enforcement.
Keep output outside the checkout if saving it, so it remains clean.

For development, `go test ./examples` checks repeatable profile generation,
non-overwrite and cleanup behavior, and policy loading from a fresh clone.
Those tests do not need an installed scanner cache.

If `doctor` reports
`platform-not-locked`, check the lock's `os`/`arch` entries. For
`tool-root-missing` or `tool-cache-insecure`, check provisioning and
permissions. For a tool digest or version mismatch, reconcile the installed
bytes with the reviewed lock before running any scan.
