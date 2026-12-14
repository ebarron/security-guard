# Set up security-guard in your repository

The source preview is set up manually. You need a GitHub repository, a
macOS or Linux machine (`arm64` or `amd64`), and an administrator who can
provision the scanner binaries in the system cache. Building the CLI requires
Go 1.25 or newer and the dependencies in `go.sum`.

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

Use the [Zizmor-only config fixture](../examples/config.fixture.json) for
workflow checks, or the [two-scanner config fixture](../examples/config.multi-adapter.fixture.json)
to add secret scanning. The examples describe the file format; their example
identity, artifact locations, and zero digests are not usable as-is.

In the repository you want to scan:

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
4. Create `.security-guard/tools.lock.json` using the matching
   [Zizmor-only](../examples/tools.lock.fixture.json) or
   [two-scanner](../examples/tools.multi.lock.fixture.json) fixture as a guide.
   Fill in the reviewed values from the next step. If using both scanners,
   keep Zizmor first and Gitleaks second in the config and lock.

If you use the GitHub CLI, substitute your `OWNER/REPO` below. Run the Git
command from the repository being onboarded:

```sh
gh api 'repos/OWNER/REPO' --jq '{numericId: (.id | tostring), nodeId: .node_id, canonicalSlug: .full_name}'
git rev-parse --show-object-format
```

The [published schemas](../schemas/) describe the config, adapter definition,
and tool lock fields.

## 3. Lock and provision the scanners

Use the upstream releases for [Zizmor 1.32.0](https://github.com/zizmorcore/zizmor/releases/tag/v1.32.0)
and, if configured, [Gitleaks 8.30.1](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1).
For each configured scanner and team platform, review the release artifact and
record the provider, artifact URL and SHA-256, archive member, and extracted
executable SHA-256 in the lock. Hash the archive and executable separately
(`shasum -a 256` on macOS, `sha256sum` on Linux). Keep the exact version probe
from the fixture for each scanner.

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

Start with [`doctor`, `canary`, and a full scan](../README.md#4-run-the-first-meaningful-check).
`doctor` checks setup without scanning project files. If it reports
`platform-not-locked`, check the lock's `os`/`arch` entries. For
`tool-root-missing` or `tool-cache-insecure`, check provisioning and
permissions. For a tool digest or version mismatch, reconcile the installed
bytes with the reviewed lock before running any scan.
