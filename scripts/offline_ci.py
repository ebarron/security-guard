"""Provision public locked inputs, or exercise the production CLI offline."""

import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import time
from unittest.mock import patch

from scripts import advisory_audit

SOURCE = Path("/source")
ARCHIVES = Path("/archives")
LOCK = SOURCE / "examples/onboarding.tools.lock.json"
# Reviewed onboarding lock at 53dc01da0cdb6cbee04cc91d842e627466da9542.
LOCK_SHA256 = "8eee4236d2031278dd76fb8338deae186cd06ee79b312bf6cf136e12b00f0aba"
LOCAL_ENV = advisory_audit.LOCAL_ENV
FIXTURE_GIT_ENV = {**LOCAL_ENV, "GIT_AUTHOR_DATE": "2026-01-02T03:04:05Z",
                   "GIT_COMMITTER_DATE": "2026-01-02T03:04:05Z"}
REPORT = "security-guard-control-evidence.json"
WORKFLOW = ".github/workflows/review.yml"
REFERENCE = "docs/reference.catalogue.component.txt"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def file_digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def tools():
    raw = LOCK.read_bytes()
    require(sha256(raw) == LOCK_SHA256, "review the changed tool lock before using it in CI")
    for tool in json.loads(raw)["tools"]:
        platform, = (row for row in tool["platforms"] if (row["os"], row["arch"]) == ("linux", "arm64"))
        yield tool["id"], tool["version"], platform


def archive_path(platform):
    return ARCHIVES / platform["artifactUrl"].rsplit("/", 1)[1]


def provision():
    for name, version, platform in tools():
        archive = archive_path(platform)
        if not archive.exists():
            with tempfile.TemporaryDirectory(dir=ARCHIVES) as directory:
                download = Path(directory) / "download"
                subprocess.run([
                    "curl", "--fail", "--silent", "--show-error", "--location", "--max-time", "120",
                    "--proto", "=https", "--proto-redir", "=https", "--output", download, platform["artifactUrl"],
                ], check=True)
                require(file_digest(download) == platform["artifactSha256"], f"{name} archive digest mismatch")
                download.replace(archive)
        require(file_digest(archive) == platform["artifactSha256"], f"{name} cached archive digest mismatch")
        print(f"Provisioned locked {name} {version} archive", flush=True)


def install_tools(cache):
    tested = {}
    for name, version, platform in tools():
        archive = archive_path(platform)
        require(file_digest(archive) == platform["artifactSha256"], f"{name} archive digest mismatch")
        with tarfile.open(archive, "r:gz") as package:
            members = [entry for entry in package.getmembers() if entry.name == platform["archiveMember"]]
            require(len(members) == 1 and members[0].isfile(), f"{name} must have one regular executable member")
            with package.extractfile(members[0]) as member:
                executable_bytes = member.read()
        digest = platform["executableSha256"]
        require(sha256(executable_bytes) == digest, f"{name} executable digest mismatch")
        executable = cache / platform["executablePath"]
        executable.parent.mkdir(parents=True, exist_ok=True)
        with executable.open("xb") as target:
            target.write(executable_bytes)
        executable.chmod(0o555)
        probe = platform["versionProbe"]
        result = subprocess.run([executable, *probe["argv"]], capture_output=True, env=LOCAL_ENV, timeout=15)
        require(result.returncode == 0 and result.stdout == probe["expectedStdout"].encode() and not result.stderr,
                f"{name} version probe did not match the lock")
        tested[name] = (executable, version, digest)
        print(f"Verified offline {name} {version} archive, executable and version", flush=True)
    return tested


def regressions(suite, tested):
    env = os.environ.copy()
    for name, (path, _, digest) in tested.items():
        variable = f"SECURITY_GUARD_TEST_{name.upper()}"
        env[variable], env[variable + "_SHA256"] = str(path), digest
    flags = {
        "guard-a-f": ("-run", "^Test[A-F]"),
        "guard-g-m": ("-run", "^Test[G-M]"),
        "guard-n-s": ("-run", "^Test[N-S]"),
        "guard-rest": ("-skip", "^Test[A-S]"),
    }
    if suite == "packages":
        subprocess.run(["go", "vet", "./..."], env=env, check=True)
        packages = subprocess.check_output(["go", "list", "./..."], text=True).splitlines()
        packages.remove("github.com/ebarron/security-guard/internal/guard")
        args = packages
        print("The legacy exact-image root integration remains opt-in.", flush=True)
    else:
        args = [*flags[suite], "./internal/guard"]
    subprocess.run(["go", "test", "-count=1", *args], env=env, check=True)


def git(repo, *args, env=FIXTURE_GIT_ENV):
    # Do not use global hooks, template files, or remapped Git paths.
    return subprocess.check_output(
        ["/usr/bin/git", "-C", repo, "-c", "core.hooksPath=/dev/null", "-c", "user.name=CI fixture",
         "-c", "user.email=fixture@example.invalid", *args], env=env,
    )


def compact_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def build_guard(work, expected=None):
    source_env = {**LOCAL_ENV, "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory",
                  "GIT_CONFIG_VALUE_0": str(SOURCE)}
    revision = git(SOURCE, "rev-parse", "HEAD", env=source_env).decode().strip()
    require(advisory_audit.exact_sha(revision) and (expected is None or revision == expected),
            "Guard checkout does not match the workflow commit")
    require(not git(SOURCE, "status", "--porcelain", "--untracked-files=all", env=source_env),
            "replay requires a clean Security Guard source checkout")
    binary = work / "security-guard"
    subprocess.run(["go", "build", "-buildvcs=true", "-trimpath", "-o", binary, "./cmd/security-guard"], check=True)
    metadata = subprocess.check_output(["go", "version", "-m", binary], text=True)
    require(f"\tbuild\tvcs.revision={revision}" in metadata.splitlines() and
            "\tbuild\tvcs.modified=false" in metadata.splitlines(),
            "build metadata did not bind the clean source revision")
    return binary, revision


def exact_event_fixture(work, binary, seed, ref):
    # Model the pinned checkout action's SHA-only fetch: the old depth-one
    # targeted fetch versus the full branches/tags fetch, then exact checkout.
    # In both cases the default branch has already advanced past the event.
    (seed / "later.txt").write_text("Added after the audited event.\n")
    git(seed, "add", "later.txt")
    git(seed, "commit", "-qm", "Advance default branch after event")
    newer = git(seed, "rev-parse", "HEAD").decode().strip()
    require(newer != ref and git(seed, "rev-parse", "HEAD^").decode().strip() == ref,
            "expected the default branch to advance")
    remote = seed.as_uri()
    shallow, full = work / "shallow-event", work / "exact-event"
    for clone in (shallow, full):
        clone.mkdir()
        git(clone, "init", "-q", "--template=", "--object-format=sha1")
        if clone == shallow:
            git(clone, "fetch", "-q", "--depth=1", "--no-tags", remote, ref)
        else:
            git(clone, "fetch", "-q", remote, "+refs/heads/*:refs/remotes/origin/*", "+refs/tags/*:refs/tags/*")
            require(git(clone, "rev-parse", "refs/remotes/origin/main").decode().strip() == newer,
                    "the full fetch did not see the advanced default branch")
        git(clone, "checkout", "-q", "--detach", ref)
        require(git(clone, "rev-parse", "HEAD").decode().strip() == ref and not (clone / "later.txt").exists(),
                "wrong fixture event checkout")
    graph = ("rev-list", "--parents", ref)
    require(git(shallow, *graph).split() == [ref.encode()], "fixture did not reproduce the shallow parent boundary")
    require(git(full, *graph) == git(seed, *graph) and len(git(full, *graph).splitlines()) == 4,
            "full fetch did not preserve the exact event closure")
    result = subprocess.run([binary, "scan", "full", "--ref", ref, "--format", "summary-json"],
                            cwd=shallow, capture_output=True, env=LOCAL_ENV, timeout=180)
    failed = json.loads(result.stdout)
    require(result.returncode == 2 and not result.stderr and failed["exitCode"] == 2 and
            failed["diagnostics"] == ["git-object-integrity"], "shallow event did not fail commit integrity")
    expect_failed_audit(binary, shallow, ref,
                        "Scan incomplete: Guard failed before resolving the advisory policy (exit 2).")
    git(seed, "switch", "-q", "-c", "later-fixture-cases", ref)
    print("Depth one failed commit integrity; the exact event checkout preserved both parents as main advanced.",
          flush=True)
    return full


def verify_runner_snapshot(work, revision):
    # /source is a read-only mount of the runner's checkout. Probe only Git
    # discovery there; the scanner fixtures still use disposable repositories.
    foreign = SOURCE.stat().st_uid != os.geteuid()
    if foreign:
        old = subprocess.run(["/usr/bin/git", "rev-parse", "HEAD"], cwd=SOURCE, capture_output=True,
                             env=advisory_audit.GIT_ENV, timeout=30)
        require(old.returncode == 128 and b"detected dubious ownership" in old.stderr,
                "expected Git to reject the unstaged runner-owned mount")
    snapshot = advisory_audit.copy_subject(SOURCE, work / "staged-runner-source")
    require(snapshot.stat().st_uid == os.geteuid() and (snapshot / ".git").stat().st_uid == os.geteuid() and
            git(snapshot, "rev-parse", "--verify", "HEAD", env=advisory_audit.GIT_ENV).decode().strip() == revision,
            "expected the private snapshot to preserve exact Git identity without an ownership override")
    print(f"Private snapshot preserved exact Git identity without an override (foreign runner ownership: {foreign}).",
          flush=True)


def verify_timeout_diagnostic(binary, checkout, ref):
    original_run = subprocess.run

    def time_out_only_guard(argv, *args, **kwargs):
        if argv[0] != binary:
            return original_run(argv, *args, **kwargs)
        require(kwargs["timeout"] == 900 and kwargs["capture_output"], "wrong Guard timeout contract")
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"], output=b"unpublished partial output")

    with patch.object(subprocess, "run", side_effect=time_out_only_guard):
        expect_failed_audit(binary, checkout, ref, "Scan incomplete: Guard exceeded the 900-second scan budget.")
    print("A scan timeout yields only a fixed incomplete-audit diagnostic.", flush=True)


def verify_incomplete_output(binary, checkout, ref):
    original_run = subprocess.run
    unknown = {"kind": "security-guard/summary", "version": 1, "command": "scan-full", "exitCode": 2,
               "diagnostics": ["unpublished-unknown-diagnostic"]}
    cases = (
        (compact_json(unknown) + b"\n", "Scan incomplete: Guard reported an operational error (exit 2)."),
        (b"{unpublished-malformed-output\n", "Could not verify the committed config, scanner execution, or bounded report."),
    )
    for data, diagnostic in cases:
        def fake_guard(argv, *args, **kwargs):
            if argv[0] != binary:
                return original_run(argv, *args, **kwargs)
            return subprocess.CompletedProcess(argv, 2, stdout=data, stderr=b"")

        with patch.object(subprocess, "run", side_effect=fake_guard):
            expect_failed_audit(binary, checkout, ref, diagnostic)
    print("Malformed output and unknown codes remain incomplete without publishing supplied text.", flush=True)


def replay(work, tested, hosted_revision=None):
    binary, revision = build_guard(work, hosted_revision)
    if hosted_revision:
        verify_runner_snapshot(work, revision)
    seed = work / "seed"
    seed.mkdir()
    git(seed, "init", "-q", "--template=", "--object-format=sha1", "--initial-branch=main")
    git(seed, "commit", "-qm", "Initial fixture", "--allow-empty")
    other_ref = git(seed, "rev-parse", "HEAD").decode().strip()
    subprocess.run([
        "go", "run", "./examples", "--output", seed / ".security-guard",
        "--repo", "example/ci-fixture", "--id", "123", "--node-id", "R_fixture",
        "--object-format", "sha1", "--owner", "fixture-owner",
    ], check=True)
    config_path = seed / ".security-guard/config.json"
    config = json.loads(config_path.read_bytes())
    suite_digest = sha256(b"synthetic offline CI control suite v1\n")
    config["fullAdvisorySuiteSha256"] = suite_digest
    config_path.write_bytes(compact_json(config) + b"\n")
    require(file_digest(seed / ".security-guard/tools.lock.json") == LOCK_SHA256, "starter emitted a different lock")
    # A permissions finding on an inert workflow; no credentials or untrusted input.
    (seed / WORKFLOW).parent.mkdir(parents=True)
    (seed / WORKFLOW).write_text(
        "name: Fixture\non: push\npermissions: {}\njobs:\n"
        "  fixture:\n    runs-on: ubuntu-latest\n    permissions: write-all\n    steps:\n      - run: echo fixture\n"
    )
    (seed / REFERENCE).parent.mkdir()
    (seed / REFERENCE).write_text("Harmless path-free scope fixture.\n")
    git(seed, "add", "--all")
    git(seed, "commit", "-qm", "Commit fixture and reviewed preset")
    if hosted_revision:
        git(seed, "switch", "-q", "-c", "fixture-side", other_ref)
        git(seed, "commit", "-qm", "Independent fixture parent", "--allow-empty")
        git(seed, "switch", "-q", "main")
        git(seed, "merge", "-q", "--no-ff", "-m", "Exact event merge", "fixture-side")
    ref = git(seed, "rev-parse", "HEAD").decode().strip()
    if hosted_revision:
        clone = exact_event_fixture(work, binary, seed, ref)
        verify_timeout_diagnostic(binary, clone, ref)
    else:
        clone = work / "clone"
        git(work, "clone", "-q", "--no-local", "--no-tags", seed, clone)
    require(git(clone, "rev-parse", "HEAD").decode().strip() == ref, "wrong fixture checkout")

    paths = git(clone, "ls-tree", "-r", "--name-only", "-z", ref).decode().split("\0")[:-1]
    require(len(paths) == 8 and WORKFLOW in paths and REFERENCE in paths, "fixture scope changed")
    scope_rows = sorted(["gitleaks\0current-source\0" + path for path in paths] + ["zizmor\0current-source\0" + WORKFLOW])
    scope = {"count": len(scope_rows), "digest": sha256(compact_json(scope_rows))}
    print(f"Guard source {revision}; fixture {ref}; scope SHA-256 {scope['digest']}", flush=True)
    report = json.loads((SOURCE / "examples/control-evidence.fixture.json").read_bytes())
    report.update(sourceCommit=ref, suiteSha256=suite_digest,
                  completedAt=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    report_file = clone / ".git" / REPORT
    controls_base = dict.fromkeys(("preproduction", "deployed", "ingressTls", "certificateRenewal",
                                  "externalFreshness"), "not-observed")
    stable = None
    cases = (
        ("absent", None, "not-supplied"),
        ("matching", report, "none"),
        ("wrong ref", {**report, "sourceCommit": other_ref}, "source-mismatch"),
        ("wrong suite", {**report, "suiteSha256": "0" * 64}, "suite-mismatch"),
    )
    if hosted_revision:
        cases += (("malformed", {**report, "unexpected": "harmless-canary-not-for-publication"},
                   "invalid-evidence"),)
    for case, supplied, diagnostic in cases:
        if supplied:
            report_file.write_bytes(compact_json(supplied))
        require(not git(clone, "status", "--porcelain", "--untracked-files=all"), "fixture checkout is dirty")
        result = subprocess.run([binary, "scan", "full", "--ref", ref], cwd=clone,
                                capture_output=True, env=LOCAL_ENV, timeout=180)
        require(result.returncode == 1 and not result.stderr, f"{case}: scan should be blocked (exit {result.returncode})")
        require(result.stdout.count(b"\n") == 1 and len(result.stdout) <= 69_632 and
                not any(path in result.stdout for path in (os.fsencode(work), WORKFLOW.encode(), REFERENCE.encode())),
                f"{case}: audit output was not bounded and path-free")
        audit = json.loads(result.stdout)
        require(set(audit) == {"kind", "version", "scan", "controlEvidence"} and
                audit["kind"] == "security-guard/audit" and audit["version"] == 1, f"{case}: bad audit envelope")
        scan = audit["scan"]
        require((scan["kind"], scan["version"], scan["command"], scan["authority"], scan["decision"], scan["exitCode"])
                == ("security-guard/summary", 1, "scan-full", "local-advisory", "rejected", 1),
                f"{case}: bad advisory decision")
        require(scan["counts"] == {"blocking": 1, "errors": 0, "findings": 1, "legacy": 0, "waived": 0} and
                not scan["diagnostics"] and len(scan["findings"]) == 1 and
                scan["findings"][0]["ruleId"] == "excessive-permissions",
                f"{case}: expected only the deliberate workflow finding")
        require(all(re.fullmatch(r"[a-f0-9]{64}", scan[key]) for key in ("runDigest", "evidenceDigest")),
                f"{case}: missing canonical scan digests")
        subject = scan["subject"]
        require(subject["resolvedRef"] == ref and subject["scope"] == "full-ref" and
                subject["requestedScope"] == subject["observedScope"] == scope, f"{case}: incomplete subject scope")
        identity = scan["identity"]
        require(identity["guard"]["executableSha256"] == file_digest(binary) and
                {tool["id"] for tool in identity["tools"]} == {"git", *tested}, f"{case}: wrong tool identity")
        for tool in identity["tools"]:
            if tool["id"] != "git":
                _, version, digest = tested[tool["id"]]
                require((tool["version"], tool["executableSha256"], tool["trustSource"]) ==
                        (version, digest, "trusted-offline-lock"), f"{case}: scanner identity did not match the lock")
        expected = {**controls_base, "provenance": "unauthenticated", "diagnostic": diagnostic, "loopback": []}
        for control in report["controls"]:
            row = {"id": control["id"], "status": "not-observed"}
            if case == "matching":
                row.update(status="reported-unverified", reportedResult=control["result"])
            expected["loopback"].append(row)
        if case == "matching":
            expected["report"] = {key: report[key] for key in ("sourceCommit", "suiteSha256", "completedAt")}
        require(audit["controlEvidence"] == expected, f"{case}: wrong control status or provenance")
        projection = {key: value for key, value in scan.items() if key not in ("runDigest", "evidenceDigest")}
        require(stable is None or stable == projection, f"{case}: evidence changed the scanner summary")
        stable = projection
        print(f"{case}: exit 1; one expected finding; {scope['count']} scope entries; evidence {diagnostic}", flush=True)
        if hosted_revision:
            hosted_report = advisory_audit.run(binary, clone, ref)
            require(f"`{diagnostic}`" in hosted_report and "`rejected` (Guard exit `1`; advisory only)" in hosted_report
                    and f"{scope['count']} entries (SHA-256 `{scope['digest']}`)" in hosted_report
                    and "ingress TLS, certificate renewal and external freshness: `not-observed`" in hosted_report
                    and not any(value in hosted_report for value in (str(work), REFERENCE, WORKFLOW,
                                                                     "harmless-canary-not-for-publication")),
                    f"{case}: wrong hosted audit status, scope or redaction")
            for value in ("pass", "fail"):
                require((f"`reported-unverified` (reported `{value}`)" in hosted_report) == (case == "matching"),
                        f"{case}: wrong hosted loopback status")
            print(f"{case}: hosted workflow keeps findings advisory and projects only bounded fields", flush=True)
    if hosted_revision:
        # Ref mismatch must not scan HEAD as a fallback.
        expect_failed_audit(binary, clone, other_ref, "Subject checkout does not match the event.")
        linked = work / "linked-git-dir"
        linked.mkdir()
        (linked / ".git").symlink_to(clone / ".git", target_is_directory=True)
        expect_failed_audit(binary, linked, ref, "Expected a standalone Git checkout.")

        # A plain reviewed profile still uses the path-free scanner-only summary.
        config.pop("fullAdvisorySuiteSha256")
        config_path.write_bytes(compact_json(config) + b"\n")
        (seed / WORKFLOW).write_text(
            "name: Fixture\non: push\npermissions: {}\njobs:\n"
            "  fixture:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo fixture\n"
        )
        git(seed, "commit", "-qam", "Remove intentional finding and use scanner-only format")
        clone = work / "plain"
        git(work, "clone", "-q", "--no-local", "--no-tags", seed, clone)
        plain_ref = git(clone, "rev-parse", "HEAD").decode().strip()
        plain_report = advisory_audit.run(binary, clone, plain_ref)
        require("`accepted` (Guard exit `0`; advisory only)" in plain_report and
                "full advisory preset not configured" in plain_report and
                f"{scope['count']} entries (SHA-256 `{scope['digest']}`)" in plain_report,
                "unconfigured fixture should have a bounded, clean scanner-only decision")
        verify_incomplete_output(binary, clone, plain_ref)

        # Snapshotting must not discard local Git config that Guard rejects.
        git(clone, "config", "--local", "core.hooksPath", "/dev/null")
        expect_failed_audit(binary, clone, plain_ref, "Scan incomplete: Guard reported an operational error (exit 2).")

        # A trusted but unsupported scanner digest is a workflow error, never clean.
        lock_path = seed / ".security-guard/tools.lock.json"
        lock = json.loads(lock_path.read_bytes())
        linux_arm64 = next(row for row in lock["tools"][0]["platforms"]
                           if (row["os"], row["arch"]) == ("linux", "arm64"))
        linux_arm64["executableSha256"] = "1" * 64
        lock_path.write_bytes(compact_json(lock) + b"\n")
        git(seed, "commit", "-qam", "Declare an unsupported fixture tool digest")
        unsupported = work / "unsupported"
        git(work, "clone", "-q", "--no-local", "--no-tags", seed, unsupported)
        expect_failed_audit(binary, unsupported, git(unsupported, "rev-parse", "HEAD").decode().strip(),
                            "Scan incomplete: Guard reported an operational error (exit 2).")

        config["fullAdvisorySuiteSha256"] = "invalid-suite-digest"
        config_path.write_bytes(compact_json(config) + b"\n")
        lock_path.write_bytes(LOCK.read_bytes())
        git(seed, "commit", "-qam", "Declare malformed advisory policy")
        invalid = work / "invalid"
        git(work, "clone", "-q", "--no-local", "--no-tags", seed, invalid)
        expect_failed_audit(binary, invalid, git(invalid, "rev-parse", "HEAD").decode().strip(),
                            "Scan incomplete: Guard failed before resolving the advisory policy (exit 2).")
        print("Hosted workflow verified scanner-only output and fail-closed checkout, tool and policy errors.", flush=True)


def expect_failed_audit(binary, checkout, ref, expected):
    try:
        advisory_audit.run(binary, checkout, ref)
    except advisory_audit.AuditError as error:
        require(str(error) == expected, "workflow did not preserve the expected incomplete-audit diagnostic")
        return
    raise RuntimeError("an invalid workflow audit resolved a scanner decision")


def main(suite, *args):
    if suite == "provision":
        provision()
        return
    with tempfile.TemporaryDirectory(prefix="guard-ci-") as directory:
        work = Path(directory)
        if suite in ("full-advisory", "advisory-fixture"):
            replay(work, install_tools(Path("/opt/security-guard/tools")), *args)
        elif suite == "consumer-audit":
            subject, source = args
            print(f"## Security Guard advisory audit\n\n- Subject: `{subject}`\n- Guard workflow/source: `{source}`",
                  flush=True)
            try:
                install_tools(Path("/opt/security-guard/tools"))
                binary, _ = build_guard(work, source)
                started = time.monotonic()
                try:
                    print(advisory_audit.run(binary, Path("/subject"), subject))
                finally:
                    print(f"- Audit elapsed: {int(time.monotonic() - started)} seconds")
            except advisory_audit.AuditError as error:
                print(f"- No completed audit: {error}")
                sys.exit(2)
        else:
            regressions(suite, install_tools(work / "tools"))


if __name__ == "__main__":
    main(*sys.argv[1:])
