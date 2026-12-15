"""Publish only the bounded projection of a hosted, current-source scan."""

import json
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile


LOCAL_ENV = {"PATH": "/usr/bin:/bin", "HOME": "/tmp", "LANG": "C", "LC_ALL": "C"}
GIT_ENV = {**LOCAL_ENV, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0"}
# Per-scan budget, separate from the job limit for checkout, provisioning and build.
SCAN_TIMEOUT_SECONDS = 900
CONTROLS = ("direct-https-minimum-tls-1-3", "cookie-auth-mutation-origin")
EXTERNAL = ("preproduction", "deployed", "ingressTls", "certificateRenewal", "externalFreshness")
DIAGNOSTICS = (
    "none", "not-supplied", "subject-not-verified", "input-unreadable", "input-too-large",
    "invalid-evidence", "duplicate-control", "source-mismatch", "suite-mismatch",
    "stale-evidence", "future-evidence",
)


class AuditError(RuntimeError):
    """Fixed diagnostic only; never put subprocess or supplied text here."""


def check(condition, message):
    if not condition:
        raise AuditError(message)


def exact_sha(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{40}", value) and value != "0" * 40


def scope_line(scope):
    check(type(scope["count"]) is int and 0 <= scope["count"] <= 1_000_000 and
          re.fullmatch(r"[a-f0-9]{64}", scope["digest"]), "Invalid audit scope.")
    return f"{scope['count']} entries (SHA-256 `{scope['digest']}`)"


def project(output, code, ref, opt_in):
    check(len(output) <= 69_632 and output.count(b"\n") == 1 and output.endswith(b"\n"),
          "Missing or out-of-bounds scan result.")
    document = json.loads(output)
    if opt_in:
        if code == 2 and document["kind"] == "security-guard/error":
            raise AuditError("Scan incomplete: Guard failed before resolving the advisory policy (exit 2).")
        check(document["kind"] == "security-guard/audit" and document["version"] == 1,
              "Missing full-advisory report.")
        scan = document["scan"]
    else:
        scan = document
    check((scan["kind"], scan["version"], scan["command"], scan["exitCode"]) ==
          ("security-guard/summary", 1, "scan-full", code), "Unexpected scan result.")
    if code == 2:
        if "evidence-redaction-failed" in scan["diagnostics"]:
            raise AuditError("Scan incomplete: evidence redaction failed.")
        raise AuditError("Scan incomplete: Guard reported an operational error (exit 2).")
    decision = scan["decision"]
    check(scan["authority"] == "local-advisory" and
          (code, decision) in ((0, "accepted"), (0, "accepted-with-waivers"), (1, "rejected")),
          "Unexpected advisory decision.")
    subject = scan["subject"]
    check(subject["scope"] == "full-ref" and subject["resolvedRef"] == ref and
          subject["requestedScope"] == subject["observedScope"], "Scan did not verify the full requested scope.")
    counts = scan["counts"]
    keys = ("findings", "blocking", "waived", "legacy", "errors")
    check(all(type(counts[key]) is int and 0 <= counts[key] <= 1_000_000 for key in keys) and
          counts["errors"] == 0 and bool(counts["blocking"]) == (code == 1), "Invalid finding counts.")
    lines = [
        f"- Scanner decision: `{decision}` (Guard exit `{code}`; advisory only)",
        f"- Requested and observed scope: {scope_line(subject['observedScope'])}",
        "- Counts: " + ", ".join(f"{key} `{counts[key]}`" for key in keys),
    ]
    if opt_in:
        evidence = document["controlEvidence"]
        rows = evidence["loopback"]
        diagnostic = evidence["diagnostic"]
        check(evidence["provenance"] == "unauthenticated" and diagnostic in DIAGNOSTICS and
              len(rows) == len(CONTROLS) and all(evidence[key] == "not-observed" for key in EXTERNAL),
              "Unexpected control-evidence report.")
        lines.append(f"- Loopback evidence: `{diagnostic}` (unauthenticated)")
        reported = False
        for control, row in zip(CONTROLS, rows):
            check(row["id"] == control, "Unexpected loopback control.")
            if row["status"] == "not-observed" and "reportedResult" not in row:
                status = "`not-observed`"
            else:
                check(diagnostic == "none" and row["status"] == "reported-unverified" and
                      row["reportedResult"] in ("pass", "fail") and evidence["report"]["sourceCommit"] == ref,
                      "Unexpected loopback result.")
                status = f"`reported-unverified` (reported `{row['reportedResult']}`)"
                reported = True
            lines.append(f"  - `{control}`: {status}")
        check(reported == (diagnostic == "none"), "Inconsistent loopback evidence.")
    else:
        lines.append("- Loopback evidence: `not-observed` (full advisory preset not configured)")
    lines.append("- Preproduction, deployment, ingress TLS, certificate renewal and external freshness: `not-observed`")
    return "\n".join(lines)


def copy_subject(checkout, destination):
    # A runner-owned bind mount is foreign to Git running as container root.
    # Copy without preserving ownership or following links. Keep the Git
    # objects and metadata intact so Guard still verifies the actual checkout.
    try:
        check(stat.S_ISDIR((checkout / ".git").lstat().st_mode), "Expected a standalone Git checkout.")
        snapshot = shutil.copytree(checkout, destination, symlinks=True)
        check(stat.S_ISDIR((snapshot / ".git").lstat().st_mode), "Expected a standalone Git checkout.")
        return snapshot
    except OSError:
        raise AuditError("Could not stage a private subject checkout.") from None


def scan_subject(binary, checkout, ref):
    def git(*args):
        return subprocess.check_output(
            ["/usr/bin/git", "--no-replace-objects", *args],
            cwd=checkout, env=GIT_ENV, stderr=subprocess.DEVNULL, timeout=30,
        )

    check(git("rev-parse", "--verify", "HEAD").strip() == ref.encode(), "Subject checkout does not match the event.")
    # Select the existing output format only. Guard itself validates and loads
    # all policy (including the tool lock) from the exact trusted HEAD.
    config_blob = "HEAD:.security-guard/config.json"
    size = int(git("cat-file", "-s", config_blob))
    check(0 < size <= 65_536, "Missing or out-of-bounds committed Guard config.")
    config = json.loads(git("cat-file", "blob", config_blob))
    check(isinstance(config, dict), "Invalid committed Guard config.")
    opt_in = "fullAdvisorySuiteSha256" in config
    args = [] if opt_in else ["--format", "summary-json"]
    try:
        result = subprocess.run(
            [binary, "scan", "full", "--ref", ref, *args], cwd=checkout, env=LOCAL_ENV,
            capture_output=True, timeout=SCAN_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        raise AuditError(
            f"Scan incomplete: Guard exceeded the {SCAN_TIMEOUT_SECONDS}-second scan budget."
        ) from None
    check(not result.stderr and result.returncode in (0, 1, 2), "Guard did not complete normally.")
    return project(result.stdout, result.returncode, ref, opt_in)


def run(binary, checkout, ref):
    try:
        check(exact_sha(ref), "Expected an exact GitHub subject commit.")
        with tempfile.TemporaryDirectory(prefix="guard-audit-") as directory:
            snapshot = copy_subject(checkout, Path(directory) / "subject")
            return scan_subject(binary, snapshot, ref)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        raise AuditError("Could not verify the committed config, scanner execution, or bounded report.") from None
