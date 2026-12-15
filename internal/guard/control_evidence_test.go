package guard

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ebarron/security-guard/schemas"
)

const tlsClaim = `{"id":"direct-https-minimum-tls-1-3","result":"pass"}`
const originClaim = `{"id":"cookie-auth-mutation-origin","result":"fail"}`

func controlFixture(ref, suite string, when time.Time, records string) string {
	return fmt.Sprintf(`{"kind":"security-guard/control-evidence","version":1,"sourceCommit":%q,"suiteSha256":%q,"completedAt":%q,"scope":"loopback","controls":[%s]}`,
		ref, suite, when.Format(time.RFC3339), records)
}

func TestControlEvidenceRejectsUnboundMalformedAndStaleReports(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	ref := strings.Repeat("a", 64)
	suite := SHA256([]byte("fixture-suite"))
	valid := controlFixture(ref, suite, now, tlsClaim+","+originClaim)
	edit := func(old, new string) string { return strings.Replace(valid, old, new, 1) }
	for _, tt := range []struct{ name, input, diagnostic string }{
		{"empty", "", "not-supplied"},
		{"too large", strings.Repeat(" ", controlEvidenceMaxBytes+1), "input-too-large"},
		{"wrong source", edit(ref, strings.Repeat("b", 64)), "source-mismatch"},
		{"wrong suite", edit(suite, SHA256([]byte("another suite"))), "suite-mismatch"},
		{"future", controlFixture(ref, suite, now.Add(time.Second), tlsClaim), "future-evidence"},
		{"stale", controlFixture(ref, suite, now.Add(-controlEvidenceMaxAge-time.Second), tlsClaim), "stale-evidence"},
		{"unknown version", edit(`"version":1`, `"version":2`), "invalid-evidence"},
		{"wrong kind", edit(`"security-guard/control-evidence"`, `"unknown"`), "invalid-evidence"},
		{"unknown scope", edit(`"loopback"`, `"preproduction"`), "invalid-evidence"},
		{"deployed", edit(`"loopback"`, `"deployed"`), "invalid-evidence"},
		{"unknown control", edit(schemas.ControlCookieOrigin, "ingress-certificate-renewal"), "invalid-evidence"},
		{"unknown result", edit(`"fail"`, `"skipped"`), "invalid-evidence"},
		{"missing result", edit(`,"result":"fail"`, ""), "invalid-evidence"},
		{"missing suite", edit(`"suiteSha256":"`+suite+`",`, ""), "invalid-evidence"},
		{"noncanonical time", edit(`T00:00:00Z`, `T00:00:00+00:00`), "invalid-evidence"},
		{"extra field", edit(`"scope":`, `"logPath":"/private/example.log","scope":`), "invalid-evidence"},
		{"forged provenance", edit(`"scope":`, `"provenance":"authenticated","scope":`), "invalid-evidence"},
		{"duplicate key", edit(`"version":1`, `"version":1,"version":1`), "invalid-evidence"},
		{"identical duplicate", edit(originClaim, tlsClaim), "invalid-evidence"},
		{"conflicting duplicate", edit(schemas.ControlCookieOrigin, schemas.ControlDirectHTTPSTLS13), "duplicate-control"},
		{"trailing data", valid + `{}`, "invalid-evidence"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := projectControlEvidence(strings.NewReader(tt.input), ref, suite, now)
			if got != unavailableControls(tt.diagnostic) {
				t.Fatalf("invalid input was partially retained: %+v", got)
			}
		})
	}
	if got := projectControlEvidence(strings.NewReader(valid), ref, suite, now); got.Diagnostic != "none" ||
		got.Report == nil || got.Report.SourceCommit != ref || got.Report.SuiteSHA256 != suite ||
		got.Loopback[0].ReportedResult != "pass" || got.Loopback[1].ReportedResult != "fail" {
		t.Fatalf("matching input did not project both records: %+v", got)
	}
	one := controlFixture(ref, suite, now.Add(-controlEvidenceMaxAge), originClaim)
	got := projectControlEvidence(strings.NewReader(one), ref, suite, now)
	if got.Diagnostic != "none" || got.Loopback[0].Status != notObserved ||
		got.Loopback[1].Status != "reported-unverified" || got.Loopback[1].ReportedResult != "fail" {
		t.Fatalf("missing control did not remain unobserved: %+v", got)
	}
}

func TestControlEvidenceFileRefusesSymlinkAndNonregularPaths(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, controlEvidenceFile)
	target := filepath.Join(t.TempDir(), "evidence.json")
	now := time.Now().UTC().Truncate(time.Second)
	ref, suite := strings.Repeat("a", 40), SHA256([]byte("fixture-suite"))
	writeFile(t, target, controlFixture(ref, suite, now, tlsClaim))
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if got := readControlEvidence(root, ref, suite, now); got != unavailableControls("input-unreadable") {
		t.Fatal("followed a symlink")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readControlEvidence(root, ref, suite, now); got != unavailableControls("input-unreadable") {
		t.Fatal("read from a non-regular file")
	}
}

func TestFullAdvisoryAuditUsesTrustedOptInAndPreservesScannerDecision(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	installFixtureCLI(t, fixture)
	now := fixture.Runtime.Config.Now()
	suite := SHA256([]byte("fixture-suite"))
	head := func() string { return strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD")) }
	commit := func(message string) {
		runGit(t, fixture.Root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", message)
	}
	scan := func(ref string, args ...string) ([]byte, int) {
		t.Helper()
		var output bytes.Buffer
		exit := RunCLI(append([]string{"scan", "full", "--root", fixture.Root, "--ref", ref}, args...), &output, false)
		if output.Len() == 0 || bytes.Contains(output.Bytes(), []byte(fixture.Root)) ||
			bytes.Contains(output.Bytes(), []byte("private-fixture-marker")) {
			t.Fatal("empty report or unredacted input")
		}
		return output.Bytes(), exit
	}

	original := head()
	evidenceFile := filepath.Join(fixture.Root, ".git", controlEvidenceFile)
	before, beforeExit := scan(original)
	writeFile(t, evidenceFile, controlFixture(original, suite, now, tlsClaim))
	after, afterExit := scan(original)
	if beforeExit != 0 || afterExit != beforeExit || !bytes.Equal(before, after) ||
		bytes.Contains(after, []byte("controlEvidence")) {
		t.Fatal("a file without trusted opt-in changed the existing scan summary")
	}
	fixture.Config.FullAdvisorySuiteSHA256 = suite
	writeJSONFile(t, filepath.Join(fixture.Root, ConfigPath), fixture.Config)
	runGit(t, fixture.Root, "add", "--", ConfigPath)
	commit("enable full advisory")
	opted := head()

	// Policy from the audited candidate cannot enable a report by itself.
	runGit(t, fixture.Root, "checkout", "--detach", original)
	writeFile(t, evidenceFile, controlFixture(opted, suite, now, tlsClaim))
	candidateOnly, candidateExit := scan(opted)
	if candidateExit != 1 || !bytes.Contains(candidateOnly, []byte(`"kind":"security-guard/run"`)) ||
		bytes.Contains(candidateOnly, []byte("controlEvidence")) ||
		!bytes.Contains(candidateOnly, []byte("policy-self-modification")) {
		t.Fatal("candidate policy changed report mode or scan decision")
	}
	runGit(t, fixture.Root, "checkout", "--detach", opted)

	readAudit := func(ref string, wantExit int, args ...string) (*auditReport, *Summary) {
		t.Helper()
		raw, gotExit := scan(ref, args...)
		report, err := DecodeSchemaStrict[auditReport]("audit", raw)
		if err != nil || gotExit != wantExit {
			t.Fatalf("audit exit=%d, wanted %d: %v", gotExit, wantExit, err)
		}
		nested, err := DecodeSchemaStrict[Summary]("summary", report.Scan)
		if err != nil || nested.ExitCode != gotExit || validateSummary(&nested) != nil {
			t.Fatal("invalid nested scan summary")
		}
		p := report.ControlEvidence
		if p.Provenance != "unauthenticated" || p.Preproduction != notObserved ||
			p.Deployed != notObserved || p.IngressTLS != notObserved ||
			p.CertificateRenewal != notObserved || p.ExternalFreshness != notObserved {
			t.Fatal("received an authenticated or deployed claim")
		}
		return &report, &nested
	}

	if err := os.Remove(evidenceFile); err != nil {
		t.Fatal(err)
	}
	absent, _ := readAudit(opted, 0)
	if absent.ControlEvidence != unavailableControls("not-supplied") {
		t.Fatal("missing evidence was not reported")
	}
	matching := controlFixture(opted, suite, now, tlsClaim+","+originClaim)
	writeFile(t, evidenceFile, matching)
	matched, _ := readAudit(opted, 0)
	if !bytes.Equal(absent.Scan, matched.Scan) || matched.ControlEvidence.Report == nil ||
		matched.ControlEvidence.Loopback[0].ReportedResult != "pass" ||
		matched.ControlEvidence.Loopback[1].ReportedResult != "fail" {
		t.Fatal("reported regression failure altered scanner evidence or was not surfaced")
	}
	writeFile(t, evidenceFile, controlFixture(original, suite, now, tlsClaim))
	blocked, blockedScan := readAudit(original, 1)
	if blocked.ControlEvidence.Loopback[0].ReportedResult != "pass" ||
		blockedScan.Counts.Blocking == 0 || blockedScan.Decision != "rejected" {
		t.Fatal("a reported pass hid a blocking scanner finding")
	}
	for _, tt := range []struct{ input, diagnostic string }{
		{`{"path":"/private/private-fixture-marker"}`, "invalid-evidence"},
		{controlFixture(original, suite, now, tlsClaim), "source-mismatch"},
		{controlFixture(opted, SHA256([]byte("another suite")), now, tlsClaim), "suite-mismatch"},
	} {
		writeFile(t, evidenceFile, tt.input)
		unavailable, _ := readAudit(opted, 0)
		if unavailable.ControlEvidence != unavailableControls(tt.diagnostic) || !bytes.Equal(absent.Scan, unavailable.Scan) {
			t.Fatal("bad evidence was counted or changed the scanner summary")
		}
	}
	for format, kind := range map[string]string{"json": "run", "summary-json": "summary"} {
		raw, exit := scan(opted, "--format", format)
		if exit != 0 || !bytes.Contains(raw, []byte(`"kind":"security-guard/`+kind+`"`)) ||
			bytes.Contains(raw, []byte("controlEvidence")) {
			t.Fatalf("explicit %s scan output changed", format)
		}
		if format == "summary-json" && !bytes.Equal(bytes.TrimSpace(raw), matched.Scan) {
			t.Fatal("nested scan summary differs from the scanner-only result")
		}
	}

	// A diagnostic from a missing locked tool still takes precedence.
	writeFile(t, evidenceFile, matching)
	if err := os.Remove(fixture.ToolPath); err != nil {
		t.Fatal(err)
	}
	unresolved, nested := readAudit(opted, 2)
	if unresolved.ControlEvidence != unavailableControls("subject-not-verified") ||
		!containsString(nested.Diagnostics, "tool-missing") {
		t.Fatal("scan error was obscured by supplied control evidence")
	}
}

func TestFullAdvisoryAuditKeepsVerifiedScopeAndRejectsSensitiveFindings(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	enableGitleaks(t, fixture, defaultTestLimits())
	installFixtureCLI(t, fixture)
	const collision = "docs/reference.catalogue.component.txt"
	const unredacted = "docs/gitleaks-unredacted-fixture.txt"
	if !secretLikeString(collision) {
		t.Fatal("harmless filename no longer exercises redaction")
	}
	suite := SHA256([]byte("fixture-suite"))
	fixture.Config.FullAdvisorySuiteSHA256 = suite
	writeJSONFile(t, filepath.Join(fixture.Root, ConfigPath), fixture.Config)
	writeFile(t, filepath.Join(fixture.Root, collision), "ordinary reference information\n")
	commit := func() string {
		runGit(t, fixture.Root, "add", "--all")
		runGit(t, fixture.Root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
			"commit", "-qm", "record fixture source")
		return strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD"))
	}
	head := commit()
	scan := func(ref string, want int, args ...string) []byte {
		t.Helper()
		var output bytes.Buffer
		status := RunCLI(append([]string{"scan", "full", "--root", fixture.Root, "--ref", ref}, args...), &output, false)
		if status != want {
			t.Fatalf("scan exit=%d, wanted %d", status, want)
		}
		for _, private := range []string{fixture.Root, collision, unredacted, "SECURITY_GUARD_LEAK_CANARY"} {
			if bytes.Contains(output.Bytes(), []byte(private)) {
				t.Fatal("scan leaked a path or unredacted canary")
			}
		}
		return output.Bytes()
	}
	withEvidence := func(ref string) {
		t.Helper()
		writeFile(t, filepath.Join(fixture.Root, ".git", controlEvidenceFile),
			controlFixture(ref, suite, fixture.Runtime.Config.Now(), tlsClaim+","+originClaim))
	}
	withEvidence(head)
	report, err := DecodeSchemaStrict[auditReport]("audit", scan(head, 0))
	if err != nil || report.ControlEvidence.Diagnostic != "none" ||
		report.ControlEvidence.Loopback[0].Status != "reported-unverified" ||
		report.ControlEvidence.Loopback[1].Status != "reported-unverified" {
		t.Fatal("complete audit did not project matching unverified claims")
	}
	summary, err := DecodeSchemaStrict[Summary]("summary", report.Scan)
	if err != nil || validateSummary(&summary) != nil || summary.Decision != "accepted" {
		t.Fatal("invalid scanner summary")
	}
	var paths []string
	for _, path := range strings.Split(strings.TrimSpace(runGit(t, fixture.Root, "ls-tree", "-r", "--name-only", head)), "\n") {
		paths = append(paths, "gitleaks\x00current-source\x00"+path)
		if strings.HasPrefix(path, ".github/workflows/") && (strings.HasSuffix(path, ".yml") || strings.HasSuffix(path, ".yaml")) {
			paths = append(paths, "zizmor\x00current-source\x00"+path)
		}
	}
	expected, err := boundedSummaryScope(paths)
	if err != nil || summary.Subject.RequestedScope != expected || summary.Subject.ObservedScope != expected {
		t.Fatal("audit did not bind every entry in the locked scanner scope")
	}
	if explicit := scan(head, 0, "--format", "summary-json"); !bytes.Equal(bytes.TrimSpace(explicit), report.Scan) {
		t.Fatal("audit summary differs from the explicit path-free result")
	}
	if raw := scan(head, 2, "--format", "json"); !bytes.Contains(raw, []byte("evidence-redaction-failed")) {
		t.Fatal("the path-bearing format stopped failing closed")
	}

	for _, tc := range []struct{ file, content, diagnostic string }{
		{collision, "HARMLESS_SECURITY_CANARY_REJECT\n", "evidence-redaction-failed"},
		{unredacted, "ordinary reference information\n", "gitleaks-redaction-failed"},
	} {
		runGit(t, fixture.Root, "checkout", "--detach", head)
		writeFile(t, filepath.Join(fixture.Root, tc.file), tc.content)
		ref := commit()
		withEvidence(ref)
		denied, err := DecodeSchemaStrict[auditReport]("audit", scan(ref, 2))
		if err != nil || denied.ControlEvidence != unavailableControls("subject-not-verified") {
			t.Fatal("a scanner failure allowed control evidence to be projected")
		}
		summary, err := DecodeSchemaStrict[Summary]("summary", denied.Scan)
		if err != nil || summary.ExitCode != 2 || !containsString(summary.Diagnostics, tc.diagnostic) {
			t.Fatalf("scanner failure lost the expected fixed diagnostic %s", tc.diagnostic)
		}
	}
}
