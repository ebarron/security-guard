package guard

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/ebarron/security-guard/schemas"
)

func TestSummaryJSONCommandsExitAgreementAndDeterminism(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	installFixtureCLI(t, fixture)

	doctorFirst, doctorExit := runSummaryCLI(
		t, "doctor", "--root", fixture.Root, "--format", "summary-json",
	)
	doctorSecond, secondExit := runSummaryCLI(
		t, "doctor", "--root", fixture.Root, "--format", "summary-json",
	)
	assertSummaryResult(t, doctorFirst, doctorExit, "doctor", "accepted")
	assertSummaryResult(t, doctorSecond, secondExit, "doctor", "accepted")
	if !bytes.Equal(doctorFirst.raw, doctorSecond.raw) {
		t.Fatal("doctor summary was not byte deterministic")
	}
	if doctorFirst.value.Subject.RequestedScope.Count == 0 ||
		doctorFirst.value.Subject.RequestedScope != doctorFirst.value.Subject.ObservedScope {
		t.Fatal("doctor summary did not bind verified policy paths")
	}

	canary, canaryExit := runSummaryCLI(
		t, "canary", "--root", fixture.Root, "--format", "summary-json",
	)
	assertSummaryResult(t, canary, canaryExit, "canary", "accepted")
	if canary.value.Passed == nil || !*canary.value.Passed ||
		canary.value.CandidateScanned == nil || *canary.value.CandidateScanned ||
		len(canary.value.Cases) != 3 ||
		canary.value.Cases[0].ID != "clean" ||
		canary.value.Cases[1].ID != "known-bad" ||
		canary.value.Cases[2].ID != "failure" ||
		canary.value.Cases[2].ErrorCode == nil ||
		*canary.value.Cases[2].ErrorCode != "process-spawn-failed" {
		t.Fatalf("canary summary contract: %#v", canary.value)
	}

	head := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD"))
	full, fullExit := runSummaryCLI(
		t, "scan", "full", "--ref", head,
		"--root", fixture.Root, "--format", "summary-json",
	)
	assertSummaryResult(t, full, fullExit, "scan-full", "accepted")
	if full.value.Subject.ResolvedRef == nil ||
		*full.value.Subject.ResolvedRef != head ||
		full.value.Subject.Scope != "full-ref" {
		t.Fatalf("full subject identity: %#v", full.value.Subject)
	}

	stageWorkflow(t, fixture, ".github/workflows/summary-clean.yml", cleanWorkflow)
	fastFirst, fastExit := runSummaryCLI(
		t, "scan", "fast", "--staged",
		"--root", fixture.Root, "--format", "summary-json",
	)
	fastSecond, secondFastExit := runSummaryCLI(
		t, "scan", "fast", "--staged",
		"--root", fixture.Root, "--format", "summary-json",
	)
	assertSummaryResult(t, fastFirst, fastExit, "scan-fast", "accepted")
	assertSummaryResult(t, fastSecond, secondFastExit, "scan-fast", "accepted")
	if !bytes.Equal(fastFirst.raw, fastSecond.raw) {
		t.Fatal("scan-fast summary was not byte deterministic")
	}

	stageWorkflow(t, fixture, ".github/workflows/summary-bad.yml", badWorkflow)
	rejected, rejectedExit := runSummaryCLI(
		t, "scan", "fast", "--staged",
		"--root", fixture.Root, "--format", "summary-json",
	)
	assertSummaryResult(t, rejected, rejectedExit, "scan-fast", "rejected")
	if rejectedExit != 1 || rejected.value.Counts.Blocking == 0 ||
		len(rejected.value.Findings) == 0 {
		t.Fatalf("blocking summary: %#v", rejected.value)
	}

	if err := os.Remove(fixture.ToolPath); err != nil {
		t.Fatal(err)
	}
	failed, failedExit := runSummaryCLI(
		t, "doctor", "--root", fixture.Root, "--format", "summary-json",
	)
	assertSummaryResult(t, failed, failedExit, "doctor", "error")
	if failedExit != 2 || !containsString(failed.value.Diagnostics, "tool-missing") {
		t.Fatalf("unresolved summary: %#v", failed.value)
	}
	if len(failed.value.Identity.Tools) != 1 ||
		failed.value.Identity.Tools[0].ID != "git" {
		t.Fatalf("missing, uninvoked adapter gained an identity: %#v", failed.value.Identity.Tools)
	}
	failedCanary, failedCanaryExit := runSummaryCLI(
		t, "canary", "--root", fixture.Root, "--format", "summary-json",
	)
	assertSummaryResult(t, failedCanary, failedCanaryExit, "canary", "error")
	if !containsString(failedCanary.value.Diagnostics, "tool-missing") ||
		failedCanary.value.Passed != nil || len(failedCanary.value.Cases) != 0 {
		t.Fatalf("failed canary lost its diagnostic or claimed unobserved cases: %#v", failedCanary.value)
	}
	failedFull, failedFullExit := runSummaryCLI(
		t, "scan", "full", "--ref", head, "--root", fixture.Root, "--format", "summary-json",
	)
	// The earlier staged changes must still prevent a full scan.
	assertSummaryResult(t, failedFull, failedFullExit, "scan-full", "error")
	if failedFull.value.Subject.ResolvedRef != nil ||
		!containsString(failedFull.value.Diagnostics, "working-tree-not-clean") {
		t.Fatalf("pre-resolution error incorrectly reported a resolved ref: %#v", failedFull.value)
	}
}

func TestSummaryJSONCommitsToCurrentSourcePathsWithoutPublishingThem(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	enableGitleaks(t, fixture, defaultTestLimits())
	installFixtureCLI(t, fixture)
	const name = "docs/reference.catalogue.component.txt"
	if !secretLikeString(name) {
		t.Fatal("benign filename no longer exercises the public-value filter")
	}
	writeFile(t, filepath.Join(fixture.Root, name), "ordinary reference information\n")
	runGit(t, fixture.Root, "add", "--", name)
	runGit(t, fixture.Root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
		"commit", "-qm", "add catalog filename")

	names := strings.Split(strings.TrimSpace(runGit(t, fixture.Root, "ls-tree", "-r", "--name-only", "HEAD")), "\n")
	scope := make([]string, 0, len(names))
	for _, path := range names {
		scope = append(scope, "gitleaks\x00current-source\x00"+path)
	}
	expected, err := boundedSummaryScope(scope)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"scan", "fast", "--staged", "--root", fixture.Root, "--format"}
	summary, status := runSummaryCLI(t, append(args, "summary-json")...)
	assertSummaryResult(t, summary, status, "scan-fast", "accepted")
	if summary.value.Subject.RequestedScope != expected ||
		summary.value.Subject.ObservedScope != expected ||
		bytes.Contains(summary.raw, []byte(name)) {
		t.Fatal("summary must bind the full batch but never disclose a source path")
	}
	var legacy bytes.Buffer
	if code := RunCLI(append(args, "json"), &legacy, false); code != 2 ||
		!bytes.Contains(legacy.Bytes(), []byte(`"code":"evidence-redaction-failed"`)) ||
		bytes.Contains(legacy.Bytes(), []byte(name)) {
		t.Fatal("path-bearing output no longer fails closed")
	}

	// Scope omission must not exempt finding paths or other adapter scopes
	// from the public-value filter, even when they repeat a Gitleaks path.
	envelope := &RunEnvelope{Adapters: []AdapterRecord{{
		ID: "gitleaks", ScopeKind: "current-source",
		RequestedScope: []string{name}, ObservedScope: []string{name},
	}}}
	envelope.Inputs.RequestedScope = []string{name}
	if err := assertSummaryRunEvidence(envelope); err != nil ||
		envelope.Adapters[0].ObservedScope[0] != name || envelope.Inputs.RequestedScope[0] != name {
		t.Fatal("summary checks must not modify the underlying evidence")
	}
	envelope.Findings = []Finding{{Locations: []FindingLocation{{Path: name}}}}
	if err := assertSummaryRunEvidence(envelope); AsGuardError(err).Code != "evidence-redaction-failed" {
		t.Fatal("finding path passed the summary evidence check")
	}
	envelope.Findings = nil
	envelope.Inputs.RequestedScope = append(envelope.Inputs.RequestedScope, "unrelated.txt")
	if err := assertSummaryRunEvidence(envelope); AsGuardError(err).Code != "evidence-redaction-failed" {
		t.Fatal("scope that did not match the Gitleaks batch passed the summary evidence check")
	}
	envelope.Inputs.RequestedScope = nil
	envelope.Adapters[0].ID = "zizmor"
	if err := assertSummaryRunEvidence(envelope); AsGuardError(err).Code != "evidence-redaction-failed" {
		t.Fatal("unrelated scope passed the summary evidence check")
	}
}

func TestSummaryJSONBoundsRedactionAndSchemaStrictness(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	fixture.Runtime.Config.summaryIdentity = &summaryIdentityRecorder{}
	fixture.Runtime.Config.summaryIdentity.record(summaryAdapterIdentity(map[string]string{
		"id": "zizmor", "version": ZizmorVersion, "executableSha256": strings.Repeat("b", 64),
	}))
	envelope := &RunEnvelope{
		Kind: "security-guard/run", Version: 1,
		RunDigest: strings.Repeat("a", 64),
		Adapters: []AdapterRecord{{
			ID: "zizmor", ProtocolVersion: 1,
			ExecutableSHA256: strings.Repeat("b", 64),
			ToolVersion:      ZizmorVersion, ArgvDigest: strings.Repeat("c", 64),
			TimeoutMS: 1000, Network: "deny", RequestedScope: []string{},
			ObservedScope: []string{}, Status: "completed",
			DiagnosticCodes: []string{}, TempObservation: "best-effort-advisory",
		}},
		Findings: []Finding{},
		Decision: Decision{
			Outcome: "rejected", Authority: "local-advisory",
			Counts: DecisionCounts{Findings: 200, Blocking: 200},
		},
	}
	for index := range 200 {
		envelope.Findings = append(envelope.Findings, Finding{
			RuleID: "rule", Fingerprint: SHA256([]byte{byte(index), byte(index >> 8)}),
			Disposition: "blocking", Title: "SECRET_TOKEN_CANARY",
			Message:   "SUPER_SECRET_MARKER /private/tmp/secret",
			Locations: []FindingLocation{{Path: "private/secret/path.txt", StartLine: 1, StartColumn: 1}},
		})
	}
	sort.Slice(envelope.Findings, func(i, j int) bool {
		return envelope.Findings[i].Fingerprint < envelope.Findings[j].Fingerprint
	})
	summary, err := SummaryFromRun(
		envelope, fixture.Runtime, fixture.Root, "scan-fast",
	)
	if err != nil {
		t.Fatal(err)
	}
	evidenceDigest, err := DigestJSON(envelope)
	if err != nil || summary.EvidenceDigest != evidenceDigest || summary.RunDigest != envelope.RunDigest {
		t.Fatal("summary digests are not bound to the evidence and run envelope")
	}
	rendered, err := RenderSummary(summary)
	if err != nil {
		t.Fatal(err)
	}
	if len(rendered) > summaryMaxBytes ||
		len(summary.Findings) != summaryMaxFindings ||
		!summary.Truncated.Findings {
		t.Fatalf("summary bounds were not enforced: bytes=%d findings=%d", len(rendered), len(summary.Findings))
	}
	for _, forbidden := range []string{
		fixture.Root, fixture.ToolRoot, "SECRET_TOKEN_CANARY",
		"SUPER_SECRET_MARKER", "/private/tmp/", "private/secret/path.txt",
	} {
		if bytes.Contains(rendered, []byte(forbidden)) {
			t.Fatalf("summary leaked %q", forbidden)
		}
	}
	var object map[string]any
	if err := json.Unmarshal(rendered, &object); err != nil {
		t.Fatal(err)
	}
	object["unexpected"] = true
	if err := schemas.Validate("summary", object); err == nil {
		t.Fatal("summary schema accepted an unknown property")
	}
	delete(object, "unexpected")
	object["exitCode"] = 0
	if err := schemas.Validate("summary", object); err == nil {
		t.Fatal("published schema accepted an exit/decision mismatch")
	}
	object["exitCode"] = 1
	controls := object["externalControls"].([]any)
	controls[0], controls[1] = controls[1], controls[0]
	if err := schemas.Validate("summary", object); err == nil {
		t.Fatal("published schema accepted reordered external controls")
	}
	envelope.Adapters[0].DiagnosticCodes = []string{"sensitive-unrecognized-output-marker"}
	if _, err := SummaryFromRun(envelope, fixture.Runtime, fixture.Root, "scan-fast"); err == nil {
		t.Fatal("summary accepted non-allowlisted native diagnostics")
	}
}

func TestSummaryDiagnosticBoundAndDeduplication(t *testing.T) {
	codes := make([]string, 0, len(publicMessages)+1)
	for code := range publicMessages {
		codes = append(codes, code)
	}
	codes = append(codes, codes[0])
	bounded, truncated, err := boundedSummaryDiagnostics(codes)
	if err != nil || !truncated || len(bounded) != summaryMaxDiagnostics {
		t.Fatalf("diagnostic bound: len=%d truncated=%v err=%v", len(bounded), truncated, err)
	}
	for i := 1; i < len(bounded); i++ {
		if bounded[i-1] >= bounded[i] {
			t.Fatal("summary diagnostics are not strictly ordered")
		}
	}
}

func TestSummaryJSONRetainsInvokedToolIdentityOnError(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	installFixtureCLI(t, fixture)
	wrongVersion := []byte("#!/bin/sh\necho zizmor 9.9.9\n")
	if err := os.Chmod(fixture.ToolPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.ToolPath, wrongVersion, 0o500); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(fixture.ToolPath, 0o500); err != nil {
		t.Fatal(err)
	}
	lockBytes, err := os.ReadFile(filepath.Join(fixture.Root, fixture.Config.LockFile))
	if err != nil {
		t.Fatal(err)
	}
	lock, err := DecodeStrict[ToolLock](lockBytes)
	if err != nil {
		t.Fatal(err)
	}
	digest := SHA256(wrongVersion)
	lock.Tools[0].Platforms[0].ArtifactSHA256 = digest
	lock.Tools[0].Platforms[0].ExecutableSHA256 = digest
	writeJSONFile(t, filepath.Join(fixture.Root, fixture.Config.LockFile), lock)
	runGit(t, fixture.Root, "add", fixture.Config.LockFile)
	runGit(
		t, fixture.Root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
		"commit", "-qm", "wrong version fixture",
	)

	failed, exit := runSummaryCLI(
		t, "doctor", "--root", fixture.Root, "--format", "summary-json",
	)
	assertSummaryResult(t, failed, exit, "doctor", "error")
	if exit != 2 || !containsString(failed.value.Diagnostics, "tool-version-mismatch") ||
		len(failed.value.Identity.Tools) != 2 {
		t.Fatalf("version error summary: %#v", failed.value)
	}
	adapter := failed.value.Identity.Tools[1]
	if adapter.ID != "zizmor" || adapter.Version != "unresolved" ||
		adapter.ExecutableSHA256 != digest || adapter.TrustSource != "unresolved" {
		t.Fatalf("invoked adapter identity: %#v", adapter)
	}
}

func TestSummaryJSONRootRefEnvironmentAndRenderFailuresFailClosed(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	installFixtureCLI(t, fixture)

	parent := filepath.Dir(fixture.Root)
	link := filepath.Join(parent, "summary-root-link")
	if err := os.Symlink(fixture.Root, link); err != nil {
		t.Fatal(err)
	}
	ancestorLink := filepath.Join(t.TempDir(), "summary-root-ancestor")
	if err := os.Symlink(parent, ancestorLink); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{
		"relative", fixture.Root + string(os.PathSeparator), link,
		filepath.Join(ancestorLink, filepath.Base(fixture.Root)),
		parent + string(os.PathSeparator) + "." + string(os.PathSeparator) + filepath.Base(fixture.Root),
	} {
		if _, err := hardenedCLIRepositoryRoot(root); AsGuardError(err).Code != "repository-root-unsafe" {
			t.Fatalf("unsafe root %q: %v", root, err)
		}
	}
	if resolved, err := hardenedCLIRepositoryRoot(fixture.Root); err != nil || resolved != fixture.Root {
		t.Fatalf("canonical root rejected: %q %v", resolved, err)
	}
	for _, root := range []string{link, filepath.Join(ancestorLink, filepath.Base(fixture.Root)), "."} {
		result, exit := runSummaryCLI(t, "doctor", "--format", "summary-json", "--root", root)
		assertSummaryResult(t, result, exit, "doctor", "error")
		if !containsString(result.value.Diagnostics, "repository-root-unsafe") {
			t.Fatalf("unexpected root error: %#v", result.value)
		}
	}
	var legacy bytes.Buffer
	if exit := RunCLI([]string{"doctor", "--root", link, "--format", "json"}, &legacy, false); exit != 0 {
		t.Fatalf("legacy JSON no longer accepts a symlink root: exit %d %s", exit, legacy.Bytes())
	}
	subdir := filepath.Join(fixture.Root, "summary-subdirectory")
	if err := os.Mkdir(subdir, 0o700); err != nil {
		t.Fatal(err)
	}
	result, exit := runSummaryCLI(t, "doctor", "--root", subdir, "--format", "summary-json")
	if exit != 2 || !containsString(result.value.Diagnostics, "git-metadata-boundary-invalid") {
		t.Fatalf("summary accepted a nested directory as the repository: %#v", result.value)
	}

	for _, ref := range []string{
		"HEAD", strings.Repeat("A", 40), strings.Repeat("a", 39),
		strings.Repeat("a", 40) + "^{}",
	} {
		result, exit := runSummaryCLI(
			t, "scan", "full", "--ref", ref,
			"--root", fixture.Root, "--format", "summary-json",
		)
		assertSummaryResult(t, result, exit, "scan-full", "error")
		if exit != 2 || !containsString(result.value.Diagnostics, "invalid-full-identity") {
			t.Fatalf("non-exact ref %q: %#v", ref, result.value)
		}
	}
	head := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD"))
	dirtyPath := filepath.Join(fixture.Root, "summary-dirty.txt")
	if err := os.WriteFile(dirtyPath, []byte("dirty\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dirty, dirtyExit := runSummaryCLI(
		t, "scan", "full", "--ref", head,
		"--root", fixture.Root, "--format", "summary-json",
	)
	assertSummaryResult(t, dirty, dirtyExit, "scan-full", "error")
	if dirtyExit != 2 || !containsString(dirty.value.Diagnostics, "working-tree-not-clean") {
		t.Fatalf("dirty full scan: %#v", dirty.value)
	}
	if err := os.Remove(dirtyPath); err != nil {
		t.Fatal(err)
	}
	tree := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD^{tree}"))
	for _, nonCommit := range []string{tree, strings.Repeat("b", 64)} {
		result, exit := runSummaryCLI(t, "scan", "full", "--ref", nonCommit, "--root", fixture.Root, "--format", "summary-json")
		assertSummaryResult(t, result, exit, "scan-full", "error")
		if result.value.Subject.ResolvedRef != nil {
			t.Fatalf("a non-commit or wrong-width ID was reported as resolved: %#v", result.value)
		}
	}

	config, err := DefaultRuntimeConfig()
	if err != nil {
		t.Fatal(err)
	}
	config.summaryWorkspace, err = captureSummaryWorkspace(fixture.Root)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"GIT_CONFIG_GLOBAL", "SECURITY_GUARD_TOOL_ROOT",
		"XDG_CACHE_HOME", "XDG_CONFIG_HOME",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "/private/tmp/SECRET_TOKEN_CANARY")
			if _, err := BootstrapRuntime(config); AsGuardError(err).Code != "forbidden-runtime-environment" {
				t.Fatalf("%s ambient override: %v", name, err)
			}
		})
	}

	originalRender := cliRenderSummary
	t.Cleanup(func() { cliRenderSummary = originalRender })
	cliRenderSummary = func(*Summary) ([]byte, error) {
		return nil, fail("evidence", "summary-validation-failed")
	}
	fallback, exit := runSummaryCLI(
		t, "doctor", "--root", fixture.Root, "--format", "summary-json",
	)
	assertSummaryResult(t, fallback, exit, "doctor", "error")
	if exit != 2 || !containsString(fallback.value.Diagnostics, "unexpected-error") {
		t.Fatalf("summary render fallback: %#v", fallback.value)
	}
}

func TestSummaryWorkspaceBindsLinkedWorktreeAndRejectsRedirect(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	installFixtureCLI(t, fixture)
	linked := filepath.Join(filepath.Dir(fixture.Root), "linked")
	runGit(t, fixture.Root, "worktree", "add", "--detach", linked, "HEAD")
	result, exit := runSummaryCLI(t, "doctor", "--root", linked, "--format", "summary-json")
	assertSummaryResult(t, result, exit, "doctor", "accepted")

	redirect := filepath.Join(filepath.Dir(fixture.Root), "redirect")
	if err := os.Mkdir(redirect, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, gitDir := range []string{
		filepath.Join(fixture.Root, ".git"),
		filepath.Join(fixture.Root, ".git", "worktrees", filepath.Base(linked)),
	} {
		if err := os.WriteFile(filepath.Join(redirect, ".git"), []byte("gitdir: "+gitDir+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		result, exit := runSummaryCLI(t, "doctor", "--root", redirect, "--format", "summary-json")
		if exit != 2 || !containsString(result.value.Diagnostics, "git-metadata-boundary-invalid") {
			t.Fatalf("summary accepted redirected Git metadata: %#v", result.value)
		}
	}
	commonFile := filepath.Join(fixture.Root, ".git", "commondir")
	if err := os.WriteFile(commonFile, []byte("../outside\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, exit = runSummaryCLI(t, "doctor", "--root", fixture.Root, "--format", "summary-json")
	if exit != 2 || !containsString(result.value.Diagnostics, "git-metadata-boundary-invalid") {
		t.Fatalf("summary accepted a redirect from an ordinary .git directory: %#v", result.value)
	}
}

func TestSummaryJSONMultiAdapterCanaryContract(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	enableGitleaks(t, fixture, defaultTestLimits())
	installFixtureCLI(t, fixture)
	result, exit := runSummaryCLI(t, "canary", "--root", fixture.Root, "--format", "summary-json")
	assertSummaryResult(t, result, exit, "canary", "accepted")
	if len(result.value.Identity.Tools) != 3 || result.value.Identity.Tools[2].ID != "gitleaks" ||
		result.value.Subject.RequestedScope.Count != 6 ||
		*result.value.Cases[1].RuleID != "security-guard-canary" {
		t.Fatalf("multi-adapter canary did not bind both adapters: %#v", result.value)
	}
	result.value.Cases[0], result.value.Cases[1] = result.value.Cases[1], result.value.Cases[0]
	if err := schemas.Validate("summary", result.value); err == nil {
		t.Fatal("published schema accepted reordered canary cases")
	}
}

func TestSummaryJSONRejectsExternalEnvelopeAndLabelsUnknownCommand(t *testing.T) {
	result, exit := runSummaryCLI(t, "explain", "/private/untrusted/capture.json", "--format", "summary-json")
	assertSummaryResult(t, result, exit, "unknown", "error")
	if !containsString(result.value.Diagnostics, "unsupported-command") {
		t.Fatalf("external envelope was not rejected by command dispatch: %#v", result.value)
	}
}

func TestSummaryEmergencyFallbackUsesCanonicalEvidenceDigest(t *testing.T) {
	evidence, err := ParseJSONStrict([]byte(emergencyErrorJSON))
	if err != nil {
		t.Fatal(err)
	}
	wantDigest, err := DigestJSON(evidence)
	if err != nil {
		t.Fatal(err)
	}

	originalRender := cliRenderSummary
	t.Cleanup(func() { cliRenderSummary = originalRender })
	const panicCanary = "LEAK_CANARY /tmp/private renderer text"
	renderAttempts := 0
	cliRenderSummary = func(*Summary) ([]byte, error) {
		renderAttempts++
		panic(panicCanary)
	}
	var first []byte
	for _, invalidOption := range []string{"--first-private-option", "--second-private-option"} {
		result, exit := runSummaryCLI(t, "doctor", "--format", "summary-json", invalidOption)
		assertSummaryResult(t, result, exit, "doctor", "error")
		if exit != 2 || result.value.EvidenceDigest != wantDigest ||
			result.value.RunDigest != emergencyRunDigest ||
			!equalStrings(result.value.Diagnostics, []string{"unexpected-error"}) {
			t.Fatalf("emergency envelope: exit=%d evidenceDigest=%q (want %q) runDigest=%q diagnostics=%v",
				exit, result.value.EvidenceDigest, wantDigest, result.value.RunDigest, result.value.Diagnostics)
		}
		if bytes.Contains(result.raw, []byte("LEAK_CANARY")) ||
			bytes.Contains(result.raw, []byte("/tmp/private")) ||
			bytes.Contains(result.raw, []byte(invalidOption)) {
			t.Fatal("emergency summary exposed renderer or input details")
		}
		canonical, err := canonicalLine(result.value)
		if err != nil || !bytes.Equal(result.raw, canonical) {
			t.Fatalf("emergency summary is not a canonical JSON line: %v", err)
		}
		if first == nil {
			first = result.raw
		} else if !bytes.Equal(first, result.raw) {
			t.Fatal("emergency summary changed with untrusted input")
		}
	}
	if renderAttempts != 2 {
		t.Fatalf("expected renderer failures on both CLI calls, got %d attempts", renderAttempts)
	}
}

type summaryCLIResult struct {
	value *Summary
	raw   []byte
}

func runSummaryCLI(t *testing.T, argv ...string) (summaryCLIResult, int) {
	t.Helper()
	var output bytes.Buffer
	exit := RunCLI(argv, &output, false)
	if output.Len() == 0 || output.Len() > summaryMaxBytes {
		t.Fatalf("summary output bytes=%d", output.Len())
	}
	var summary Summary
	if err := json.Unmarshal(output.Bytes(), &summary); err != nil {
		t.Fatalf("decode summary: %v\n%s", err, output.Bytes())
	}
	if err := schemas.Validate("summary", &summary); err != nil {
		t.Fatalf("summary schema: %v\n%s", err, output.Bytes())
	}
	return summaryCLIResult{value: &summary, raw: output.Bytes()}, exit
}

func assertSummaryResult(
	t *testing.T,
	result summaryCLIResult,
	exit int,
	command, decision string,
) {
	t.Helper()
	if result.value.Kind != "security-guard/summary" ||
		result.value.Command != command ||
		result.value.Decision != decision ||
		result.value.ExitCode != exit ||
		len(result.value.ExternalControls) != 7 ||
		result.value.Subject.RootDigest == fixturePathCanary ||
		bytes.Contains(result.raw, []byte("/private/")) {
		t.Fatalf("summary/exit mismatch: exit=%d summary=%#v", exit, result.value)
	}
	if err := validateSummary(result.value); err != nil {
		t.Fatalf("summary semantic validation: %v", err)
	}
}

func installFixtureCLI(t *testing.T, fixture *testFixture) {
	t.Helper()
	originalRuntime := cliRuntimeConfig
	originalSummary := cliRenderSummary
	t.Cleanup(func() {
		cliRuntimeConfig = originalRuntime
		cliRenderSummary = originalSummary
	})
	config := fixture.Runtime.Config
	cliRuntimeConfig = func() (RuntimeConfig, error) {
		return config, nil
	}
}

const fixturePathCanary = "/private/tmp/fixture-path-canary"
