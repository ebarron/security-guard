package guard

import (
	"regexp"
	"sort"
	"sync"

	"github.com/ebarron/security-guard/schemas"
)

const (
	summaryMaxBytes       = 65_536
	summaryMaxFindings    = 128
	summaryMaxDiagnostics = 64
)

// Do not pass through arbitrary native version stdout as a public summary field.
var summaryGitVersion = regexp.MustCompile(`^git version [0-9]{1,6}\.[0-9]{1,6}(\.[0-9]{1,6}){0,2}(\.(rc[0-9]{1,6}|GIT))?( \(Apple Git-[0-9]{1,6}(\.[0-9]{1,6}){0,2}\))?$`)

type SummaryScope struct {
	Count  int    `json:"count"`
	Digest string `json:"digest"`
}

type SummarySubject struct {
	Scope          string       `json:"scope"`
	RootDigest     string       `json:"rootDigest"`
	ResolvedRef    *string      `json:"resolvedRef,omitempty"`
	RequestedScope SummaryScope `json:"requestedScope"`
	ObservedScope  SummaryScope `json:"observedScope"`
}

type SummaryExecutableIdentity struct {
	ID               string `json:"id"`
	Version          string `json:"version"`
	ExecutableSHA256 string `json:"executableSha256"`
	TrustSource      string `json:"trustSource"`
}

type SummaryIdentity struct {
	Guard SummaryExecutableIdentity   `json:"guard"`
	Tools []SummaryExecutableIdentity `json:"tools"`
}

type summaryIdentityRecorder struct {
	mu    sync.Mutex
	tools map[string]SummaryExecutableIdentity
}

func (recorder *summaryIdentityRecorder) record(tool SummaryExecutableIdentity) {
	if recorder == nil {
		return
	}
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	if recorder.tools == nil {
		recorder.tools = map[string]SummaryExecutableIdentity{}
	}
	recorder.tools[tool.ID] = tool
}

func (recorder *summaryIdentityRecorder) snapshot() []SummaryExecutableIdentity {
	if recorder == nil {
		return []SummaryExecutableIdentity{}
	}
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	output := make([]SummaryExecutableIdentity, 0, len(recorder.tools))
	for _, id := range []string{"zizmor", "gitleaks"} {
		if tool, ok := recorder.tools[id]; ok {
			output = append(output, tool)
		}
	}
	return output
}

type SummaryFinding struct {
	RuleID      string `json:"ruleId"`
	Fingerprint string `json:"fingerprint"`
	Disposition string `json:"disposition"`
}

type SummaryTruncation struct {
	Findings    bool `json:"findings"`
	Diagnostics bool `json:"diagnostics"`
}

type SummaryCanaryCase struct {
	ID          string  `json:"id"`
	Outcome     string  `json:"outcome"`
	RuleID      *string `json:"ruleId,omitempty"`
	Fingerprint *string `json:"fingerprint,omitempty"`
	ErrorCode   *string `json:"errorCode,omitempty"`
}

type Summary struct {
	Kind             string              `json:"kind"`
	Version          int                 `json:"version"`
	Command          string              `json:"command"`
	Authority        string              `json:"authority"`
	Decision         string              `json:"decision"`
	ExitCode         int                 `json:"exitCode"`
	Subject          SummarySubject      `json:"subject"`
	Identity         SummaryIdentity     `json:"identity"`
	Counts           DecisionCounts      `json:"counts"`
	Findings         []SummaryFinding    `json:"findings"`
	Diagnostics      []string            `json:"diagnostics"`
	Truncated        SummaryTruncation   `json:"truncated"`
	Limitations      []string            `json:"limitations"`
	ExternalControls []ExternalControl   `json:"externalControls"`
	EvidenceDigest   string              `json:"evidenceDigest"`
	RunDigest        string              `json:"runDigest"`
	Passed           *bool               `json:"passed,omitempty"`
	CandidateScanned *bool               `json:"candidateScanned,omitempty"`
	Cases            []SummaryCanaryCase `json:"cases,omitempty"`
}

func SummaryFromDoctor(
	result *DoctorResult,
	runtimeContext *Runtime,
	root string,
) (*Summary, error) {
	evidenceDigest, err := DigestJSON(result)
	if err != nil {
		return nil, err
	}
	tools := make([]SummaryExecutableIdentity, 0, len(result.summaryTools()))
	for _, tool := range result.summaryTools() {
		tools = append(tools, summaryAdapterIdentity(tool))
	}
	summary := summaryBase(
		"doctor", "local-advisory", "accepted", 0, runtimeContext, root,
		"repository-policy", evidenceDigest, evidenceDigest,
	)
	summary.Subject.RequestedScope, err = boundedSummaryScope(result.summaryScope)
	if err != nil {
		return nil, err
	}
	summary.Subject.ObservedScope = summary.Subject.RequestedScope
	summary.Identity.Tools = append(summary.Identity.Tools, tools...)
	return finalizeSummary(summary)
}

func SummaryFromCanary(
	result *CanaryResult,
	runtimeContext *Runtime,
	root string,
) (*Summary, error) {
	if !result.Passed || result.CandidateScanned {
		return nil, fail("evidence", "summary-validation-failed")
	}
	evidenceDigest, err := DigestJSON(result)
	if err != nil {
		return nil, err
	}
	cases, err := aggregateSummaryCanaryCases(result.Cases, result.SummaryTools)
	if err != nil {
		return nil, err
	}
	summary := summaryBase(
		"canary", "local-advisory", "accepted", 0, runtimeContext, root,
		"canary-fixtures", evidenceDigest, evidenceDigest,
	)
	for _, tool := range result.SummaryTools {
		summary.Identity.Tools = append(
			summary.Identity.Tools, summaryAdapterIdentity(tool),
		)
	}
	ids := make([]string, 0, len(result.Cases))
	for _, entry := range result.Cases {
		ids = append(ids, entry.ID)
	}
	summary.Subject.RequestedScope, err = boundedSummaryScope(ids)
	if err != nil {
		return nil, err
	}
	summary.Subject.ObservedScope = summary.Subject.RequestedScope
	passed, candidateScanned := true, false
	summary.Passed = &passed
	summary.CandidateScanned = &candidateScanned
	summary.Cases = cases
	return finalizeSummary(summary)
}

func SummaryFromRun(
	envelope *RunEnvelope,
	runtimeContext *Runtime,
	root, command string,
) (*Summary, error) {
	evidenceDigest, err := DigestJSON(envelope)
	if err != nil {
		return nil, err
	}
	exitCode := ExitCode(envelope)
	scope := "staged"
	if command == "scan-full" {
		scope = "full-ref"
	}
	summary := summaryBase(
		command, envelope.Decision.Authority, envelope.Decision.Outcome,
		exitCode, runtimeContext, root, scope, evidenceDigest, envelope.RunDigest,
	)
	if envelope.Identity.Candidate.Commit != nil {
		value := *envelope.Identity.Candidate.Commit
		summary.Subject.ResolvedRef = &value
	}
	requested, observed := []string{}, []string{}
	if runtimeContext != nil {
		summary.Identity.Tools = append(summary.Identity.Tools, runtimeContext.Config.summaryIdentity.snapshot()...)
	}
	for _, adapter := range envelope.Adapters {
		scopeKind := adapter.ScopeKind
		if scopeKind == "" && adapter.ID == "zizmor" {
			// The legacy one-Zizmor envelope intentionally omits this field.
			scopeKind = "current-source"
		}
		for _, path := range adapter.RequestedScope {
			requested = append(requested, adapter.ID+"\x00"+scopeKind+"\x00"+path)
		}
		for _, path := range adapter.ObservedScope {
			observed = append(observed, adapter.ID+"\x00"+scopeKind+"\x00"+path)
		}
	}
	summary.Subject.RequestedScope, err = boundedSummaryScope(requested)
	if err != nil {
		return nil, err
	}
	summary.Subject.ObservedScope, err = boundedSummaryScope(observed)
	if err != nil {
		return nil, err
	}
	summary.Counts = envelope.Decision.Counts
	for _, finding := range envelope.Findings {
		if len(summary.Findings) == summaryMaxFindings {
			summary.Truncated.Findings = true
			break
		}
		summary.Findings = append(summary.Findings, SummaryFinding{
			RuleID: finding.RuleID, Fingerprint: finding.Fingerprint,
			Disposition: finding.Disposition,
		})
	}
	diagnostics := make([]string, 0, len(envelope.Errors))
	for _, record := range envelope.Errors {
		diagnostics = append(diagnostics, record.Code)
	}
	for _, adapter := range envelope.Adapters {
		diagnostics = append(diagnostics, adapter.DiagnosticCodes...)
	}
	summary.Diagnostics, summary.Truncated.Diagnostics, err =
		boundedSummaryDiagnostics(diagnostics)
	if err != nil {
		return nil, err
	}
	return finalizeSummary(summary)
}

func SummaryFromError(
	envelope *ErrorEnvelope,
	runtimeContext *Runtime,
	rootDigest string,
) (*Summary, error) {
	evidenceDigest, err := DigestJSON(envelope)
	if err != nil {
		return nil, err
	}
	command := summaryCommand(envelope.Command)
	summary := summaryBase(
		command, envelope.Decision.Authority, "error", 2, runtimeContext, "",
		"unresolved", evidenceDigest, envelope.RunDigest,
	)
	summary.Subject.RootDigest = rootDigest
	summary.Counts = envelope.Decision.Counts
	if runtimeContext != nil {
		summary.Identity.Tools = append(
			summary.Identity.Tools,
			runtimeContext.Config.summaryIdentity.snapshot()...,
		)
	}
	diagnostics := make([]string, 0, len(envelope.Errors))
	for _, record := range envelope.Errors {
		diagnostics = append(diagnostics, record.Code)
	}
	summary.Diagnostics, summary.Truncated.Diagnostics, err =
		boundedSummaryDiagnostics(diagnostics)
	if err != nil {
		return nil, err
	}
	return finalizeSummary(summary)
}

func RenderSummary(summary *Summary) ([]byte, error) {
	if err := validateSummary(summary); err != nil {
		return nil, err
	}
	output, err := canonicalLine(summary)
	if err != nil || len(output) > summaryMaxBytes {
		return nil, fail("evidence", "summary-output-limit")
	}
	return output, nil
}

func emergencySummaryOutput(command string) []byte {
	const emptyScopeDigest = "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
	// DigestJSON(ParseJSONStrict(emergencyErrorJSON)), fixed so neither the
	// digest nor the emergency wire output requires the renderer or parser.
	const evidenceDigest = "db361f7c937aab390b07b1a32a9379c1c3d235d09f7b487e7351b9992606b227"
	const emptyScope = `{"count":0,"digest":"` + emptyScopeDigest + `"}`
	const prefix = `{"authority":"unavailable","command":"`
	const suffix = `","counts":{"blocking":0,"errors":1,"findings":0,"legacy":0,"waived":0},` +
		`"decision":"error","diagnostics":["unexpected-error"],"evidenceDigest":"` + evidenceDigest + `","exitCode":2,` +
		`"externalControls":[{"id":"codeql","status":"not-observed"},{"id":"dependabot","status":"not-observed"},` +
		`{"id":"dependency-review","status":"not-observed"},{"id":"protected-environment","status":"not-observed"},` +
		`{"id":"provenance-attestation","status":"not-observed"},{"id":"repository-ruleset","status":"not-observed"},` +
		`{"id":"secret-protection","status":"not-observed"}],"findings":[],` +
		`"identity":{"guard":{"executableSha256":"unresolved","id":"security-guard","trustSource":"unresolved",` +
		`"version":"` + Version + `"},"tools":[]},"kind":"security-guard/summary",` +
		`"limitations":["local-advisory-only","no-authoritative-enforcement","no-provider-authentication",` +
		`"no-operating-system-sandbox","external-controls-not-observed","sarif-rerun-is-a-separate-observation"],` +
		`"runDigest":"` + emergencyRunDigest + `","subject":{"observedScope":` + emptyScope +
		`,"requestedScope":` + emptyScope + `,"rootDigest":"unresolved","scope":"unresolved"},` +
		`"truncated":{"diagnostics":false,"findings":false},"version":1}` + "\n"
	return []byte(prefix + summaryCommand(command) + suffix)
}

func summaryBase(
	command, authority, decision string,
	exitCode int,
	runtimeContext *Runtime,
	root, scope, evidenceDigest, runDigest string,
) *Summary {
	rootDigest := "unresolved"
	if root != "" {
		rootDigest = SHA256([]byte(root))
	}
	emptyScope, _ := boundedSummaryScope([]string{})
	return &Summary{
		Kind: "security-guard/summary", Version: 1,
		Command: command, Authority: authority, Decision: decision, ExitCode: exitCode,
		Subject: SummarySubject{
			Scope: scope, RootDigest: rootDigest,
			RequestedScope: emptyScope, ObservedScope: emptyScope,
		},
		Identity: SummaryIdentity{
			Guard: summaryGuardIdentity(runtimeContext),
			Tools: summaryRuntimeTool(runtimeContext),
		},
		Counts: DecisionCounts{}, Findings: []SummaryFinding{}, Diagnostics: []string{},
		Truncated: SummaryTruncation{}, Limitations: summaryLimitations(),
		ExternalControls: externalControls(),
		EvidenceDigest:   evidenceDigest, RunDigest: runDigest,
	}
}

func summaryGuardIdentity(runtimeContext *Runtime) SummaryExecutableIdentity {
	if runtimeContext != nil {
		trust := "development-binary"
		if runtimeContext.Identity.ReleaseBuilt {
			trust = "release-binary"
		}
		return SummaryExecutableIdentity{
			ID: "security-guard", Version: Version,
			ExecutableSHA256: runtimeContext.Identity.ExecutableSHA256,
			TrustSource:      trust,
		}
	}
	return unresolvedSummaryGuard()
}

func unresolvedSummaryGuard() SummaryExecutableIdentity {
	return SummaryExecutableIdentity{
		ID: "security-guard", Version: Version, ExecutableSHA256: "unresolved",
		TrustSource: "unresolved",
	}
}

func summaryAdapterIdentity(tool map[string]string) SummaryExecutableIdentity {
	return SummaryExecutableIdentity{
		ID: tool["id"], Version: tool["version"],
		ExecutableSHA256: tool["executableSha256"],
		TrustSource:      adapterSummaryTrust(tool["executableSha256"]),
	}
}

func adapterSummaryTrust(digest string) string {
	if requireHex(digest, 64) {
		return "trusted-offline-lock"
	}
	return "unresolved"
}

func summaryRuntimeTool(runtimeContext *Runtime) []SummaryExecutableIdentity {
	if runtimeContext == nil {
		return []SummaryExecutableIdentity{}
	}
	return []SummaryExecutableIdentity{{
		ID: "git", Version: runtimeContext.Identity.Git.Version,
		ExecutableSHA256: runtimeContext.Identity.Git.ExecutableSHA256,
		TrustSource:      runtimeContext.Identity.Git.Trust,
	}}
}

func boundedSummaryScope(values []string) (SummaryScope, error) {
	values = append([]string{}, values...)
	sort.Strings(values)
	for index := 1; index < len(values); index++ {
		if values[index-1] == values[index] {
			return SummaryScope{}, fail("evidence", "duplicate-path")
		}
	}
	digest, err := DigestJSON(values)
	if err != nil {
		return SummaryScope{}, err
	}
	return SummaryScope{Count: len(values), Digest: digest}, nil
}

func boundedSummaryDiagnostics(values []string) ([]string, bool, error) {
	seen := make(map[string]bool, len(values))
	unique := make([]string, 0, len(values))
	for _, value := range values {
		if !validSummaryDiagnostic(value) {
			return nil, false, fail("evidence", "summary-validation-failed")
		}
		if !seen[value] {
			seen[value] = true
			unique = append(unique, value)
		}
	}
	sort.Strings(unique)
	values = unique
	truncated := len(values) > summaryMaxDiagnostics
	if truncated {
		values = values[:summaryMaxDiagnostics]
	}
	return values, truncated, nil
}

func validSummaryDiagnostic(code string) bool {
	_, knownError := publicMessages[code]
	return knownError || code == "no-source-files" || code == "no-workflow-changes"
}

func aggregateSummaryCanaryCases(cases []CanaryCase, tools []map[string]string) ([]SummaryCanaryCase, error) {
	if len(tools) < 1 || len(tools) > 2 || len(cases) != len(tools)*3 {
		return nil, fail("evidence", "summary-validation-failed")
	}
	knownBad := make([]map[string]string, 0, len(cases)/3)
	for index := 0; index < len(cases); index += 3 {
		tool := tools[index/3]["id"]
		ruleID, ok := map[string]string{
			"zizmor": "dangerous-triggers", "gitleaks": "harmless-security-canary",
		}[tool]
		if !ok {
			return nil, fail("evidence", "summary-validation-failed")
		}
		prefix := ""
		if len(tools) > 1 {
			prefix = tool + "/"
		}
		clean, bad, failure := cases[index], cases[index+1], cases[index+2]
		if clean.ID != prefix+"clean" || clean.Outcome != "accepted" ||
			clean.RuleID != nil || clean.Fingerprint != nil || clean.ErrorCode != nil ||
			bad.ID != prefix+"known-bad" || bad.Outcome != "rejected" ||
			bad.RuleID == nil || *bad.RuleID != ruleID || bad.Fingerprint == nil ||
			!requireHex(*bad.Fingerprint, 64) || bad.ErrorCode != nil ||
			failure.ID != prefix+"failure" || failure.Outcome != "error" ||
			failure.RuleID != nil || failure.Fingerprint != nil ||
			failure.ErrorCode == nil || *failure.ErrorCode != "process-spawn-failed" {
			return nil, fail("evidence", "summary-validation-failed")
		}
		knownBad = append(knownBad, map[string]string{
			"id": bad.ID, "ruleId": *bad.RuleID, "fingerprint": *bad.Fingerprint,
		})
	}
	fingerprint, err := DigestJSON(knownBad)
	if err != nil {
		return nil, err
	}
	ruleID := *cases[1].RuleID
	if len(cases) == 3 {
		fingerprint = *cases[1].Fingerprint
	} else {
		ruleID = "security-guard-canary"
	}
	failureCode := "process-spawn-failed"
	return []SummaryCanaryCase{
		{ID: "clean", Outcome: "accepted"},
		{ID: "known-bad", Outcome: "rejected", RuleID: &ruleID, Fingerprint: &fingerprint},
		{ID: "failure", Outcome: "error", ErrorCode: &failureCode},
	}, nil
}

func summaryLimitations() []string {
	return []string{
		"local-advisory-only",
		"no-authoritative-enforcement",
		"no-provider-authentication",
		"no-operating-system-sandbox",
		"external-controls-not-observed",
		"sarif-rerun-is-a-separate-observation",
	}
}

func summaryCommand(command string) string {
	switch command {
	case "doctor", "canary", "scan-fast", "scan-full":
		return command
	default:
		return "unknown"
	}
}

func finalizeSummary(summary *Summary) (*Summary, error) {
	if err := validateSummary(summary); err != nil {
		return nil, err
	}
	return summary, nil
}

func validateSummary(summary *Summary) error {
	if err := schemas.Validate("summary", summary); err != nil {
		return fail("evidence", "summary-validation-failed")
	}
	if summary.Kind != "security-guard/summary" || summary.Version != 1 ||
		summary.RootDigestInvalid() ||
		!equalStrings(summary.Limitations, summaryLimitations()) ||
		!validExternalControls(summary.ExternalControls) ||
		!requireHex(summary.EvidenceDigest, 64) || !requireHex(summary.RunDigest, 64) ||
		len(summary.Findings) > summaryMaxFindings ||
		len(summary.Diagnostics) > summaryMaxDiagnostics {
		return fail("evidence", "summary-validation-failed")
	}
	guardDigestKnown := requireHex(summary.Identity.Guard.ExecutableSHA256, 64)
	if summary.Identity.Guard.ID != "security-guard" ||
		summary.Identity.Guard.Version != Version ||
		(!guardDigestKnown && (summary.ExitCode != 2 || summary.Identity.Guard.ExecutableSHA256 != "unresolved" ||
			summary.Identity.Guard.TrustSource != "unresolved")) ||
		(summary.Identity.Guard.TrustSource != "release-binary" &&
			summary.Identity.Guard.TrustSource != "development-binary" &&
			summary.Identity.Guard.TrustSource != "unresolved") {
		return fail("evidence", "summary-validation-failed")
	}
	expectedToolOrder := map[string]int{"git": 0, "zizmor": 1, "gitleaks": 2}
	toolIDs := map[string]bool{}
	for index, tool := range summary.Identity.Tools {
		order, ok := expectedToolOrder[tool.ID]
		if !ok || toolIDs[tool.ID] ||
			index > 0 && expectedToolOrder[summary.Identity.Tools[index-1].ID] >= order {
			return fail("evidence", "summary-validation-failed")
		}
		toolIDs[tool.ID] = true
		switch tool.ID {
		case "git":
			if !summaryGitVersion.MatchString(tool.Version) ||
				!requireHex(tool.ExecutableSHA256, 64) ||
				(tool.TrustSource != "platform-root-owned-measured" &&
					tool.TrustSource != "explicit-digest" &&
					tool.TrustSource != "test-injected") {
				return fail("evidence", "summary-validation-failed")
			}
		case "zizmor":
			if !validSummaryAdapterIdentity(tool, ZizmorVersion) {
				return fail("evidence", "summary-validation-failed")
			}
		case "gitleaks":
			if !validSummaryAdapterIdentity(tool, GitleaksVersion) {
				return fail("evidence", "summary-validation-failed")
			}
		}
	}
	expectedScope := map[string]string{
		"doctor": "repository-policy", "canary": "canary-fixtures",
		"scan-fast": "staged", "scan-full": "full-ref", "unknown": "unresolved",
	}
	if summary.Subject.Scope != expectedScope[summary.Command] &&
		!(summary.ExitCode == 2 && summary.Subject.Scope == "unresolved") {
		return fail("evidence", "summary-validation-failed")
	}
	if summary.ExitCode != 2 && !requireHex(summary.Subject.RootDigest, 64) {
		return fail("evidence", "summary-validation-failed")
	}
	if summary.Command == "scan-full" && summary.Subject.Scope == "full-ref" {
		if summary.Subject.ResolvedRef == nil || !validObjectID(*summary.Subject.ResolvedRef) ||
			allZero(*summary.Subject.ResolvedRef) {
			return fail("evidence", "summary-validation-failed")
		}
	} else if summary.Subject.ResolvedRef != nil {
		return fail("evidence", "summary-validation-failed")
	}
	switch summary.ExitCode {
	case 0:
		if (summary.Decision != "accepted" && summary.Decision != "accepted-with-waivers") ||
			summary.Authority != "local-advisory" || summary.Counts.Errors != 0 ||
			summary.Counts.Blocking != 0 || (summary.Decision == "accepted-with-waivers") != (summary.Counts.Waived > 0) {
			return fail("evidence", "summary-exit-mismatch")
		}
	case 1:
		if summary.Decision != "rejected" || summary.Authority != "local-advisory" ||
			summary.Counts.Blocking == 0 || summary.Counts.Errors != 0 ||
			(summary.Command != "scan-fast" && summary.Command != "scan-full") {
			return fail("evidence", "summary-exit-mismatch")
		}
	case 2:
		if summary.Decision != "error" || summary.Counts.Errors == 0 || len(summary.Diagnostics) == 0 {
			return fail("evidence", "summary-exit-mismatch")
		}
	default:
		return fail("evidence", "summary-exit-mismatch")
	}
	if summary.ExitCode != 2 &&
		(summary.Subject.Scope == "unresolved" || summary.Identity.Guard.TrustSource == "unresolved" || !toolIDs["git"] ||
			!toolIDs["zizmor"] && !toolIDs["gitleaks"] ||
			summary.Subject.RequestedScope != summary.Subject.ObservedScope) {
		return fail("evidence", "summary-validation-failed")
	}
	if (summary.Command == "doctor" || summary.Command == "canary") &&
		(summary.Counts.Findings != 0 || summary.Decision == "accepted-with-waivers") {
		return fail("evidence", "summary-validation-failed")
	}
	blocking, waived := 0, 0
	for index, finding := range summary.Findings {
		if index > 0 && summary.Findings[index-1].Fingerprint >= finding.Fingerprint {
			return fail("evidence", "summary-validation-failed")
		}
		switch finding.Disposition {
		case "blocking":
			blocking++
		case "waived":
			waived++
		}
	}
	expectedFindings := summary.Counts.Findings
	if expectedFindings > summaryMaxFindings {
		expectedFindings = summaryMaxFindings
	}
	if len(summary.Findings) != expectedFindings ||
		summary.Truncated.Findings != (summary.Counts.Findings > summaryMaxFindings) ||
		summary.Counts.Findings != summary.Counts.Blocking+summary.Counts.Waived ||
		blocking > summary.Counts.Blocking || waived > summary.Counts.Waived ||
		summary.Truncated.Diagnostics && len(summary.Diagnostics) != summaryMaxDiagnostics {
		return fail("evidence", "summary-validation-failed")
	}
	for index, code := range summary.Diagnostics {
		if !validSummaryDiagnostic(code) || (index > 0 && summary.Diagnostics[index-1] >= code) {
			return fail("evidence", "summary-validation-failed")
		}
	}
	if summary.Command == "canary" && summary.ExitCode == 0 {
		if summary.Passed == nil || !*summary.Passed ||
			summary.CandidateScanned == nil || *summary.CandidateScanned ||
			len(summary.Cases) != 3 ||
			summary.Cases[0].ID != "clean" || summary.Cases[0].Outcome != "accepted" ||
			summary.Cases[0].RuleID != nil || summary.Cases[0].Fingerprint != nil ||
			summary.Cases[0].ErrorCode != nil ||
			summary.Cases[1].ID != "known-bad" || summary.Cases[1].Outcome != "rejected" ||
			summary.Cases[1].RuleID == nil || summary.Cases[1].Fingerprint == nil ||
			summary.Cases[1].ErrorCode != nil ||
			summary.Cases[2].ID != "failure" || summary.Cases[2].Outcome != "error" ||
			summary.Cases[2].RuleID != nil || summary.Cases[2].Fingerprint != nil ||
			summary.Cases[2].ErrorCode == nil ||
			*summary.Cases[2].ErrorCode != "process-spawn-failed" {
			return fail("evidence", "summary-validation-failed")
		}
	} else if summary.Passed != nil || summary.CandidateScanned != nil ||
		len(summary.Cases) != 0 {
		return fail("evidence", "summary-validation-failed")
	}
	if err := assertNoSensitiveValue(summary); err != nil {
		return err
	}
	return nil
}

func validSummaryAdapterExecutable(tool SummaryExecutableIdentity) bool {
	if tool.ExecutableSHA256 == "unresolved" {
		return false
	}
	return requireHex(tool.ExecutableSHA256, 64) &&
		tool.TrustSource == "trusted-offline-lock"
}

func validSummaryAdapterIdentity(
	tool SummaryExecutableIdentity,
	expectedVersion string,
) bool {
	if tool.Version == "unresolved" {
		return requireHex(tool.ExecutableSHA256, 64) &&
			tool.TrustSource == "unresolved"
	}
	return tool.Version == expectedVersion &&
		validSummaryAdapterExecutable(tool)
}

func (summary *Summary) RootDigestInvalid() bool {
	return summary.Subject.RootDigest != "unresolved" &&
		!requireHex(summary.Subject.RootDigest, 64)
}
