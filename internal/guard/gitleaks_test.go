package guard

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMultiAdapterCurrentSourceOrderingParityAndDeterminism(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	enableGitleaks(t, fixture, defaultTestLimits())
	path := "src/gitleaks-finding.txt"
	writeFile(t, filepath.Join(fixture.Root, path), "prefix HARMLESS_SECURITY_CANARY_REJECT suffix\n")
	runGit(t, fixture.Root, "add", "--", path)

	first, err := Scan(ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Scan(ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Adapters) != 2 ||
		first.Adapters[0].ID != "zizmor" ||
		first.Adapters[1].ID != "gitleaks" ||
		first.Adapters[1].ScopeKind != "current-source" ||
		first.Decision.Outcome != "rejected" ||
		len(first.Findings) != 1 ||
		first.Findings[0].AdapterID != "gitleaks" ||
		first.Findings[0].Category != "secret-scanning" {
		t.Fatalf("unexpected multi-adapter result: %#v %#v", first.Adapters, first.Decision)
	}
	firstJSON, err := RenderRun(first, "json")
	if err != nil {
		t.Fatal(err)
	}
	secondJSON, err := RenderRun(second, "json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstJSON, secondJSON) || first.RunDigest != second.RunDigest {
		t.Fatal("multi-adapter run was not byte deterministic")
	}
	for _, format := range []string{"human", "json", "sarif"} {
		output, err := RenderRun(first, format)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		text := string(output)
		if !strings.Contains(text, first.Findings[0].Fingerprint) ||
			!strings.Contains(text, "rejected") ||
			strings.Contains(text, "HARMLESS_SECURITY_CANARY_REJECT") ||
			strings.Contains(text, "discarded native description") ||
			strings.Contains(text, "REDACTED") {
			t.Fatalf("%s parity/redaction failure: %s", format, text)
		}
	}
}

func TestAdapterPartialFailureCannotHideSuccessfulFindings(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	enableGitleaks(t, fixture, defaultTestLimits())
	stageWorkflow(t, fixture, ".github/workflows/finding.yml", badWorkflow)
	if err := os.Remove(fixture.GitleaksToolPath); err != nil {
		t.Fatal(err)
	}
	envelope, err := Scan(ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	if envelope.Decision.Outcome != "error" || ExitCode(envelope) != 2 ||
		len(envelope.Findings) == 0 || envelope.Findings[0].AdapterID != "zizmor" ||
		envelope.Adapters[0].Status == "error" ||
		envelope.Adapters[1].Status != "error" ||
		len(envelope.Errors) != 1 ||
		!strings.Contains(envelope.Errors[0].ID, ":gitleaks:") {
		t.Fatalf("partial failure was not isolated and aggregated: %#v", envelope)
	}
	assertFailedGitleaksEvidence(t, envelope)
}

func TestMultiAdapterDoctorAndCanaryAreDeterministic(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	enableGitleaks(t, fixture, defaultTestLimits())
	doctor, err := Doctor(fixture.Root, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	if doctor.Tool != nil || len(doctor.Tools) != 2 ||
		doctor.Tools[0]["id"] != "zizmor" || doctor.Tools[1]["id"] != "gitleaks" {
		t.Fatalf("doctor tool ordering: %#v", doctor)
	}
	canary, err := Canary(fixture.Root, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	if len(canary.Cases) != 6 ||
		canary.Cases[0].ID != "zizmor/clean" ||
		canary.Cases[3].ID != "gitleaks/clean" {
		t.Fatalf("canary ordering: %#v", canary.Cases)
	}
	first, err := RenderCanary(canary, "json")
	if err != nil {
		t.Fatal(err)
	}
	second, err := RenderCanary(canary, "json")
	if err != nil || !bytes.Equal(first, second) {
		t.Fatal("multi-adapter canary rendering was not deterministic")
	}
}

func TestDoctorAndCanaryRejectInvalidTrustedGitleaksSemantics(t *testing.T) {
	reviewedConfig, expiredHistory := historicalPolicyFixture()
	authorizePolicyFixture(t, reviewedConfig, expiredHistory)
	emptyHistory := []byte(
		`{"$schema":"./gitleaks-historical-exceptions.schema.json","version":1,"exceptions":[]}`,
	)
	tests := []struct {
		name    string
		config  []byte
		history []byte
		owners  []string
		code    string
	}{
		{
			name: "disabled-rules",
			config: []byte(`[extend]
useDefault = true
disabledRules = ["generic-api-key"]
`),
			history: emptyHistory, owners: []string{"fixture-owner"},
			code: "gitleaks-config-invalid",
		},
		{
			name: "malformed",
			config: []byte(`[extend
useDefault = true
`),
			history: emptyHistory, owners: []string{"fixture-owner"},
			code: "gitleaks-config-invalid",
		},
		{
			name:   "expired-reviewed-history",
			config: reviewedConfig, history: expiredHistory,
			owners: []string{"fixture-owner"}, code: "gitleaks-history-policy-invalid",
		},
	}
	commands := []struct {
		name string
		run  func(string, *Runtime) error
	}{
		{
			name: "doctor",
			run: func(root string, runtimeContext *Runtime) error {
				_, err := Doctor(root, runtimeContext)
				return err
			},
		},
		{
			name: "canary",
			run: func(root string, runtimeContext *Runtime) error {
				_, err := Canary(root, runtimeContext)
				return err
			},
		},
	}
	for _, testCase := range tests {
		for _, command := range commands {
			t.Run(testCase.name+"/"+command.name, func(t *testing.T) {
				fixture := newFixture(t, defaultTestLimits())
				enableGitleaks(t, fixture, defaultTestLimits())
				replaceFixtureGitleaksPolicy(
					t, fixture, testCase.config, testCase.history, testCase.owners,
				)
				err := command.run(fixture.Root, fixture.Runtime)
				if AsGuardError(err).Code != testCase.code {
					t.Fatalf("expected %s, got %v", testCase.code, err)
				}
			})
		}
	}
}

func replaceFixtureGitleaksPolicy(
	t *testing.T,
	fixture *testFixture,
	config, history []byte,
	owners []string,
) {
	t.Helper()
	definitionPath := filepath.Join(
		fixture.Root, ".security-guard", "gitleaks.adapter.json",
	)
	definitionBytes, err := os.ReadFile(definitionPath)
	if err != nil {
		t.Fatal(err)
	}
	definition, err := DecodeStrict[AdapterDefinition](definitionBytes)
	if err != nil {
		t.Fatal(err)
	}
	for index := range definition.PolicyFiles {
		switch definition.PolicyFiles[index].Role {
		case "config":
			definition.PolicyFiles[index].SHA256 = SHA256(config)
		case "historical-exceptions":
			definition.PolicyFiles[index].SHA256 = SHA256(history)
		default:
			t.Fatal("unexpected Gitleaks fixture policy role")
		}
	}
	definition.AuthorizedOwners = append([]string{}, owners...)
	writeJSONFile(t, definitionPath, definition)
	writeFile(
		t, filepath.Join(fixture.Root, ".security-guard", "gitleaks.toml"),
		string(config),
	)
	writeFile(
		t, filepath.Join(fixture.Root, ".security-guard", "gitleaks-history.json"),
		string(history),
	)
	runGit(t, fixture.Root, "add", "--", ".security-guard")
	runGit(
		t, fixture.Root, "-c", "user.name=Test", "-c",
		"user.email=test@example.invalid", "commit", "-qm",
		"mutate trusted Gitleaks policy",
	)
}

func TestGitleaksHostileProcessAndOutputFailures(t *testing.T) {
	tests := []struct {
		name string
		code string
	}{
		{"gitleaks-crash.txt", "gitleaks-execution-failed"},
		{"gitleaks-timeout.txt", "process-timeout"},
		{"gitleaks-signal.txt", "gitleaks-execution-failed"},
		{"gitleaks-malformed.txt", "gitleaks-malformed-output"},
		{"gitleaks-truncated.txt", "gitleaks-malformed-output"},
		{"gitleaks-oversized.txt", "process-output-limit"},
		{"gitleaks-duplicate.txt", "duplicate-fingerprint"},
		{"gitleaks-unredacted.txt", "gitleaks-redaction-failed"},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			limits := defaultTestLimits()
			if strings.Contains(testCase.name, "timeout") {
				limits.TimeoutMS = 50
			}
			fixture := newFixture(t, defaultTestLimits())
			enableGitleaks(t, fixture, limits)
			path := "src/" + testCase.name
			writeFile(t, filepath.Join(fixture.Root, path), "HARMLESS_SECURITY_CANARY_REJECT\n")
			runGit(t, fixture.Root, "add", "--", path)
			envelope, err := Scan(
				ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime,
			)
			if err != nil {
				t.Fatal(err)
			}
			if envelope.Decision.Outcome != "error" || len(envelope.Errors) != 1 ||
				envelope.Errors[0].Code != testCase.code {
				t.Fatalf("code=%s envelope=%#v", testCase.code, envelope.Errors)
			}
			assertFailedGitleaksEvidence(t, envelope)
			for _, format := range []string{"human", "json", "sarif"} {
				output, err := RenderRun(envelope, format)
				if err != nil {
					t.Fatal(err)
				}
				text := string(output)
				if !strings.Contains(text, envelope.Adapters[1].RequestDigest) ||
					!strings.Contains(text, "current-source") ||
					strings.Contains(text, "ghp_") ||
					strings.Contains(text, "HARMLESS_SECURITY_CANARY_REJECT") {
					t.Fatalf("%s failed-adapter evidence/redaction mismatch", format)
				}
			}
		})
	}
}

func assertFailedGitleaksEvidence(t *testing.T, envelope *RunEnvelope) {
	t.Helper()
	if len(envelope.Adapters) != 2 {
		t.Fatalf("expected two adapter records: %#v", envelope.Adapters)
	}
	record := envelope.Adapters[1]
	if record.ID != "gitleaks" || record.Status != "error" ||
		record.ScopeKind != "current-source" ||
		len(record.RequestedScope) == 0 || len(record.ObservedScope) != 0 ||
		!requireHex(record.RequestDigest, 64) ||
		!requireHex(record.ArgvDigest, 64) {
		t.Fatalf("failed adapter lost request evidence: %#v", record)
	}
}

func TestGitleaksLockedToolFailures(t *testing.T) {
	for _, testCase := range []struct {
		name   string
		mutate func(*testing.T, *testFixture)
		code   string
	}{
		{
			name: "missing",
			mutate: func(t *testing.T, fixture *testFixture) {
				t.Helper()
				if err := os.Remove(fixture.GitleaksToolPath); err != nil {
					t.Fatal(err)
				}
			},
			code: "tool-missing",
		},
		{
			name: "checksum",
			mutate: func(t *testing.T, fixture *testFixture) {
				t.Helper()
				if err := os.Chmod(fixture.GitleaksToolPath, 0o700); err != nil {
					t.Fatal(err)
				}
				file, err := os.OpenFile(fixture.GitleaksToolPath, os.O_APPEND|os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				_, writeErr := file.Write([]byte("changed"))
				closeErr := file.Close()
				if writeErr != nil || closeErr != nil {
					t.Fatal("mutate tool")
				}
				if err := os.Chmod(fixture.GitleaksToolPath, 0o500); err != nil {
					t.Fatal(err)
				}
			},
			code: "tool-checksum-mismatch",
		},
		{
			name: "version",
			mutate: func(t *testing.T, fixture *testFixture) {
				t.Helper()
				writeFile(t, filepath.Join(fixture.ToolRoot, "fake-gitleaks-wrong-version"), "wrong\n")
			},
			code: "tool-version-mismatch",
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			fixture := newFixture(t, defaultTestLimits())
			enableGitleaks(t, fixture, defaultTestLimits())
			testCase.mutate(t, fixture)
			envelope, err := Scan(
				ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime,
			)
			if err != nil {
				t.Fatal(err)
			}
			if envelope.Decision.Outcome != "error" || len(envelope.Errors) != 1 ||
				envelope.Errors[0].Code != testCase.code {
				t.Fatalf("expected %s: %#v", testCase.code, envelope.Errors)
			}
			assertFailedGitleaksEvidence(t, envelope)
		})
	}
}

func TestGitleaksCurrentRangeAndHistoryBoundaries(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	enableGitleaks(t, fixture, defaultTestLimits())
	secretPath := "history/gitleaks-finding.txt"
	writeFile(t, filepath.Join(fixture.Root, secretPath), "HARMLESS_SECURITY_CANARY_REJECT\n")
	runGit(t, fixture.Root, "add", "--", secretPath)
	runGit(
		t, fixture.Root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
		"commit", "-qm", "add historical canary",
	)
	rangeBase := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD^"))
	if err := os.Remove(filepath.Join(fixture.Root, secretPath)); err != nil {
		t.Fatal(err)
	}
	runGit(t, fixture.Root, "add", "--", secretPath)
	runGit(
		t, fixture.Root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
		"commit", "-qm", "remove historical canary",
	)
	head := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD"))

	current, err := Scan(ScanRequest{
		Mode: "full-ref", Scope: "current-source", Root: fixture.Root, Candidate: head,
	}, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	if current.Decision.Outcome != "accepted" {
		t.Fatalf("current source included deleted history: %#v", current.Decision)
	}
	history, err := Scan(ScanRequest{
		Mode: "full-ref", Scope: "full-history", Root: fixture.Root, Candidate: head,
	}, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	if history.Decision.Outcome != "rejected" ||
		!hasAdapterFinding(history.Findings, "gitleaks") ||
		history.Adapters[1].ScopeKind != "full-history" ||
		!equalStrings(
			history.Adapters[1].RequestedScope,
			[]string{"history/full/" + head},
		) ||
		!equalStrings(
			history.Adapters[1].RequestedScope,
			history.Adapters[1].ObservedScope,
		) {
		t.Fatalf("full history missed deleted finding: %#v", history.Decision)
	}

	event := filepath.Join(t.TempDir(), "event.json")
	writeJSONFile(t, event, EventEvidence{
		Kind: "security-guard/github-event", Version: 1,
		Repository: fixture.Config.Repository, Base: rangeBase, Candidate: head,
	})
	if err := os.Chmod(event, 0o600); err != nil {
		t.Fatal(err)
	}
	ci, err := Scan(ScanRequest{
		Mode: "ci", Root: fixture.Root, Base: rangeBase, Candidate: head, EventPath: event,
	}, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	if ci.Decision.Outcome != "error" || ExitCode(ci) != 2 ||
		ci.Adapters[1].ScopeKind != "pr-range" ||
		!equalStrings(
			ci.Adapters[1].RequestedScope,
			[]string{"history/pr-range/" + rangeBase + "/" + head},
		) ||
		!equalStrings(ci.Adapters[1].RequestedScope, ci.Adapters[1].ObservedScope) ||
		!hasAdapterFinding(ci.Findings, "gitleaks") {
		t.Fatalf("PR range or CI authority semantics drifted: %#v", ci.Decision)
	}
}

func hasAdapterFinding(findings []Finding, adapterID string) bool {
	for _, finding := range findings {
		if finding.AdapterID == adapterID {
			return true
		}
	}
	return false
}

const fixtureHistoryCommit = "1234567890123456789012345678901234567890"

func historicalPolicyFixture() ([]byte, []byte) {
	config := []byte(`[extend]
useDefault = true
[[allowlists]]
description = "Synthetic committed marker"
targetRules = ["generic-api-key"]
condition = "AND"
commits = ["` + fixtureHistoryCommit + `"]
paths = ['^fixture\.txt$']
regexTarget = "line"
regexes = ['^bounded historical fixture value$']
`)
	history := []byte(`{
	  "$schema":"./gitleaks-historical-exceptions.schema.json",
	  "version":1,
	  "exceptions":[{
	    "id":"bounded-history-fixture",
	    "rule":"generic-api-key",
	    "commits":["` + fixtureHistoryCommit + `"],
	    "path":"fixture.txt",
	    "lines":[1],
	    "linePattern":"^bounded historical fixture value$",
	    "fingerprints":["` + fixtureHistoryCommit + `:fixture.txt:generic-api-key:1"],
	    "owner":"fixture-owner",
	    "ownerStatus":"confirmed",
	    "issuedOn":"2026-01-01",
	    "expiresOn":"2026-02-01",
	    "reason":"Reviewed bounded false-positive fixture rationale.",
	    "risk":"The immutable fixture remains reachable in repository history.",
	    "rotationDecision":"The reviewed fixture contains no credential material.",
	    "hostedEvidence":["https://example.invalid/security/evidence"],
	    "removalConditions":["Remove after the immutable fixture is no longer reachable."],
	    "renewalRequirements":["Revalidate the exact detector path commit and line identity."]
	  }]
	}`)
	return config, history
}

func authorizePolicyFixture(t *testing.T, config, history []byte) {
	t.Helper()
	original := reviewedGitleaksPolicySHA256
	t.Cleanup(func() { reviewedGitleaksPolicySHA256 = original })
	reviewedGitleaksPolicySHA256 = gitleaksPolicyPairDigest(config, history)
}

func TestGitleaksHistoricalPolicyExpiresFailClosed(t *testing.T) {
	config, history := historicalPolicyFixture()
	authorizePolicyFixture(t, config, history)
	owners := []string{"fixture-owner"}
	if err := ValidateGitleaksPolicy(config, history, fixtureNow(2026, 1, 31), owners); err != nil {
		t.Fatalf("unexpired history policy rejected: %v", err)
	}
	if err := validateGitleaksHistoryPolicy(
		history, fixtureNow(2026, 2, 1), owners,
	); AsGuardError(err).Code != "gitleaks-history-policy-invalid" {
		t.Fatalf("expired history policy was accepted: %v", err)
	}
}

func TestGitleaksPolicyRejectsBroadOrUngovernedAllowlists(t *testing.T) {
	evaluationTime := time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)
	emptyHistory := []byte(
		`{"$schema":"./gitleaks-historical-exceptions.schema.json","version":1,"exceptions":[]}`,
	)
	cases := []struct {
		name   string
		config string
		code   string
	}{
		{
			name: "broad-path",
			config: `[extend]
useDefault = true
[[allowlists]]
targetRules = ["generic-api-key"]
paths = ['''.*''']
`,
			code: "gitleaks-config-invalid",
		},
		{
			name: "dotted-global",
			config: `[extend]
useDefault = true
allowlists.paths = ["exact.txt"]
`,
			code: "gitleaks-config-invalid",
		},
		{
			name: "disabled-rules",
			config: `disabledRules = ["private-key"]
[extend]
useDefault = true
`,
			code: "gitleaks-config-invalid",
		},
		{
			name: "rule-local-allowlist",
			config: `[extend]
useDefault = true
[[rules]]
id = "private-key"
regex = '''PRIVATE'''
[[rules.allowlists]]
regexes = ['''PRIVATE''']
`,
			code: "gitleaks-config-invalid",
		},
		{
			name: "extend-import",
			config: `extend = { useDefault = true, path = "other.toml" }
`,
			code: "gitleaks-config-invalid",
		},
		{
			name: "duplicate-key",
			config: `[extend]
useDefault = true
useDefault = true
`,
			code: "gitleaks-config-invalid",
		},
		{
			name: "malformed",
			config: `[extend
useDefault = true
`,
			code: "gitleaks-config-invalid",
		},
		{
			name: "alternate-dotted-suppression",
			config: `extend.useDefault = true
rules.allowlists.regexes = ["PRIVATE"]
`,
			code: "gitleaks-config-invalid",
		},
		{
			name: "legacy-ignore-control",
			config: `[extend]
useDefault = true
[allowlist]
paths = ["exact.txt"]
`,
			code: "gitleaks-config-invalid",
		},
		{
			name: "ungoverned-history",
			config: `[extend]
useDefault = true
[[allowlists]]
targetRules = ["generic-api-key"]
condition = "AND"
commits = ["0123456789012345678901234567890123456789"]
paths = ['''^exact/file\.go$''']
regexTarget = "line"
regexes = ['''^exact synthetic value for history$''']
`,
			code: "gitleaks-config-invalid",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			err := ValidateGitleaksPolicy(
				[]byte(testCase.config), emptyHistory, evaluationTime,
			)
			if AsGuardError(err).Code != testCase.code {
				t.Fatalf("expected %s, got %v", testCase.code, err)
			}
		})
	}
}

func TestReviewedGitleaksPolicyRequiresTrustedOwnerAndNonFutureIssueDate(t *testing.T) {
	config, history := historicalPolicyFixture()
	reviewed := fixtureNow(2026, 1, 18)
	owners := []string{"fixture-owner"}
	if err := ValidateGitleaksPolicy(config, history, reviewed, owners); AsGuardError(err).Code != "gitleaks-config-invalid" {
		t.Fatalf("unapproved pair accepted: %v", err)
	}
	authorizePolicyFixture(t, config, history)
	if err := ValidateGitleaksPolicy(
		config, history, reviewed, owners,
	); err != nil {
		t.Fatalf("reviewed policy rejected: %v", err)
	}
	if err := ValidateGitleaksPolicy(
		config, history, reviewed, []string{"other-owner"},
	); AsGuardError(err).Code != "gitleaks-history-policy-invalid" {
		t.Fatalf("unauthorized owner accepted: %v", err)
	}
	if err := ValidateGitleaksPolicy(
		config, history,
		time.Date(2025, 12, 31, 23, 59, 59, 0, time.UTC), owners,
	); AsGuardError(err).Code != "gitleaks-history-policy-invalid" {
		t.Fatalf("future issuedOn accepted: %v", err)
	}
	_, policy, err := loadValidatedGitleaksPolicy(
		config, history, reviewed, owners,
	)
	if err != nil {
		t.Fatal(err)
	}
	resolve := func(commit, path string) ([]byte, error) {
		if commit != fixtureHistoryCommit || path != "fixture.txt" {
			t.Fatalf("unexpected source identity: %s %s", commit, path)
		}
		return []byte("bounded historical fixture value\n"), nil
	}
	if err := validateGitleaksHistoricalSources(policy, resolve); err != nil {
		t.Fatalf("reviewed source binding rejected: %v", err)
	}
	mismatchedReviewedLine := func(string, string) ([]byte, error) {
		return []byte("changed historical fixture value\n"), nil
	}
	if err := validateGitleaksHistoricalSources(
		policy, mismatchedReviewedLine,
	); AsGuardError(err).Code != "gitleaks-history-policy-invalid" {
		t.Fatalf("changed reviewed source line was accepted: %v", err)
	}
	for _, changed := range [][2][]byte{
		{append(bytes.Clone(config), '\n'), history},
		{config, append(bytes.Clone(history), '\n')},
	} {
		if err := ValidateGitleaksPolicy(changed[0], changed[1], reviewed, owners); AsGuardError(err).Code != "gitleaks-config-invalid" {
			t.Fatalf("approval survived a byte change: %v", err)
		}
	}
	broadened := bytes.Replace(config, []byte(`^fixture\.txt$`), []byte(`.*`), 1)
	authorizePolicyFixture(t, broadened, history)
	if err := ValidateGitleaksPolicy(broadened, history, reviewed, owners); AsGuardError(err).Code != "gitleaks-config-invalid" {
		t.Fatalf("approval overrode exact path validation: %v", err)
	}
	unpaired := bytes.Replace(config, []byte(`fixture\.txt`), []byte(`other\.txt`), 1)
	authorizePolicyFixture(t, unpaired, history)
	if err := ValidateGitleaksPolicy(unpaired, history, reviewed, owners); AsGuardError(err).Code != "gitleaks-history-policy-invalid" {
		t.Fatalf("approval overrode history pairing: %v", err)
	}
}

func TestNativeHistoricalSuppressionDifferenceMustBeExact(t *testing.T) {
	config, history := historicalPolicyFixture()
	authorizePolicyFixture(t, config, history)
	_, policy, err := loadValidatedGitleaksPolicy(
		config, history, fixtureNow(2026, 1, 18), []string{"fixture-owner"},
	)
	if err != nil {
		t.Fatal(err)
	}
	expected := map[string]bool{}
	for _, fingerprint := range policy.Exceptions[0].Fingerprints {
		expected[fingerprint] = true
	}
	if err := validateNativeGitleaksSuppressionSets(
		policy, expected, map[string]bool{},
	); err != nil {
		t.Fatalf("exact native difference rejected: %v", err)
	}
	extra := cloneFindingSet(expected)
	extra[fixtureHistoryCommit+":fixture.txt:generic-api-key:2"] = true
	if err := validateNativeGitleaksSuppressionSets(
		policy, extra, map[string]bool{},
	); AsGuardError(err).Code != "gitleaks-history-policy-invalid" {
		t.Fatalf("extra same-source-line suppression accepted: %v", err)
	}
	missing := cloneFindingSet(expected)
	delete(missing, policy.Exceptions[0].Fingerprints[0])
	if err := validateNativeGitleaksSuppressionSets(
		policy, missing, map[string]bool{},
	); AsGuardError(err).Code != "gitleaks-history-policy-invalid" {
		t.Fatalf("missing reviewed native finding accepted: %v", err)
	}
	unexpected := "0123456789012345678901234567890123456789:path:generic-api-key:1"
	if err := validateNativeGitleaksSuppressionSets(
		policy, expected, map[string]bool{unexpected: true},
	); AsGuardError(err).Code != "gitleaks-history-policy-invalid" {
		t.Fatalf("trusted finding outside the control set accepted: %v", err)
	}
}

func TestRealGitleaksHistoricalControlRetainsNonhistoricalFixturePolicy(t *testing.T) {
	path, digest := os.Getenv("SECURITY_GUARD_TEST_GITLEAKS"), os.Getenv("SECURITY_GUARD_TEST_GITLEAKS_SHA256")
	if path == "" && digest == "" {
		t.Skip("set SECURITY_GUARD_TEST_GITLEAKS and SECURITY_GUARD_TEST_GITLEAKS_SHA256 for offline real-tool parity")
	}
	if !filepath.IsAbs(path) || !requireHex(digest, 64) {
		t.Fatal("real-tool parity needs an absolute executable path and SHA-256")
	}
	captured, err := inspectExecutable(path, digest, false, true)
	if err != nil {
		t.Fatal("approved Gitleaks executable could not be verified and copied")
	}
	defer captured.Cleanup()
	tool := &VerifiedTool{
		ID: "gitleaks", Version: GitleaksVersion, Executable: captured.Path,
		ExecutableSHA256: captured.SHA256, ExecutableBytes: captured.ByteLength,
	}
	fixture := newFixture(t, defaultTestLimits())
	const detectorLine = `api_key = "`
	line := detectorLine + strings.Join([]string{"9f86D081", "884c7D65", "9A2feAA0", "c55ad015", "A3bf4f1B"}, "") + `"`
	for _, file := range []string{"fixture.txt", "nonhistory.txt"} {
		writeFile(t, filepath.Join(fixture.Root, file), line+"\n")
	}
	runGit(t, fixture.Root, "add", "--", "fixture.txt", "nonhistory.txt")
	runGit(t, fixture.Root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
		"commit", "-qm", "add synthetic detector markers")
	commit := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD"))
	config, history := historicalPolicyFixture()
	config = bytes.ReplaceAll(config, []byte(fixtureHistoryCommit), []byte(commit))
	history = bytes.ReplaceAll(history, []byte(fixtureHistoryCommit), []byte(commit))
	config = bytes.ReplaceAll(config, []byte("^bounded historical fixture value$"), []byte(`^api_key = "[a-fA-F0-9]{40}"$`))
	history = bytes.ReplaceAll(history, []byte("^bounded historical fixture value$"), []byte(`^api_key = \"[a-fA-F0-9]{40}\"$`))
	config = append(config, []byte(`
[[allowlists]]
description = "Nonhistorical synthetic detector fixture"
targetRules = ["generic-api-key"]
paths = ['^nonhistory\.txt$']
`)...)
	authorizePolicyFixture(t, config, history)
	definition := AdapterDefinition{
		Kind: "security-guard/adapter-definition", Version: 1,
		ID: "gitleaks", ProtocolVersion: 1,
		Native: NativeAdapter{
			ToolID: "gitleaks", Version: GitleaksVersion, OutputFormat: "json",
			CleanExitCode: 0, FindingExitCode: 1,
		},
		AuthorizedOwners: []string{"fixture-owner"},
		PolicyFiles: []AdapterPolicyFile{
			{Path: "config.toml", SHA256: SHA256(config), Role: "config"},
			{Path: "history.json", SHA256: SHA256(history), Role: "historical-exceptions"},
		},
	}
	root, err := NewRunRoot()
	if err != nil {
		t.Fatal(err)
	}
	defer root.Cleanup()
	result, err := RunGitleaks(tool, definition, GitleaksOptions{
		SubjectRoot: fixture.Root, RepositoryRoot: fixture.Root, ScopeKind: "current-source",
		PolicyRef: commit, EvaluationTime: fixtureNow(2026, 1, 18), GitExecutable: "/usr/bin/git",
		PolicyFiles: map[string]GitBlob{
			"config":                {Path: "config.toml", Bytes: config},
			"historical-exceptions": {Path: "history.json", Bytes: history},
		},
		ContextResolver: func(string, string, int, int) (string, error) { return "", nil },
		HistoricalSourceResolver: func(commit, path string) ([]byte, error) {
			return []byte(runGit(t, fixture.Root, "show", commit+":"+path)), nil
		},
	}, defaultTestLimits(), map[string]any{"parity": "synthetic-historical-control"}, root)
	if err != nil || result.Response.Status != "not-applicable" {
		t.Fatalf("real synthetic historical policy differential failed: %v", err)
	}
}

func TestGitleaksArgvDigestCoversScopesFlagsAndProcessControls(t *testing.T) {
	limits := defaultTestLimits()
	definition := AdapterDefinition{
		Native: NativeAdapter{FindingExitCode: 1},
	}
	current, err := gitleaksArgvDigest("current-source", definition, limits)
	if err != nil {
		t.Fatal(err)
	}
	prRange, err := gitleaksArgvDigest("pr-range", definition, limits)
	if err != nil {
		t.Fatal(err)
	}
	history, err := gitleaksArgvDigest("full-history", definition, limits)
	if err != nil {
		t.Fatal(err)
	}
	if current == prRange || current == history || prRange == history {
		t.Fatal("scope-specific argv contracts collided")
	}
	mutations := []func(*AdapterLimits){
		func(value *AdapterLimits) { value.TimeoutMS++ },
		func(value *AdapterLimits) { value.TerminationGraceMS++ },
		func(value *AdapterLimits) { value.MaxOutputBytes++ },
		func(value *AdapterLimits) { value.MaxFindings++ },
		func(value *AdapterLimits) { value.MaxArgBytes++ },
		func(value *AdapterLimits) { value.MaxTempBytes++ },
		func(value *AdapterLimits) { value.MaxTempEntries++ },
	}
	for index, mutate := range mutations {
		changed := limits
		mutate(&changed)
		digest, err := gitleaksArgvDigest("current-source", definition, changed)
		if err != nil {
			t.Fatal(err)
		}
		if digest == current {
			t.Fatalf("process control mutation %d did not change argv digest", index)
		}
	}
	changedDefinition := definition
	changedDefinition.Native.FindingExitCode = 7
	changedExit, err := gitleaksArgvDigest(
		"current-source", changedDefinition, limits,
	)
	if err != nil {
		t.Fatal(err)
	}
	if changedExit == current {
		t.Fatal("native finding exit control did not change argv digest")
	}
}

func cloneFindingSet(input map[string]bool) map[string]bool {
	output := make(map[string]bool, len(input))
	for key, value := range input {
		output[key] = value
	}
	return output
}

func fixtureNow(year int, month int, day int) time.Time {
	return time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.UTC)
}
