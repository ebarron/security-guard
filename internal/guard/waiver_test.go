package guard

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const waiverTestPath = ".github/workflows/reviewed.yml"

func TestDurableWaiverAppliesOnlyToExactUnchangedReviewedSubject(t *testing.T) {
	finding, waiver, evaluation := waiverTestValues(t)
	applied, references, err := ApplyDurableWaivers([]Finding{finding}, evaluation)
	if err != nil {
		t.Fatal(err)
	}
	if len(applied) != 1 || applied[0].Disposition != "waived" ||
		applied[0].Waiver == nil || applied[0].Waiver.ID != waiver.ID ||
		len(references) != 1 || references[0].ID != waiver.ID {
		t.Fatalf("valid durable waiver did not apply: %#v", applied)
	}

	withoutWaiver := evaluation
	withoutWaiver.Waivers = []DurableWaiver{}
	canary, references, err := ApplyDurableWaivers([]Finding{finding}, withoutWaiver)
	if err != nil {
		t.Fatal(err)
	}
	if canary[0].Disposition != "blocking" || canary[0].Waiver != nil ||
		len(references) != 0 {
		t.Fatal("removing the waiver did not restore the blocker")
	}
}

func TestDurableWaiverBindingMismatchesRemainBlocking(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Finding, *DurableWaiver, *WaiverEvaluation)
	}{
		{"wrong-repository", func(_ *Finding, _ *DurableWaiver, evaluation *WaiverEvaluation) {
			evaluation.Repository.NumericID = "other"
		}},
		{"wrong-adapter", func(_ *Finding, waiver *DurableWaiver, _ *WaiverEvaluation) {
			waiver.AdapterID = "other"
		}},
		{"wrong-adapter-version", func(_ *Finding, waiver *DurableWaiver, _ *WaiverEvaluation) {
			waiver.AdapterVersion = "1.31.0"
		}},
		{"wrong-rule", func(_ *Finding, waiver *DurableWaiver, _ *WaiverEvaluation) {
			waiver.RuleID = "other-rule"
		}},
		{"wrong-category", func(_ *Finding, waiver *DurableWaiver, _ *WaiverEvaluation) {
			waiver.Category = "source-analysis"
		}},
		{"wrong-fingerprint", func(_ *Finding, waiver *DurableWaiver, _ *WaiverEvaluation) {
			waiver.Fingerprint = strings.Repeat("1", 64)
		}},
		{"wrong-semantic-subject", func(_ *Finding, waiver *DurableWaiver, _ *WaiverEvaluation) {
			waiver.SemanticSubject.Digest = strings.Repeat("2", 64)
		}},
		{"wrong-path", func(_ *Finding, waiver *DurableWaiver, _ *WaiverEvaluation) {
			waiver.Path = ".github/workflows/other.yml"
		}},
		{"wrong-scope", func(_ *Finding, waiver *DurableWaiver, _ *WaiverEvaluation) {
			waiver.Scope = []string{".github/workflows/other.yml"}
		}},
		{"wrong-evidence", func(_ *Finding, waiver *DurableWaiver, _ *WaiverEvaluation) {
			waiver.EvidenceSHA256 = strings.Repeat("6", 64)
		}},
		{"wrong-policy", func(_ *Finding, waiver *DurableWaiver, _ *WaiverEvaluation) {
			waiver.PolicyDigest = strings.Repeat("3", 64)
		}},
		{"expired", func(_ *Finding, _ *DurableWaiver, evaluation *WaiverEvaluation) {
			evaluation.EvaluationTime = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
		}},
		{"not-yet-valid", func(_ *Finding, _ *DurableWaiver, evaluation *WaiverEvaluation) {
			evaluation.EvaluationTime = time.Date(2026, 10, 31, 23, 59, 59, 0, time.UTC)
		}},
		{"candidate-added", func(_ *Finding, _ *DurableWaiver, evaluation *WaiverEvaluation) {
			subject := evaluation.Subjects[waiverTestPath]
			subject.BaseExists = false
			subject.BaseSHA256 = ""
			evaluation.Subjects[waiverTestPath] = subject
		}},
		{"candidate-changed", func(_ *Finding, _ *DurableWaiver, evaluation *WaiverEvaluation) {
			subject := evaluation.Subjects[waiverTestPath]
			subject.CandidateSHA256 = strings.Repeat("4", 64)
			subject.CandidateChanged = true
			evaluation.Subjects[waiverTestPath] = subject
		}},
		{"candidate-mode-only-change", func(_ *Finding, _ *DurableWaiver, evaluation *WaiverEvaluation) {
			subject := evaluation.Subjects[waiverTestPath]
			subject.CandidateMode = "100755"
			evaluation.Subjects[waiverTestPath] = subject
		}},
		{"candidate-type-change", func(_ *Finding, _ *DurableWaiver, evaluation *WaiverEvaluation) {
			subject := evaluation.Subjects[waiverTestPath]
			subject.CandidateObjectType = "commit"
			evaluation.Subjects[waiverTestPath] = subject
		}},
		{"candidate-object-change", func(_ *Finding, _ *DurableWaiver, evaluation *WaiverEvaluation) {
			subject := evaluation.Subjects[waiverTestPath]
			subject.CandidateObjectID = strings.Repeat("1", 40)
			evaluation.Subjects[waiverTestPath] = subject
		}},
		{"candidate-deleted", func(_ *Finding, _ *DurableWaiver, evaluation *WaiverEvaluation) {
			subject := evaluation.Subjects[waiverTestPath]
			subject.CandidateExists = false
			subject.CandidateSHA256 = ""
			evaluation.Subjects[waiverTestPath] = subject
		}},
		{"wrong-reviewed-base-subject", func(_ *Finding, _ *DurableWaiver, evaluation *WaiverEvaluation) {
			subject := evaluation.Subjects[waiverTestPath]
			subject.BaseSHA256 = strings.Repeat("5", 64)
			evaluation.Subjects[waiverTestPath] = subject
		}},
		{"missing-typed-rule-evidence", func(finding *Finding, _ *DurableWaiver, _ *WaiverEvaluation) {
			finding.RuleEvidence = nil
		}},
		{"wrong-compensating-controls", func(_ *Finding, waiver *DurableWaiver, _ *WaiverEvaluation) {
			waiver.CompensatingControls = []string{"A different exact compensating control remains active."}
		}},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			finding, waiver, evaluation := waiverTestValues(t)
			testCase.mutate(&finding, &waiver, &evaluation)
			evaluation.Waivers = []DurableWaiver{waiver}
			output, references, err := ApplyDurableWaivers([]Finding{finding}, evaluation)
			if err != nil {
				t.Fatal(err)
			}
			if output[0].Disposition != "blocking" || output[0].Waiver != nil ||
				len(references) != 0 {
				t.Fatalf("%s mismatch benefited from waiver: %#v", testCase.name, output[0])
			}
		})
	}
}

func TestWaiverMetadataSecretCanariesAreRejectedEverywhere(t *testing.T) {
	suffix := "abcdefghijklmnopqrstuvwxyz123456"
	classicToken := strings.Join([]string{"gh", "p_", suffix}, "")
	encoded := base64.StdEncoding.EncodeToString([]byte(classicToken))
	canaries := []string{
		classicToken,
		strings.Join([]string{"gh", "o_", suffix}, ""),
		strings.Join([]string{"gh", "u_", suffix}, ""),
		strings.Join([]string{"gh", "s_", suffix}, ""),
		strings.Join([]string{"gh", "r_", suffix}, ""),
		strings.Join([]string{"github", "_pat_", suffix}, ""),
		"Bearer " + suffix,
		strings.Join([]string{
			"eyJhbGciOiJIUzI1NiJ9",
			"eyJzdWIiOiIxMjM0NTY3ODkwIn0",
			"signaturevalue",
		}, "."),
		strings.Join([]string{"AK", "IA", "ABCDEFGHIJKLMNOP"}, ""),
		"api_token=" + suffix,
		strings.Join([]string{"-----BEGIN ", "OPENSSH PRIVATE KEY", "-----"}, ""),
		strings.Join([]string{"gh", "p%5F", suffix}, ""),
		encoded,
	}
	for _, canary := range canaries {
		if !secretLikeString(canary) {
			t.Fatalf("secret detector missed canary %q", canary)
		}
		if err := assertNoSensitiveValue(map[string]string{"owner": canary}); AsGuardError(err).Code != "evidence-redaction-failed" {
			t.Fatalf("public evidence accepted canary %q: %v", canary, err)
		}
		_, waiver, evaluation := waiverTestValues(t)
		waiver.Reason = "Reviewed metadata accidentally included " + canary
		policy := WaiverPolicy{
			MaxValidityDays:        MaxWaiverValidityDays,
			AuthorizedApprovers:    []WaiverApprover{waiver.Approver},
			HighSeverityExceptions: evaluation.HighSeverityExceptions,
		}
		if err := validateDurableWaiver(waiver, evaluation.PolicyDigest, evaluation.Repository, policy); AsGuardError(err).Code != "waiver-content-invalid" {
			t.Fatalf("waiver metadata accepted canary %q: %v", canary, err)
		}
	}
}

func TestWaiverValidityApprovalDuplicatesAndForbiddenClassesFailClosed(t *testing.T) {
	_, waiver, evaluation := waiverTestValues(t)
	policy := WaiverPolicy{
		MaxValidityDays:        MaxWaiverValidityDays,
		AuthorizedApprovers:    []WaiverApprover{waiver.Approver},
		HighSeverityExceptions: evaluation.HighSeverityExceptions,
	}
	if err := validateDurableWaiver(
		waiver, evaluation.PolicyDigest, evaluation.Repository, policy,
	); err != nil {
		t.Fatalf("valid waiver rejected: %v", err)
	}
	cases := []struct {
		name   string
		code   string
		mutate func(*DurableWaiver, *WaiverPolicy, *RepositoryPolicyIdentity, *string)
	}{
		{"overlong", "waiver-validity-invalid", func(waiver *DurableWaiver, _ *WaiverPolicy, _ *RepositoryPolicyIdentity, _ *string) {
			waiver.ExpiresAt = "2027-03-01T00:00:00Z"
		}},
		{"noncanonical-time", "waiver-validity-invalid", func(waiver *DurableWaiver, _ *WaiverPolicy, _ *RepositoryPolicyIdentity, _ *string) {
			waiver.IssuedAt = "2026-11-01T00:00:00+00:00"
		}},
		{"unauthorized", "waiver-approval-unauthorized", func(_ *DurableWaiver, policy *WaiverPolicy, _ *RepositoryPolicyIdentity, _ *string) {
			policy.AuthorizedApprovers = []WaiverApprover{}
		}},
		{"wrong-repository", "waiver-repository-mismatch", func(_ *DurableWaiver, _ *WaiverPolicy, repository *RepositoryPolicyIdentity, _ *string) {
			repository.NumericID = "other"
		}},
		{"wrong-policy", "waiver-policy-mismatch", func(_ *DurableWaiver, _ *WaiverPolicy, _ *RepositoryPolicyIdentity, digest *string) {
			*digest = strings.Repeat("9", 64)
		}},
		{"wildcard-reason", "waiver-content-invalid", func(waiver *DurableWaiver, _ *WaiverPolicy, _ *RepositoryPolicyIdentity, _ *string) {
			waiver.Reason = "This wildcard * rationale must never be accepted."
		}},
		{"secret-like-reason", "waiver-content-invalid", func(waiver *DurableWaiver, _ *WaiverPolicy, _ *RepositoryPolicyIdentity, _ *string) {
			waiver.Reason = "This accidental github_pat_1234567890abcdef value must never be retained."
		}},
		{"blank-owner", "waiver-content-invalid", func(waiver *DurableWaiver, _ *WaiverPolicy, _ *RepositoryPolicyIdentity, _ *string) {
			waiver.Owner = "   "
		}},
		{"non-nfc-owner", "waiver-content-invalid", func(waiver *DurableWaiver, _ *WaiverPolicy, _ *RepositoryPolicyIdentity, _ *string) {
			waiver.Owner = "securite\u0301-team"
		}},
		{"forbidden-secret", "waiver-class-forbidden", func(waiver *DurableWaiver, _ *WaiverPolicy, _ *RepositoryPolicyIdentity, _ *string) {
			waiver.Category = "secrets"
		}},
		{"forbidden-policy-integrity", "waiver-class-forbidden", func(waiver *DurableWaiver, _ *WaiverPolicy, _ *RepositoryPolicyIdentity, _ *string) {
			waiver.AdapterID = "security-guard"
			waiver.Category = "policy-integrity"
		}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			candidate := waiver
			candidatePolicy := policy
			repository := evaluation.Repository
			digest := evaluation.PolicyDigest
			testCase.mutate(&candidate, &candidatePolicy, &repository, &digest)
			err := validateDurableWaiver(candidate, digest, repository, candidatePolicy)
			if AsGuardError(err).Code != testCase.code {
				t.Fatalf("expected %s, got %v", testCase.code, err)
			}
		})
	}
	duplicate := waiver
	if err := validateWaiverSet([]DurableWaiver{waiver, duplicate}); AsGuardError(err).Code != "waiver-duplicate" {
		t.Fatalf("duplicate ID accepted: %v", err)
	}
	conflict := waiver
	conflict.ID = "different-waiver-id"
	if err := validateWaiverSet([]DurableWaiver{waiver, conflict}); AsGuardError(err).Code != "waiver-conflict" {
		t.Fatalf("conflicting fingerprint accepted: %v", err)
	}
}

func TestHighAndCriticalFindingsRequireExactTypedNonExploitablePolicy(t *testing.T) {
	finding, waiver, evaluation := waiverTestValues(t)
	for _, testCase := range []struct {
		name   string
		mutate func(*Finding, *DurableWaiver, *WaiverEvaluation)
	}{
		{"critical", func(finding *Finding, _ *DurableWaiver, _ *WaiverEvaluation) {
			finding.Severity = "critical"
		}},
		{"other-high-rule", func(finding *Finding, waiver *DurableWaiver, _ *WaiverEvaluation) {
			finding.RuleID = "template-injection"
			waiver.RuleID = "template-injection"
		}},
		{"unclassified-high", func(_ *Finding, _ *DurableWaiver, evaluation *WaiverEvaluation) {
			evaluation.HighSeverityExceptions = []HighSeverityWaiverPolicy{}
		}},
		{"unknown-exploitability", func(_ *Finding, _ *DurableWaiver, evaluation *WaiverEvaluation) {
			evaluation.HighSeverityExceptions[0].Classification = "unknown"
		}},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			candidateFinding := finding
			candidateWaiver := waiver
			candidateEvaluation := evaluation
			candidateEvaluation.HighSeverityExceptions = append(
				[]HighSeverityWaiverPolicy{}, evaluation.HighSeverityExceptions...,
			)
			testCase.mutate(&candidateFinding, &candidateWaiver, &candidateEvaluation)
			candidateEvaluation.Waivers = []DurableWaiver{candidateWaiver}
			output, _, err := ApplyDurableWaivers([]Finding{candidateFinding}, candidateEvaluation)
			if err != nil {
				t.Fatal(err)
			}
			if output[0].Disposition != "blocking" {
				t.Fatalf("%s high/critical finding was waived", testCase.name)
			}
		})
	}
}

func TestWaiverSchemaRejectsUnknownMissingExpiryAndWildcardValues(t *testing.T) {
	_, waiver, _ := waiverTestValues(t)
	raw, err := json.Marshal(waiver)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseJSONStrict(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, testCase := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"unknown", func(value map[string]any) { value["rawEvidence"] = "forbidden" }},
		{"missing-expiry", func(value map[string]any) { delete(value, "expiresAt") }},
		{"wildcard-owner", func(value map[string]any) { value["owner"] = "team-*" }},
		{"broad-owner", func(value map[string]any) { value["owner"] = "Team / Security" }},
		{"broad-waiver-id", func(value map[string]any) { value["id"] = "team/reviewed" }},
		{"broad-approver", func(value map[string]any) {
			value["approver"].(map[string]any)["identity"] = "reviewer@example.invalid"
		}},
		{"unsafe-path", func(value map[string]any) { value["path"] = "../outside" }},
		{"wildcard-path", func(value map[string]any) { value["path"] = ".github/workflows/*.yml" }},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			value := cloneJSONMap(t, parsed.(map[string]any))
			testCase.mutate(value)
			encoded, err := CanonicalJSON(value)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeSchemaStrict[DurableWaiver]("waiver", encoded); err == nil {
				t.Fatalf("%s malformed waiver passed strict schema", testCase.name)
			}
		})
	}
}

func TestCandidateAddedWaiverCannotJudgeSameCandidate(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	stageWorkflow(t, fixture, waiverTestPath, badWorkflow)
	candidateConfig := fixture.Config
	candidateConfig.WaiverFiles = []string{".security-guard/waivers/candidate.json"}
	writeJSONFile(t, filepath.Join(fixture.Root, ConfigPath), candidateConfig)
	writeFile(
		t,
		filepath.Join(fixture.Root, ".security-guard/waivers/candidate.json"),
		"{\"candidate\":\"cannot-approve-itself\"}\n",
	)
	runGit(t, fixture.Root, "add", "--", ConfigPath, ".security-guard/waivers/candidate.json")
	envelope, err := Scan(ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	if envelope.Decision.Outcome != "rejected" || envelope.Decision.Counts.Waived != 0 ||
		envelope.Decision.Counts.Blocking != 3 {
		t.Fatalf("candidate waiver affected its own decision: %#v", envelope.Decision)
	}
	paths := map[string]bool{}
	for _, finding := range envelope.Findings {
		if finding.RuleID == "policy-self-modification" {
			paths[finding.Locations[0].Path] = true
		}
	}
	if !paths[ConfigPath] || !paths[".security-guard/waivers/candidate.json"] {
		t.Fatalf("candidate policy paths were not both reported: %#v", paths)
	}
}

func TestCandidateSchemaAdditionIsPolicySelfModification(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	path := ".security-guard/schemas/candidate.schema.json"
	writeFile(t, filepath.Join(fixture.Root, path), "{}\n")
	runGit(t, fixture.Root, "add", "--", path)
	envelope, err := Scan(
		ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime,
	)
	if err != nil {
		t.Fatal(err)
	}
	if envelope.Decision.Outcome != "rejected" ||
		len(envelope.Findings) != 1 ||
		envelope.Findings[0].RuleID != "policy-self-modification" ||
		envelope.Findings[0].Locations[0].Path != path {
		t.Fatalf("candidate schema addition was not protected: %#v", envelope)
	}
}

func TestMalformedTrustedBaseWaiverFailsBeforeCandidateDecision(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	config := fixture.Config
	config.WaiverFiles = []string{".security-guard/waivers/malformed.json"}
	writeJSONFile(t, filepath.Join(fixture.Root, ConfigPath), config)
	writeFile(
		t,
		filepath.Join(fixture.Root, ".security-guard/waivers/malformed.json"),
		"{\"kind\":\"security-guard/durable-waiver\"}\n",
	)
	runGit(t, fixture.Root, "add", ".")
	runGit(
		t, fixture.Root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
		"commit", "-qm", "malformed trusted waiver",
	)
	_, err := Scan(ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime)
	if AsGuardError(err).Code != "schema-validation-failed" {
		t.Fatalf("malformed base waiver did not fail closed: %v", err)
	}
}

func TestTrustedWaiverBytesAffectBundleNotPolicyAndCandidateChangeCannotApply(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	stageWorkflow(t, fixture, waiverTestPath, badWorkflow)
	baseline, err := Scan(
		ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(baseline.Findings) != 1 {
		t.Fatalf("expected one baseline finding, got %d", len(baseline.Findings))
	}
	finding := baseline.Findings[0]
	runGit(
		t, fixture.Root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
		"commit", "-qm", "reviewed workflow subject",
	)
	waiverPath := ".security-guard/waivers/reviewed.json"
	config := fixture.Config
	config.WaiverFiles = []string{waiverPath}
	waiver, evaluation := waiverForFinding(
		t, finding, strings.Repeat("0", 64), fixture.Config.Repository,
	)
	waiver.ReviewedSubjectSHA256 = SHA256([]byte(badWorkflow))
	config.WaiverPolicy.AuthorizedApprovers = []WaiverApprover{waiver.Approver}
	config.WaiverPolicy.HighSeverityExceptions = evaluation.HighSeverityExceptions
	writeJSONFile(t, filepath.Join(fixture.Root, ConfigPath), config)
	policyDigest := fixturePolicyDigest(t, fixture.Root, config)
	waiver.PolicyDigest = policyDigest
	writeJSONFile(t, filepath.Join(fixture.Root, waiverPath), waiver)
	runGit(t, fixture.Root, "add", "--", ConfigPath, waiverPath)
	runGit(
		t, fixture.Root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
		"commit", "-qm", "trusted waiver",
	)
	repository := &GitRepository{
		Root: fixture.Root, Executable: fixture.Runtime.Git.Path,
		ExecutableHash: fixture.Runtime.Git.SHA256,
		ExpectedHash:   fixture.GitSHA256, TestMode: true,
	}
	firstHead := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD"))
	first, err := LoadTrustedPolicy(repository, firstHead)
	if err != nil {
		t.Fatal(err)
	}
	if first.PolicyDigest != policyDigest || len(first.Waivers) != 1 {
		t.Fatalf("trusted waiver was not loaded exactly: %#v", first)
	}
	output, references, err := ApplyDurableWaivers([]Finding{finding}, WaiverEvaluation{
		Repository: fixture.Config.Repository, PolicyDigest: first.PolicyDigest,
		EvaluationTime:         time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC),
		Waivers:                first.Waivers,
		HighSeverityExceptions: first.Config.WaiverPolicy.HighSeverityExceptions,
		Subjects: map[string]WaiverSubjectState{
			waiverTestPath: unchangedWaiverSubject(waiverTestPath, waiver.ReviewedSubjectSHA256),
		},
	})
	if err != nil || output[0].Disposition != "waived" || len(references) != 1 {
		t.Fatalf("base-loaded unchanged waiver did not apply: %#v %v", output, err)
	}

	subjectPath := filepath.Join(fixture.Root, filepath.FromSlash(waiverTestPath))
	if err := os.Chmod(subjectPath, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, fixture.Root, "add", "--", waiverTestPath)
	modeChanged, err := Scan(
		ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime,
	)
	if err != nil {
		t.Fatal(err)
	}
	if modeChanged.Decision.Outcome != "rejected" ||
		modeChanged.Decision.Counts.Waived != 0 {
		t.Fatalf("mode-only candidate change benefited from base waiver: %#v", modeChanged)
	}
	if err := os.Chmod(subjectPath, 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, fixture.Root, "add", "--", waiverTestPath)

	stageWorkflow(t, fixture, waiverTestPath, badWorkflow+"\n# candidate change\n")
	changed, err := Scan(
		ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime,
	)
	if err != nil {
		t.Fatal(err)
	}
	if changed.Decision.Outcome != "rejected" ||
		changed.Decision.Counts.Blocking != 1 ||
		changed.Decision.Counts.Waived != 0 ||
		changed.Findings[0].RuleID != "dangerous-triggers" {
		t.Fatalf("changed candidate subject benefited from base waiver: %#v", changed)
	}
	stageWorkflow(t, fixture, waiverTestPath, badWorkflow)

	formatted, err := json.MarshalIndent(waiver, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(fixture.Root, waiverPath), string(formatted)+"\n")
	runGit(t, fixture.Root, "add", "--", waiverPath)
	runGit(
		t, fixture.Root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
		"commit", "-qm", "trusted waiver formatting",
	)
	secondHead := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD"))
	second, err := LoadTrustedPolicy(repository, secondHead)
	if err != nil {
		t.Fatal(err)
	}
	if second.PolicyDigest != first.PolicyDigest ||
		second.PolicyBundleDigest == first.PolicyBundleDigest {
		t.Fatal("waiver bytes entered policyDigest or were omitted from policyBundleDigest")
	}

	writeFile(t, filepath.Join(fixture.Root, waiverPath), string(formatted)+"\n\n")
	runGit(t, fixture.Root, "add", "--", waiverPath)
	envelope, err := Scan(
		ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime,
	)
	if err != nil {
		t.Fatal(err)
	}
	if envelope.Decision.Outcome != "rejected" ||
		envelope.Decision.Counts.Blocking != 1 ||
		envelope.Decision.Counts.Waived != 0 ||
		len(envelope.Findings) != 1 ||
		envelope.Findings[0].RuleID != "policy-self-modification" {
		t.Fatalf("candidate waiver change affected its own decision: %#v", envelope)
	}
}

func TestFullRefScanAppliesTrustedWaiverOnlyToExactUnchangedGitObject(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	stageWorkflow(t, fixture, waiverTestPath, badWorkflow)
	stageWorkflow(t, fixture, ".github/workflows/unchanged-clean.yml", cleanWorkflow)
	baseline, err := Scan(
		ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime,
	)
	if err != nil || len(baseline.Findings) != 1 {
		t.Fatalf("baseline finding: %v %#v", err, baseline)
	}
	finding := baseline.Findings[0]
	runGit(
		t, fixture.Root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
		"commit", "-qm", "reviewed full-ref subject",
	)

	waiverPath := ".security-guard/waivers/full-ref-reviewed.json"
	config := fixture.Config
	config.WaiverFiles = []string{waiverPath}
	waiver, evaluation := waiverForFinding(
		t, finding, strings.Repeat("0", 64), fixture.Config.Repository,
	)
	waiver.ID = "full-ref-reviewed-exception"
	waiver.ReviewedSubjectSHA256 = SHA256([]byte(badWorkflow))
	config.WaiverPolicy.AuthorizedApprovers = []WaiverApprover{waiver.Approver}
	config.WaiverPolicy.HighSeverityExceptions = evaluation.HighSeverityExceptions
	writeJSONFile(t, filepath.Join(fixture.Root, ConfigPath), config)
	waiver.PolicyDigest = fixturePolicyDigest(t, fixture.Root, config)
	writeJSONFile(t, filepath.Join(fixture.Root, waiverPath), waiver)
	runGit(t, fixture.Root, "add", "--", ConfigPath, waiverPath)
	runGit(
		t, fixture.Root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
		"commit", "-qm", "trusted full-ref waiver",
	)
	trustedBase := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD"))

	accepted, err := Scan(ScanRequest{
		Mode: "full-ref", Root: fixture.Root, Candidate: trustedBase,
	}, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	if accepted.Identity.Mode != "full-ref" ||
		accepted.Decision.Outcome != "accepted-with-waivers" ||
		accepted.Decision.Counts.Findings != 1 ||
		accepted.Decision.Counts.Blocking != 0 ||
		accepted.Decision.Counts.Waived != 1 ||
		len(accepted.Inputs.RequestedScope) != 2 ||
		len(accepted.Adapters[0].ObservedScope) != 2 ||
		accepted.Findings[0].Disposition != "waived" ||
		accepted.Findings[0].Waiver == nil ||
		accepted.Findings[0].Waiver.ID != waiver.ID ||
		ExitCode(accepted) != 0 {
		t.Fatalf("unchanged trusted-base subject was not accepted with waiver: %#v", accepted)
	}
	waiverObjectID := strings.TrimSpace(runGit(
		t, fixture.Root, "rev-parse", trustedBase+":"+waiverPath,
	))
	replacementObjectID := strings.TrimSpace(runGit(
		t, fixture.Root, "rev-parse", trustedBase+":README.md",
	))
	replacementRef := filepath.Join(
		fixture.Root, ".git", "refs", "replace", waiverObjectID,
	)
	writeFile(t, replacementRef, replacementObjectID+"\n")
	if attacked, err := Scan(ScanRequest{
		Mode: "full-ref", Root: fixture.Root, Candidate: trustedBase,
	}, fixture.Runtime); attacked != nil || AsGuardError(err).Code != "git-replacement-metadata" {
		t.Fatalf("replacement-aware waiver scan produced evidence: %v %#v", err, attacked)
	}
	if err := os.Remove(replacementRef); err != nil {
		t.Fatal(err)
	}
	restoredAccepted, err := Scan(ScanRequest{
		Mode: "full-ref", Root: fixture.Root, Candidate: trustedBase,
	}, fixture.Runtime)
	if err != nil || restoredAccepted.Decision.Outcome != "accepted-with-waivers" ||
		restoredAccepted.Decision.Counts.Waived != 1 {
		t.Fatalf("removing waiver replacement did not restore acceptance: %v %#v", err, restoredAccepted)
	}
	defer func() { scanFullIdentityCapturedHook = nil }()
	scanFullIdentityCapturedHook = func() {
		runGit(
			t, fixture.Root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
			"commit", "--allow-empty", "-qm", "concurrent head change",
		)
	}
	_, concurrentErr := Scan(ScanRequest{
		Mode: "full-ref", Root: fixture.Root, Candidate: trustedBase,
	}, fixture.Runtime)
	scanFullIdentityCapturedHook = nil
	if AsGuardError(concurrentErr).Code != "concurrent-head-change" {
		t.Fatalf("concurrent HEAD change was not rejected: %v", concurrentErr)
	}
	runGit(t, fixture.Root, "switch", "-q", "--detach", trustedBase)

	previousConfig := cliRuntimeConfig
	cliRuntimeConfig = func() (RuntimeConfig, error) { return fixture.Runtime.Config, nil }
	defer func() { cliRuntimeConfig = previousConfig }()
	var cliOutput bytes.Buffer
	cliExit := RunCLI([]string{
		"scan", "full", "--ref", trustedBase, "--root", fixture.Root, "--format", "json",
	}, &cliOutput, false)
	if cliExit != 0 {
		t.Fatalf("full-ref CLI exit=%d output=%s", cliExit, cliOutput.String())
	}
	var cliEnvelope RunEnvelope
	if err := json.Unmarshal(cliOutput.Bytes(), &cliEnvelope); err != nil ||
		cliEnvelope.Decision.Outcome != "accepted-with-waivers" ||
		cliEnvelope.Decision.Counts.Waived != 1 {
		t.Fatalf("full-ref CLI did not preserve the waiver decision: %v %#v", err, cliEnvelope)
	}

	makeCandidate := func(message string, mutate func()) string {
		t.Helper()
		mutate()
		runGit(t, fixture.Root, "add", "-A")
		runGit(
			t, fixture.Root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
			"commit", "-qm", message,
		)
		candidate := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD"))
		runGit(t, fixture.Root, "switch", "-q", "--detach", trustedBase)
		return candidate
	}
	assertNoWaiver := func(name, candidate string, expectedBlocking int) {
		t.Helper()
		envelope, err := Scan(ScanRequest{
			Mode: "full-ref", Root: fixture.Root, Candidate: candidate,
		}, fixture.Runtime)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if envelope.Decision.Counts.Waived != 0 ||
			envelope.Decision.Counts.Blocking != expectedBlocking {
			t.Fatalf("%s candidate benefited from waiver: %#v", name, envelope.Decision)
		}
	}
	subjectPath := filepath.Join(fixture.Root, filepath.FromSlash(waiverTestPath))
	changed := makeCandidate("changed subject", func() {
		writeFile(t, subjectPath, badWorkflow+"\n# changed candidate\n")
	})
	assertNoWaiver("changed", changed, 1)
	modeChanged := makeCandidate("mode changed subject", func() {
		if err := os.Chmod(subjectPath, 0o755); err != nil {
			t.Fatal(err)
		}
	})
	assertNoWaiver("mode-changed", modeChanged, 1)
	added := makeCandidate("added workflow copy", func() {
		writeFile(
			t,
			filepath.Join(fixture.Root, ".github/workflows/added.yml"),
			badWorkflow,
		)
	})
	addedRun, err := Scan(ScanRequest{
		Mode: "full-ref", Root: fixture.Root, Candidate: added,
	}, fixture.Runtime)
	if err != nil || addedRun.Decision.Counts.Waived != 1 ||
		addedRun.Decision.Counts.Blocking != 1 ||
		addedRun.Decision.Outcome != "rejected" {
		t.Fatalf("candidate-added path used the waiver: %v %#v", err, addedRun)
	}
	deleted := makeCandidate("deleted workflow", func() {
		if err := os.Remove(subjectPath); err != nil {
			t.Fatal(err)
		}
	})
	assertNoWaiver("deleted", deleted, 0)
	renamed := makeCandidate("renamed workflow", func() {
		if err := os.Rename(
			subjectPath,
			filepath.Join(fixture.Root, ".github/workflows/renamed.yml"),
		); err != nil {
			t.Fatal(err)
		}
	})
	assertNoWaiver("renamed", renamed, 1)
	waiverModified := makeCandidate("candidate waiver modification", func() {
		candidateBytes, err := os.ReadFile(filepath.Join(fixture.Root, waiverPath))
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(fixture.Root, waiverPath), string(candidateBytes)+"\n")
	})
	waiverModifiedRun, err := Scan(ScanRequest{
		Mode: "full-ref", Root: fixture.Root, Candidate: waiverModified,
	}, fixture.Runtime)
	if err != nil || waiverModifiedRun.Decision.Outcome != "rejected" ||
		waiverModifiedRun.Decision.Counts.Waived != 1 ||
		waiverModifiedRun.Decision.Counts.Blocking != 1 {
		t.Fatalf("candidate waiver bytes changed trusted behavior: %v %#v", err, waiverModifiedRun)
	}
	if waiverModifiedRun.Findings[0].RuleID != "policy-self-modification" &&
		waiverModifiedRun.Findings[1].RuleID != "policy-self-modification" {
		t.Fatalf("candidate waiver modification was not reported: %#v", waiverModifiedRun.Findings)
	}
	symlink := makeCandidate("symlink workflow", func() {
		if err := os.Remove(subjectPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("target.yml", subjectPath); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := Scan(ScanRequest{
		Mode: "full-ref", Root: fixture.Root, Candidate: symlink,
	}, fixture.Runtime); AsGuardError(err).Code != "unsupported-workflow-object" {
		t.Fatalf("symlink workflow did not fail closed: %v", err)
	}
	runGit(
		t, fixture.Root, "update-index", "--add", "--cacheinfo",
		"160000,"+trustedBase+",.github/workflows/submodule.yml",
	)
	runGit(
		t, fixture.Root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
		"commit", "-qm", "gitlink workflow",
	)
	gitlink := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD"))
	runGit(t, fixture.Root, "switch", "-q", "--detach", trustedBase)
	if _, err := Scan(ScanRequest{
		Mode: "full-ref", Root: fixture.Root, Candidate: gitlink,
	}, fixture.Runtime); AsGuardError(err).Code != "unsupported-workflow-object" {
		t.Fatalf("gitlink workflow did not fail closed: %v", err)
	}

	untracked := filepath.Join(fixture.Root, ".github/workflows/untracked.yml")
	writeFile(t, untracked, cleanWorkflow)
	if _, err := Scan(ScanRequest{
		Mode: "full-ref", Root: fixture.Root, Candidate: trustedBase,
	}, fixture.Runtime); AsGuardError(err).Code != "working-tree-not-clean" {
		t.Fatalf("dirty full-ref scan did not fail closed: %v", err)
	}
	if err := os.Remove(untracked); err != nil {
		t.Fatal(err)
	}
	cleanPath := filepath.Join(fixture.Root, ".github/workflows/unchanged-clean.yml")
	writeFile(t, cleanPath, cleanWorkflow+"\n# unstaged\n")
	if _, err := Scan(ScanRequest{
		Mode: "full-ref", Root: fixture.Root, Candidate: trustedBase,
	}, fixture.Runtime); AsGuardError(err).Code != "working-tree-not-clean" {
		t.Fatalf("unstaged full-ref scan did not fail closed: %v", err)
	}
	writeFile(t, cleanPath, cleanWorkflow)
	writeFile(t, cleanPath, cleanWorkflow+"\n# staged\n")
	runGit(t, fixture.Root, "add", "--", ".github/workflows/unchanged-clean.yml")
	if _, err := Scan(ScanRequest{
		Mode: "full-ref", Root: fixture.Root, Candidate: trustedBase,
	}, fixture.Runtime); AsGuardError(err).Code != "working-tree-not-clean" {
		t.Fatalf("staged full-ref scan did not fail closed: %v", err)
	}
	writeFile(t, cleanPath, cleanWorkflow)
	runGit(t, fixture.Root, "add", "--", ".github/workflows/unchanged-clean.yml")

	config.WaiverFiles = []string{}
	writeJSONFile(t, filepath.Join(fixture.Root, ConfigPath), config)
	runGit(t, fixture.Root, "rm", "-q", "--", waiverPath)
	runGit(t, fixture.Root, "add", "--", ConfigPath)
	runGit(
		t, fixture.Root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
		"commit", "-qm", "remove trusted waiver",
	)
	withoutWaiver := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD"))
	blocked, err := Scan(ScanRequest{
		Mode: "full-ref", Root: fixture.Root, Candidate: withoutWaiver,
	}, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	if blocked.Decision.Outcome != "rejected" ||
		blocked.Decision.Counts.Blocking != 1 ||
		blocked.Decision.Counts.Waived != 0 ||
		ExitCode(blocked) != 1 {
		t.Fatalf("removing trusted waiver did not restore blocker: %#v", blocked.Decision)
	}
}

func TestWaivedFindingRenderersPreserveParityAndSuppressSafely(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	stageWorkflow(t, fixture, waiverTestPath, badWorkflow)
	envelope, err := Scan(ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	finding := envelope.Findings[0]
	waiver, evaluation := waiverForFinding(t, finding, envelope.Identity.Policy.PolicyDigest, fixture.Config.Repository)
	evaluation.Subjects[waiver.Path] = unchangedWaiverSubject(
		waiver.Path, waiver.ReviewedSubjectSHA256,
	)
	applied, references, err := ApplyDurableWaivers([]Finding{finding}, evaluation)
	if err != nil {
		t.Fatal(err)
	}
	envelope.Findings = applied
	envelope.Comparison = Comparison{
		Policy: "absolute-zero", Active: 0, Waived: 1, Waivers: references,
	}
	envelope.Decision = Decision{
		Outcome: "accepted-with-waivers", Authority: "local-advisory",
		Counts:             DecisionCounts{Findings: 1, Waived: 1},
		BlockingReferences: []string{},
	}
	if err := FinalizeRun(envelope); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"human", "json", "sarif"} {
		first, err := RenderRun(envelope, format)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		second, err := RenderRun(envelope, format)
		if err != nil || string(first) != string(second) {
			t.Fatalf("%s output was nondeterministic: %v", format, err)
		}
		text := string(first)
		if !strings.Contains(text, "accepted-with-waivers") ||
			!strings.Contains(text, waiver.ID) ||
			strings.Contains(text, waiver.Reason) ||
			strings.Contains(text, waiver.CompensatingControls[0]) {
			t.Fatalf("%s waiver parity/redaction failed: %s", format, text)
		}
		if format == "sarif" &&
			(!strings.Contains(text, `"suppressions"`) ||
				!strings.Contains(text, `"status":"accepted"`)) {
			t.Fatalf("SARIF suppression metadata missing: %s", text)
		}
	}
	sarifBytes, err := RenderRun(envelope, "sarif")
	if err != nil {
		t.Fatal(err)
	}
	sarifValue, err := ParseJSONStrict(sarifBytes)
	if err != nil {
		t.Fatal(err)
	}
	for _, testCase := range []struct {
		field string
		value string
	}{
		{"waiverId", "unsafe/id"},
		{"owner", "Security Team"},
	} {
		candidate := cloneJSONMap(t, sarifValue.(map[string]any))
		run := candidate["runs"].([]any)[0].(map[string]any)
		result := run["results"].([]any)[0].(map[string]any)
		suppression := result["suppressions"].([]any)[0].(map[string]any)
		suppression["properties"].(map[string]any)[testCase.field] = testCase.value
		if err := ValidateSARIF(candidate); AsGuardError(err).Code != "sarif-conformance-failed" {
			t.Fatalf("SARIF accepted unsafe %s: %v", testCase.field, err)
		}
	}
	candidate := cloneJSONMap(t, sarifValue.(map[string]any))
	run := candidate["runs"].([]any)[0].(map[string]any)
	run["properties"].(map[string]any)["waiverIds"] = []any{"unsafe/id"}
	if err := ValidateSARIF(candidate); AsGuardError(err).Code != "sarif-conformance-failed" {
		t.Fatalf("SARIF accepted unsafe run waiver ID: %v", err)
	}
	record := ErrorRecord(fail("execution", "process-timeout"))
	envelope.Errors = []GuardErrorRecord{record}
	envelope.Decision.Outcome = "error"
	envelope.Decision.Counts.Errors = 1
	envelope.Decision.BlockingReferences = []string{record.ID}
	if err := FinalizeRun(envelope); err != nil || ExitCode(envelope) != 2 {
		t.Fatalf("execution error did not retain precedence over waiver: %v %#v", err, envelope.Decision)
	}
	envelope.Findings[0].Waiver.Owner = "ghp_abcdefghijklmnopqrstuvwxyz123456"
	envelope.Comparison.Waivers[0].Owner = "ghp_abcdefghijklmnopqrstuvwxyz123456"
	for _, format := range []string{"human", "json", "sarif"} {
		if output, err := RenderRun(envelope, format); AsGuardError(err).Code != "evidence-redaction-failed" ||
			bytes.Contains(output, []byte("ghp_")) {
			t.Fatalf("%s unsafe waiver owner was rendered: %v %q", format, err, output)
		}
	}
}

func waiverTestValues(t *testing.T) (Finding, DurableWaiver, WaiverEvaluation) {
	t.Helper()
	routeDigest := SHA256([]byte("exact-semantic-route"))
	fingerprint, err := ZizmorFingerprint("dangerous-triggers", waiverTestPath, routeDigest)
	if err != nil {
		t.Fatal(err)
	}
	subjectDigest := SHA256([]byte("reviewed subject bytes"))
	policyDigest := SHA256([]byte("governing policy"))
	evidenceDigest, err := DigestJSON(map[string]any{
		"ruleId": "dangerous-triggers", "path": waiverTestPath,
		"routeDigest": routeDigest,
	})
	if err != nil {
		t.Fatal(err)
	}
	repository := RepositoryPolicyIdentity{
		Provider: "github", NumericID: "123", NodeID: "R_test",
		CanonicalSlug: "example/repository", ObjectFormat: "sha1",
	}
	finding := Finding{
		Kind: "security-guard/finding", Version: 1, FingerprintVersion: 1,
		Fingerprint: fingerprint, AdapterID: "zizmor", AdapterVersion: ZizmorVersion,
		RuleID: "dangerous-triggers", Category: "workflow-analysis",
		Severity: "high", Confidence: "high", Title: "zizmor rule dangerous-triggers",
		Message:   "Workflow analysis reported rule dangerous-triggers.",
		Locations: []FindingLocation{{Path: waiverTestPath, StartLine: 1, StartColumn: 1}},
		Scope:     []string{waiverTestPath},
		Identity:  map[string]any{"kind": "zizmor/source", "routeDigest": routeDigest},
		Evidence: map[string]string{
			"kind": "redacted-normalized", "sha256": evidenceDigest,
		},
		RuleEvidence: &RuleEvidence{
			Kind: DangerousTriggersEvidence, SemanticDigest: routeDigest,
		},
		ComparisonState: "new", Disposition: "blocking",
	}
	policyID := "reviewed-dangerous-trigger"
	controls := []string{
		"Candidate content is never loaded or executed by this workflow.",
		"Token permissions remain read-only and independently reviewed.",
	}
	waiver := DurableWaiver{
		Kind: "security-guard/durable-waiver", Version: 1,
		ID: "reviewed-workflow-exception", GrantType: "durable-trusted-base",
		Repository: repository, AdapterID: "zizmor", AdapterVersion: ZizmorVersion,
		RuleID: finding.RuleID, Category: finding.Category, Fingerprint: fingerprint,
		SemanticSubject: SemanticSubject{Kind: "zizmor/source", Digest: routeDigest},
		Path:            waiverTestPath, Scope: []string{waiverTestPath},
		ReviewedSubjectSHA256: subjectDigest, PolicyDigest: policyDigest,
		Owner: "security-platform-team",
		Approver: WaiverApprover{
			Identity:  "independent-security-reviewer",
			Authority: "protected-independent-review",
		},
		Reason:               "The exact trusted workflow is non-exploitable under the listed controls.",
		CompensatingControls: controls, FollowUp: "SEC-1234",
		IssuedAt: "2026-11-01T00:00:00Z", ExpiresAt: "2026-12-01T00:00:00Z",
		HighSeverityPolicyID: &policyID,
	}
	highPolicy := HighSeverityWaiverPolicy{
		ID: policyID, AdapterID: "zizmor", AdapterVersion: ZizmorVersion,
		RuleID: finding.RuleID, Category: finding.Category,
		SemanticSubject:  waiver.SemanticSubject,
		RuleEvidenceKind: DangerousTriggersEvidence, Classification: "non-exploitable",
		CompensatingControls: append([]string{}, controls...),
	}
	evaluation := WaiverEvaluation{
		Repository: repository, PolicyDigest: policyDigest,
		EvaluationTime:         time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC),
		Waivers:                []DurableWaiver{waiver},
		HighSeverityExceptions: []HighSeverityWaiverPolicy{highPolicy},
		Subjects: map[string]WaiverSubjectState{
			waiverTestPath: unchangedWaiverSubject(waiverTestPath, subjectDigest),
		},
	}
	return finding, waiver, evaluation
}

func unchangedWaiverSubject(path, digest string) WaiverSubjectState {
	const objectID = "0123456789012345678901234567890123456789"
	return WaiverSubjectState{
		Path: path, BaseExists: true, BaseSHA256: digest,
		BaseMode: "100644", BaseObjectType: "blob", BaseObjectID: objectID,
		CandidateExists: true, CandidateSHA256: digest,
		CandidateMode: "100644", CandidateObjectType: "blob", CandidateObjectID: objectID,
	}
}

func waiverForFinding(
	t *testing.T,
	finding Finding,
	policyDigest string,
	repository RepositoryPolicyIdentity,
) (DurableWaiver, WaiverEvaluation) {
	t.Helper()
	semantic, ok := semanticSubjectForFinding(finding)
	if !ok {
		t.Fatal("finding has no semantic subject")
	}
	policyID := "render-dangerous-trigger"
	controls := []string{
		"Candidate content is never loaded or executed by this workflow.",
		"Token permissions remain read-only and independently reviewed.",
	}
	waiver := DurableWaiver{
		Kind: "security-guard/durable-waiver", Version: 1,
		ID: "render-reviewed-exception", GrantType: "durable-trusted-base",
		Repository: repository, AdapterID: finding.AdapterID,
		AdapterVersion: finding.AdapterVersion, RuleID: finding.RuleID,
		Category: finding.Category, Fingerprint: finding.Fingerprint,
		SemanticSubject: semantic, Path: finding.Locations[0].Path,
		Scope:                 append([]string{}, finding.Scope...),
		ReviewedSubjectSHA256: SHA256([]byte("reviewed render subject")),
		PolicyDigest:          policyDigest, Owner: "security-platform-team",
		Approver: WaiverApprover{
			Identity:  "independent-security-reviewer",
			Authority: "protected-independent-review",
		},
		Reason:               "The exact trusted workflow is non-exploitable under the listed controls.",
		CompensatingControls: controls, FollowUp: "SEC-5678",
		IssuedAt: "2026-11-01T00:00:00Z", ExpiresAt: "2026-12-01T00:00:00Z",
		HighSeverityPolicyID: &policyID,
	}
	return waiver, WaiverEvaluation{
		Repository: repository, PolicyDigest: policyDigest,
		EvaluationTime: time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC),
		Waivers:        []DurableWaiver{waiver},
		HighSeverityExceptions: []HighSeverityWaiverPolicy{{
			ID: policyID, AdapterID: finding.AdapterID,
			AdapterVersion: finding.AdapterVersion, RuleID: finding.RuleID,
			Category: finding.Category, SemanticSubject: semantic,
			RuleEvidenceKind: DangerousTriggersEvidence,
			Classification:   "non-exploitable", CompensatingControls: controls,
		}},
		Subjects: map[string]WaiverSubjectState{},
	}
}

func cloneJSONMap(t *testing.T, value map[string]any) map[string]any {
	t.Helper()
	encoded, err := CanonicalJSON(value)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseJSONStrict(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.(map[string]any)
}

func fixturePolicyDigest(t *testing.T, root string, config Config) string {
	t.Helper()
	lockBytes, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(config.LockFile)))
	if err != nil {
		t.Fatal(err)
	}
	lock, err := DecodeSchemaStrict[ToolLock]("tool-lock", lockBytes)
	if err != nil {
		t.Fatal(err)
	}
	definitionPath := config.AdapterDefinitionPaths[0]
	definitionBytes, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(definitionPath)))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := DigestJSON(map[string]any{
		"config": config, "lock": lock, "schemas": SchemaIDs,
		"adapterDefinitions": []map[string]string{{
			"path": definitionPath, "sha256": SHA256(definitionBytes),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return digest
}
