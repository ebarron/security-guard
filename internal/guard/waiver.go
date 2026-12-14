package guard

import (
	"sort"
	"strings"
	"time"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

type WaiverSubjectState struct {
	Path                string
	BaseExists          bool
	BaseSHA256          string
	BaseMode            string
	BaseObjectType      string
	BaseObjectID        string
	CandidateExists     bool
	CandidateSHA256     string
	CandidateMode       string
	CandidateObjectType string
	CandidateObjectID   string
	CandidateChanged    bool
}

type WaiverEvaluation struct {
	Repository             RepositoryPolicyIdentity
	PolicyDigest           string
	EvaluationTime         time.Time
	Waivers                []DurableWaiver
	HighSeverityExceptions []HighSeverityWaiverPolicy
	Subjects               map[string]WaiverSubjectState
}

func validateDurableWaiver(
	waiver DurableWaiver,
	policyDigest string,
	repository RepositoryPolicyIdentity,
	policy WaiverPolicy,
) error {
	if waiver.Kind != "security-guard/durable-waiver" || waiver.Version != 1 ||
		waiver.GrantType != "durable-trusted-base" {
		return fail("config", "schema-validation-failed")
	}
	if waiver.PolicyDigest != policyDigest {
		return fail("trust", "waiver-policy-mismatch")
	}
	if waiver.Repository != repository {
		return fail("trust", "waiver-repository-mismatch")
	}
	if !authorizedApprover(waiver.Approver, policy.AuthorizedApprovers) {
		return fail("trust", "waiver-approval-unauthorized")
	}
	issuedAt, issuedOK := canonicalWaiverTime(waiver.IssuedAt)
	expiresAt, expiresOK := canonicalWaiverTime(waiver.ExpiresAt)
	if !issuedOK || !expiresOK || !expiresAt.After(issuedAt) ||
		expiresAt.Sub(issuedAt) > MaxWaiverValidity {
		return fail("trust", "waiver-validity-invalid")
	}
	path, err := SafeRepositoryPath(waiver.Path)
	if err != nil || path != waiver.Path || wildcardBinding(path) ||
		isProtectedPolicyPath(path, nil) {
		return fail("trust", "waiver-path-invalid")
	}
	scope, err := StableUnique(append([]string{}, waiver.Scope...))
	if err != nil || !equalStrings(scope, waiver.Scope) || !containsString(scope, waiver.Path) {
		return fail("trust", "waiver-path-invalid")
	}
	for _, name := range scope {
		safe, err := SafeRepositoryPath(name)
		if err != nil || safe != name || wildcardBinding(name) {
			return fail("trust", "waiver-path-invalid")
		}
	}
	if waiver.SemanticSubject.Kind == "" ||
		!requireHex(waiver.SemanticSubject.Digest, 64) ||
		!requireHex(waiver.Fingerprint, 64) ||
		!requireHex(waiver.ReviewedSubjectSHA256, 64) ||
		(waiver.EvidenceSHA256 != "" && !requireHex(waiver.EvidenceSHA256, 64)) ||
		!safeWaiverIdentifier(waiver.ID) ||
		!safeWaiverIdentifier(waiver.Owner) ||
		!safeWaiverIdentifier(waiver.Approver.Identity) ||
		!safeWaiverIdentifier(waiver.Approver.Authority) ||
		!safeWaiverText(waiver.Reason, 20, 2000) ||
		!safeWaiverReference(waiver.FollowUp) ||
		len(waiver.CompensatingControls) == 0 ||
		len(waiver.CompensatingControls) > 32 {
		return fail("trust", "waiver-content-invalid")
	}
	if wildcardBinding(waiver.ID) || wildcardBinding(waiver.Owner) ||
		wildcardBinding(waiver.Approver.Identity) ||
		wildcardBinding(waiver.Approver.Authority) ||
		wildcardBinding(waiver.FollowUp) {
		return fail("trust", "waiver-content-invalid")
	}
	controls := append([]string{}, waiver.CompensatingControls...)
	for _, control := range controls {
		if !safeWaiverText(control, 10, 500) {
			return fail("trust", "waiver-content-invalid")
		}
	}
	sortedControls, err := stableUniqueStrings(controls)
	if err != nil || !equalStrings(sortedControls, controls) {
		return fail("trust", "waiver-content-invalid")
	}
	if forbiddenWaiverClass(waiver.AdapterID, waiver.Category, waiver.RuleID) {
		return fail("trust", "waiver-class-forbidden")
	}
	if waiver.HighSeverityPolicyID != nil &&
		!safeWaiverIdentifier(*waiver.HighSeverityPolicyID) {
		return fail("trust", "waiver-content-invalid")
	}
	if err := assertNoSensitiveValue(WaiverReference{
		ID: waiver.ID, ExpiresAt: waiver.ExpiresAt, Owner: waiver.Owner,
	}); err != nil {
		return fail("trust", "waiver-content-invalid")
	}
	return nil
}

func validateWaiverSet(waivers []DurableWaiver) error {
	ids := map[string]bool{}
	fingerprints := map[string]bool{}
	for _, waiver := range waivers {
		if ids[waiver.ID] {
			return fail("trust", "waiver-duplicate")
		}
		ids[waiver.ID] = true
		if fingerprints[waiver.Fingerprint] {
			return fail("trust", "waiver-conflict")
		}
		fingerprints[waiver.Fingerprint] = true
	}
	return nil
}

func ApplyDurableWaivers(findings []Finding, evaluation WaiverEvaluation) ([]Finding, []WaiverReference, error) {
	if evaluation.EvaluationTime.IsZero() {
		return nil, nil, fail("config", "invalid-evaluation-time")
	}
	waiversByFingerprint := make(map[string]DurableWaiver, len(evaluation.Waivers))
	for _, waiver := range evaluation.Waivers {
		waiversByFingerprint[waiver.Fingerprint] = waiver
	}
	output := append([]Finding{}, findings...)
	applied := make([]WaiverReference, 0)
	for index := range output {
		finding := &output[index]
		waiver, ok := waiversByFingerprint[finding.Fingerprint]
		if !ok || !waiverMatchesFinding(waiver, *finding, evaluation) {
			continue
		}
		reference := WaiverReference{
			ID: waiver.ID, ExpiresAt: waiver.ExpiresAt, Owner: waiver.Owner,
		}
		finding.Disposition = "waived"
		finding.Waiver = &reference
		applied = append(applied, reference)
	}
	sort.Slice(applied, func(i, j int) bool { return applied[i].ID < applied[j].ID })
	return output, applied, nil
}

func waiverMatchesFinding(waiver DurableWaiver, finding Finding, evaluation WaiverEvaluation) bool {
	if waiver.Repository != evaluation.Repository ||
		waiver.PolicyDigest != evaluation.PolicyDigest ||
		waiver.AdapterID != finding.AdapterID ||
		waiver.AdapterVersion != finding.AdapterVersion ||
		waiver.RuleID != finding.RuleID ||
		waiver.Category != finding.Category ||
		waiver.Fingerprint != finding.Fingerprint ||
		finding.Disposition != "blocking" ||
		finding.Waiver != nil ||
		forbiddenWaiverClass(finding.AdapterID, finding.Category, finding.RuleID) {
		return false
	}
	issuedAt, issuedOK := canonicalWaiverTime(waiver.IssuedAt)
	expiresAt, expiresOK := canonicalWaiverTime(waiver.ExpiresAt)
	now := evaluation.EvaluationTime.UTC()
	if !issuedOK || !expiresOK || now.Before(issuedAt) || !now.Before(expiresAt) {
		return false
	}
	semantic, ok := semanticSubjectForFinding(finding)
	if !ok || semantic != waiver.SemanticSubject ||
		len(finding.Locations) == 0 ||
		finding.Locations[0].Path != waiver.Path ||
		!equalStrings(finding.Scope, waiver.Scope) {
		return false
	}
	if waiver.EvidenceSHA256 != "" {
		if finding.Evidence["sha256"] != waiver.EvidenceSHA256 {
			return false
		}
	} else {
		if finding.AdapterID != "zizmor" {
			return false
		}
		expectedEvidence, err := DigestJSON(map[string]any{
			"ruleId": finding.RuleID, "path": waiver.Path,
			"routeDigest": waiver.SemanticSubject.Digest,
		})
		if err != nil || finding.Evidence["sha256"] != expectedEvidence {
			return false
		}
	}
	for _, location := range finding.Locations {
		if location.Path != waiver.Path {
			return false
		}
	}
	subject, ok := evaluation.Subjects[waiver.Path]
	if !ok || subject.Path != waiver.Path ||
		!subject.BaseExists || !subject.CandidateExists ||
		subject.CandidateChanged ||
		subject.BaseMode != subject.CandidateMode ||
		(subject.BaseMode != "100644" && subject.BaseMode != "100755") ||
		subject.BaseObjectType != "blob" || subject.CandidateObjectType != "blob" ||
		!validWaiverObjectID(subject.BaseObjectID, evaluation.Repository.ObjectFormat) ||
		subject.BaseObjectID != subject.CandidateObjectID ||
		subject.BaseSHA256 != waiver.ReviewedSubjectSHA256 ||
		subject.CandidateSHA256 != waiver.ReviewedSubjectSHA256 ||
		subject.BaseSHA256 != subject.CandidateSHA256 {
		return false
	}
	return eligibleWaiverSeverity(waiver, finding, evaluation.HighSeverityExceptions)
}

func validWaiverObjectID(value, objectFormat string) bool {
	return validObjectIDForFormat(value, objectFormat)
}

func eligibleWaiverSeverity(
	waiver DurableWaiver,
	finding Finding,
	highPolicies []HighSeverityWaiverPolicy,
) bool {
	switch finding.Severity {
	case "critical":
		return false
	case "high":
		if finding.RuleEvidence == nil ||
			finding.RuleEvidence.SemanticDigest != waiver.SemanticSubject.Digest ||
			waiver.HighSeverityPolicyID == nil {
			return false
		}
		for _, policy := range highPolicies {
			if policy.ID == *waiver.HighSeverityPolicyID &&
				policy.AdapterID == finding.AdapterID &&
				policy.AdapterVersion == finding.AdapterVersion &&
				policy.RuleID == finding.RuleID &&
				policy.Category == finding.Category &&
				policy.SemanticSubject == waiver.SemanticSubject &&
				policy.RuleEvidenceKind == finding.RuleEvidence.Kind &&
				policy.Classification == "non-exploitable" &&
				equalStrings(policy.CompensatingControls, waiver.CompensatingControls) {
				return true
			}
		}
		return false
	case "medium", "low", "note":
		return waiver.HighSeverityPolicyID == nil
	default:
		return false
	}
}

func semanticSubjectForFinding(finding Finding) (SemanticSubject, bool) {
	kind, ok := finding.Identity["kind"].(string)
	if !ok || kind == "" {
		return SemanticSubject{}, false
	}
	for _, key := range []string{"routeDigest", "subjectDigest", "contextDigest"} {
		if digest, ok := finding.Identity[key].(string); ok && requireHex(digest, 64) {
			return SemanticSubject{Kind: kind, Digest: digest}, true
		}
	}
	return SemanticSubject{}, false
}

func canonicalWaiverTime(value string) (time.Time, bool) {
	if !strings.HasSuffix(value, "Z") {
		return time.Time{}, false
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	return parsed, err == nil && parsed.UTC().Format(time.RFC3339Nano) == value
}

func authorizedApprover(approver WaiverApprover, allowed []WaiverApprover) bool {
	for _, candidate := range allowed {
		if candidate == approver {
			return true
		}
	}
	return false
}

func forbiddenWaiverClass(adapterID, category, ruleID string) bool {
	if adapterID == "security-guard" || ruleID == "policy-self-modification" {
		return true
	}
	switch category {
	case "secrets", "secret-scanning", "execution", "configuration", "config",
		"evidence", "tool", "scope", "freshness", "policy-integrity":
		return true
	}
	return strings.Contains(category, "secret")
}

func safeWaiverText(value string, minimum, maximum int) bool {
	if len(value) < minimum || len(value) > maximum ||
		strings.TrimSpace(value) != value ||
		!norm.NFC.IsNormalString(value) ||
		strings.Contains(value, "*") || strings.ContainsRune(value, 0) ||
		strings.Contains(value, "SUPER_SECRET_MARKER") ||
		strings.Contains(value, "SECURITY_GUARD_LEAK_CANARY") ||
		secretLikeString(value) {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func safeWaiverIdentifier(value string) bool {
	if len(value) < 3 || len(value) > 128 || secretLikeString(value) {
		return false
	}
	for index, character := range value {
		if (character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') ||
			(index > 0 && (character == '.' || character == '_' || character == '-')) {
			continue
		}
		return false
	}
	return true
}

func safeWaiverReference(value string) bool {
	if !safeWaiverText(value, 3, 128) || strings.ContainsAny(value, " \t\r\n") {
		return false
	}
	for index, character := range value {
		if (character >= 'A' && character <= 'Z') ||
			(character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') ||
			(index > 0 && (character == '.' || character == '_' || character == '-')) {
			continue
		}
		return false
	}
	return strings.Contains(value, "-")
}

func stableUniqueStrings(values []string) ([]string, error) {
	output := append([]string{}, values...)
	sort.Strings(output)
	for index := 1; index < len(output); index++ {
		if output[index-1] == output[index] {
			return nil, fail("trust", "waiver-content-invalid")
		}
	}
	return output, nil
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func wildcardBinding(value string) bool {
	return strings.ContainsAny(value, "*?[]")
}
