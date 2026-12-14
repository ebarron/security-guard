package guard

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ebarron/security-guard/schemas"
)

func TestStrictJSONRejectsDuplicateAndUnknownProperties(t *testing.T) {
	t.Parallel()
	if _, err := ParseJSONStrict([]byte(`{"a":1,"a":2}`)); AsGuardError(err).Code != "duplicate-json-key" {
		t.Fatalf("duplicate key: %v", err)
	}
	if _, err := ParseJSONStrict([]byte("{\"e\u0301\":1,\"é\":2}")); AsGuardError(err).Code != "duplicate-normalized-key" {
		t.Fatalf("normalized duplicate: %v", err)
	}
	data := []byte(`{
		"kind":"security-guard/config","version":1,"profile":"x","network":"deny",
		"lockFile":"lock.json","adapterDefinitionPaths":["adapter.json"],
		"repository":{"provider":"github","numericId":"1","nodeId":"R","canonicalSlug":"a/b","objectFormat":"sha1"},
		"subjectLimits":{"maxManifestEntries":1,"maxWorkflowFiles":1,"maxWorkflowBytes":1,"maxAggregateWorkflowBytes":1},
		"adapters":[],"unexpected":true}`)
	if _, err := DecodeStrict[Config](data); AsGuardError(err).Code != "schema-validation-failed" {
		t.Fatalf("unknown property: %v", err)
	}
}

func TestPathsRejectInvalidUTF8NonNFCAndCollisions(t *testing.T) {
	t.Parallel()
	if _, err := safePathBytes([]byte{0xff}); AsGuardError(err).Code != "invalid-utf8" {
		t.Fatalf("invalid UTF-8: %v", err)
	}
	if _, err := SafeRepositoryPath("e\u0301.yml"); AsGuardError(err).Code != "non-nfc-path" {
		t.Fatalf("non-NFC: %v", err)
	}
	for _, value := range []string{"../x", "/x", "a//b", "a\\b", "a/./b", "a/\x01"} {
		if _, err := SafeRepositoryPath(value); err == nil {
			t.Fatalf("unsafe path accepted: %q", value)
		}
	}
	if _, err := StableUnique([]string{"a", "a"}); AsGuardError(err).Code != "duplicate-path" {
		t.Fatalf("duplicate path: %v", err)
	}
}

func TestCanonicalJSONIsDeterministicAndNormalizesStrings(t *testing.T) {
	t.Parallel()
	first, err := CanonicalJSON(map[string]any{"z": 1, "a": "e\u0301"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := CanonicalJSON(map[string]any{"a": "é", "z": 1})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) || string(first) != `{"a":"é","z":1}` {
		t.Fatalf("canonical mismatch: %s / %s", first, second)
	}
}

func TestOneZizmorAdapterRecordMatchesOriginMainGoldenBytes(t *testing.T) {
	record := AdapterRecord{
		ID: "zizmor", ProtocolVersion: 1,
		ExecutableSHA256: strings.Repeat("a", 64), ToolVersion: ZizmorVersion,
		ArgvDigest: strings.Repeat("b", 64), TimeoutMS: 120000,
		Network: "deny", RequestedScope: []string{".github/workflows/ci.yml"},
		ObservedScope: []string{".github/workflows/ci.yml"},
		Status:        "completed", DiagnosticCodes: []string{},
		TempObservation: "best-effort-advisory",
	}
	actual, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	expected := []byte(
		`{"id":"zizmor","protocolVersion":1,"executableSha256":"` +
			strings.Repeat("a", 64) +
			`","toolVersion":"1.32.0","argvDigest":"` +
			strings.Repeat("b", 64) +
			`","timeoutMs":120000,"network":"deny","requestedScope":[".github/workflows/ci.yml"],"observedScope":[".github/workflows/ci.yml"],"status":"completed","diagnosticCodes":[],"tempObservation":"best-effort-advisory"}`,
	)
	if !bytes.Equal(actual, expected) {
		t.Fatalf(
			"one-Zizmor adapter bytes drifted from origin/main\nactual: %s\nexpected: %s",
			actual, expected,
		)
	}
}

func TestOneZizmorNotInvokedArgvDigestMatchesOriginMain(t *testing.T) {
	actual, err := adapterNotInvokedArgvDigest("zizmor")
	if err != nil {
		t.Fatal(err)
	}
	const expected = "650a5d2691b76d8aa21da3849ccf3f81b9d110d7fdbdaf321bb60e52da500782"
	if actual != expected {
		t.Fatalf("not-invoked argv digest = %s, want %s", actual, expected)
	}
}

func TestGeneratedSchemasExactlyMatchPublishedFiles(t *testing.T) {
	t.Parallel()
	if err := schemas.VerifyPublished(); err != nil {
		t.Fatal(err)
	}
	generated, err := schemas.Generated()
	if err != nil {
		t.Fatal(err)
	}
	for name, expected := range generated {
		actual, err := os.ReadFile(filepath.Join("..", "..", "schemas", name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(actual, expected) {
			t.Fatalf("schema %s differs from Go source", name)
		}
	}
}

func TestPublishedExamplesValidateAgainstGoContract(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..", "examples")
	configBytes, err := os.ReadFile(filepath.Join(root, "config.fixture.json"))
	if err != nil {
		t.Fatal(err)
	}
	config, err := DecodeSchemaStrict[Config]("config", configBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateConfig(config); err != nil {
		t.Fatal(err)
	}
	lockBytes, err := os.ReadFile(filepath.Join(root, "tools.lock.fixture.json"))
	if err != nil {
		t.Fatal(err)
	}
	lock, err := DecodeSchemaStrict[ToolLock]("tool-lock", lockBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateToolLock(lock); err != nil {
		t.Fatal(err)
	}
	adapterBytes, err := os.ReadFile(filepath.Join(root, "zizmor.adapter.fixture.json"))
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := DecodeSchemaStrict[AdapterDefinition]("adapter-definition", adapterBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateAdapterDefinition(adapter); err != nil {
		t.Fatal(err)
	}
	waiverBytes, err := os.ReadFile(filepath.Join(root, "waiver.fixture.json"))
	if err != nil {
		t.Fatal(err)
	}
	waiver, err := DecodeSchemaStrict[DurableWaiver]("waiver", waiverBytes)
	if err != nil {
		t.Fatal(err)
	}
	policy := WaiverPolicy{
		MaxValidityDays:        MaxWaiverValidityDays,
		AuthorizedApprovers:    []WaiverApprover{waiver.Approver},
		HighSeverityExceptions: []HighSeverityWaiverPolicy{},
	}
	if err := validateDurableWaiver(
		waiver, waiver.PolicyDigest, waiver.Repository, policy,
	); err != nil {
		t.Fatal(err)
	}
}

func TestPublishedMultiAdapterExamplesValidateAgainstGoContract(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..", "examples")
	configBytes, err := os.ReadFile(filepath.Join(root, "config.multi-adapter.fixture.json"))
	if err != nil {
		t.Fatal(err)
	}
	config, err := DecodeSchemaStrict[Config]("config", configBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateConfig(config); err != nil {
		t.Fatal(err)
	}
	lockBytes, err := os.ReadFile(filepath.Join(root, "tools.multi.lock.fixture.json"))
	if err != nil {
		t.Fatal(err)
	}
	lock, err := DecodeSchemaStrict[ToolLock]("tool-lock", lockBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateToolLock(lock); err != nil {
		t.Fatal(err)
	}
	definitionBytes, err := os.ReadFile(filepath.Join(root, "gitleaks.adapter.fixture.json"))
	if err != nil {
		t.Fatal(err)
	}
	definition, err := DecodeSchemaStrict[AdapterDefinition]("adapter-definition", definitionBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateAdapterDefinition(definition); err != nil {
		t.Fatal(err)
	}
	gitleaksConfig, err := os.ReadFile(filepath.Join(root, "gitleaks.config.fixture.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := validateGitleaksConfig(gitleaksConfig); err != nil {
		t.Fatal(err)
	}
	history, err := os.ReadFile(filepath.Join(root, "gitleaks-history.fixture.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := validateGitleaksHistoryPolicy(
		history, time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC),
	); err != nil {
		t.Fatal(err)
	}
}

func TestToolLockRejectsDuplicatePlatformTuple(t *testing.T) {
	t.Parallel()
	platform := PlatformLock{
		OS: "darwin", Arch: "arm64", ArtifactURL: "https://example.invalid/a",
		ArtifactSHA256: strings.Repeat("a", 64), ArchiveMember: "zizmor",
		ExecutablePath: "zizmor", ExecutableSHA256: strings.Repeat("b", 64),
		VersionProbe: VersionProbe{Argv: []string{"--version"}, ExpectedStdout: "zizmor 1.32.0\n"},
	}
	lock := ToolLock{
		Kind: "security-guard/tool-lock", Version: 1,
		Tools: []Tool{{ID: "zizmor", Provider: "test", Version: ZizmorVersion, Platforms: []PlatformLock{platform, platform}}},
	}
	if err := validateToolLock(lock); AsGuardError(err).Code != "schema-validation-failed" {
		t.Fatalf("duplicate tuple: %v", err)
	}
}

func TestRuntimeSchemasRejectUnsafePathsAndUnknownAdapterProperties(t *testing.T) {
	t.Parallel()
	configBytes, err := os.ReadFile(filepath.Join("..", "..", "examples", "config.fixture.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, unsafe := range []string{"a//b", ".", "..", "a/..", "a/."} {
		value, err := ParseJSONStrict(configBytes)
		if err != nil {
			t.Fatal(err)
		}
		value.(map[string]any)["lockFile"] = unsafe
		encoded, err := CanonicalJSON(value)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeSchemaStrict[Config]("config", encoded); AsGuardError(err).Code != "schema-validation-failed" {
			t.Fatalf("schema accepted unsafe path %q: %v", unsafe, err)
		}
	}
	adapterBytes, err := os.ReadFile(filepath.Join("..", "..", "examples", "zizmor.adapter.fixture.json"))
	if err != nil {
		t.Fatal(err)
	}
	value, err := ParseJSONStrict(adapterBytes)
	if err != nil {
		t.Fatal(err)
	}
	value.(map[string]any)["unexpected"] = true
	encoded, err := CanonicalJSON(value)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeSchemaStrict[AdapterDefinition]("adapter-definition", encoded); AsGuardError(err).Code != "schema-validation-failed" {
		t.Fatalf("adapter definition accepted unknown property: %v", err)
	}
}

func TestToolLockRejectsDuplicatePlatformTupleWithDifferentArtifacts(t *testing.T) {
	t.Parallel()
	first := PlatformLock{
		OS: "linux", Arch: "amd64", ArtifactURL: "https://example.invalid/a",
		ArtifactSHA256: strings.Repeat("a", 64), ArchiveMember: "zizmor-a",
		ExecutablePath: "linux-a/zizmor", ExecutableSHA256: strings.Repeat("b", 64),
		VersionProbe: VersionProbe{Argv: []string{"--version"}, ExpectedStdout: "zizmor 1.32.0\n"},
	}
	second := first
	second.ArtifactURL = "https://example.invalid/b"
	second.ArtifactSHA256 = strings.Repeat("c", 64)
	second.ArchiveMember = "zizmor-b"
	second.ExecutablePath = "linux-b/zizmor"
	second.ExecutableSHA256 = strings.Repeat("d", 64)
	lock := ToolLock{
		Kind: "security-guard/tool-lock", Version: 1,
		Tools: []Tool{{ID: "zizmor", Provider: "test", Version: ZizmorVersion, Platforms: []PlatformLock{first, second}}},
	}
	encoded, err := CanonicalJSON(lock)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeSchemaStrict[ToolLock]("tool-lock", encoded)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateToolLock(decoded); AsGuardError(err).Code != "schema-validation-failed" {
		t.Fatalf("duplicate OS/architecture tuple with different artifacts was accepted: %v", err)
	}
}

func TestMalformedFinalEnvelopesFailRuntimeSchemas(t *testing.T) {
	t.Parallel()
	errorOutput, err := RenderError(fail("trust", "git-digest-required"), "scan-ci", "json", "unresolved")
	if err != nil {
		t.Fatal(err)
	}
	errorValue, err := ParseJSONStrict(errorOutput)
	if err != nil {
		t.Fatal(err)
	}
	errorValue.(map[string]any)["unexpected"] = true
	if err := schemas.Validate("error", errorValue); err == nil {
		t.Fatal("error envelope schema accepted an unknown property")
	}
	if err := FinalizeRun(&RunEnvelope{}); AsGuardError(err).Code != "schema-validation-failed" {
		t.Fatalf("malformed run envelope did not fail closed: %v", err)
	}
}

func TestCanonicalizationRejectsHugeNumbersAndUnsupportedValues(t *testing.T) {
	t.Parallel()
	if _, err := CanonicalJSON(json.Number("999999999999999999999999999999999999999999")); AsGuardError(err).Code != "non-finite-number" {
		t.Fatalf("huge integer was accepted: %v", err)
	}
	if _, err := DigestJSON(make(chan int)); AsGuardError(err).Code != "unsupported-json-value" {
		t.Fatalf("unsupported value reached digest: %v", err)
	}
}

func TestPrePolicyErrorsHaveHumanJSONSARIFParityAndRedaction(t *testing.T) {
	t.Parallel()
	for _, format := range []string{"human", "json", "sarif"} {
		output, err := RenderError(fail("trust", "git-digest-required"), "scan-ci", format, "unresolved")
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		text := string(output)
		if !strings.Contains(text, "error") || !strings.Contains(text, "git-digest-required") ||
			!strings.Contains(text, "unavailable") || strings.Contains(text, "/tmp/") {
			t.Fatalf("%s error parity/redaction failed: %s", format, text)
		}
		if format != "human" {
			var parsed any
			if err := json.Unmarshal(output, &parsed); err != nil {
				t.Fatalf("%s is not JSON: %v", format, err)
			}
		}
	}
}

func TestSARIFURIEncodingAndConformance(t *testing.T) {
	t.Parallel()
	path := ".github/workflows/a b#é.yml"
	uri := escapeSARIFPath(path)
	if uri != ".github/workflows/a%20b%23%C3%A9.yml" {
		t.Fatalf("unexpected URI: %s", uri)
	}
	colonURI := escapeSARIFPath("name:workflow.yml")
	if colonURI != "name%3Aworkflow.yml" || !safeSARIFURI(colonURI) ||
		!safeSARIFURI(uri) || safeSARIFURI("../escape.yml") ||
		safeSARIFURI("https://example.invalid/a") || safeSARIFURI("file:///private/workflow.yml") ||
		safeSARIFURI(`\\server\share\workflow.yml`) || safeSARIFURI("//server/share/workflow.yml") {
		t.Fatal("SARIF URI conformance check failed")
	}
}

func TestOfflineSARIFConformanceFixtures(t *testing.T) {
	t.Parallel()
	validBytes, err := os.ReadFile(filepath.Join("testdata", "sarif", "valid-finding.sarif.json"))
	if err != nil {
		t.Fatal(err)
	}
	validValue, err := ParseJSONStrict(validBytes)
	if err != nil {
		t.Fatal(err)
	}
	valid := validValue.(map[string]any)
	if err := schemas.Validate("sarif-2.1.0-profile", valid); err != nil {
		t.Fatalf("valid fixture failed embedded profile: %v", err)
	}
	if err := ValidateSARIF(valid); err != nil {
		t.Fatalf("valid fixture failed semantic conformance: %v", err)
	}
	type invalidCase struct {
		Name   string `json:"name"`
		Target string `json:"target"`
		Value  string `json:"value"`
	}
	invalidBytes, err := os.ReadFile(filepath.Join("testdata", "sarif", "invalid-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	cases, err := DecodeStrict[[]invalidCase](invalidBytes)
	if err != nil {
		t.Fatal(err)
	}
	for _, testCase := range cases {
		testCase := testCase
		t.Run(testCase.Name, func(t *testing.T) {
			copyBytes, err := CanonicalJSON(valid)
			if err != nil {
				t.Fatal(err)
			}
			copyValue, err := ParseJSONStrict(copyBytes)
			if err != nil {
				t.Fatal(err)
			}
			candidate := copyValue.(map[string]any)
			run := candidate["runs"].([]any)[0].(map[string]any)
			result := run["results"].([]any)[0].(map[string]any)
			switch testCase.Target {
			case "uri":
				location := result["locations"].([]any)[0].(map[string]any)
				physical := location["physicalLocation"].(map[string]any)
				physical["artifactLocation"].(map[string]any)["uri"] = testCase.Value
			case "fingerprint":
				result["partialFingerprints"].(map[string]any)["securityGuardFingerprint"] = testCase.Value
			case "top-level":
				candidate[testCase.Value] = true
			default:
				t.Fatalf("unknown fixture mutation target %q", testCase.Target)
			}
			if err := ValidateSARIF(candidate); AsGuardError(err).Code != "sarif-conformance-failed" {
				t.Fatalf("invalid fixture was accepted: %v", err)
			}
		})
	}
}

func TestPublicEvidenceRejectsNativeAndSecretFields(t *testing.T) {
	t.Parallel()
	for _, value := range []any{
		map[string]any{"stdout": "safe"},
		map[string]any{"message": "SECURITY_GUARD_LEAK_CANARY"},
		map[string]any{"path": "/tmp/private"},
	} {
		if err := AssertPublicEvidence(value); AsGuardError(err).Code != "evidence-redaction-failed" {
			t.Fatalf("public evidence accepted: %#v (%v)", value, err)
		}
	}
}

func TestScopeCompletenessRequiresExactSet(t *testing.T) {
	t.Parallel()
	requested := []string{".github/workflows/a.yml", ".github/workflows/b.yml"}
	if err := AssertScopeComplete(requested, []string{requested[0]}); AsGuardError(err).Code != "partial-scope" {
		t.Fatalf("partial scope accepted: %v", err)
	}
	if err := AssertScopeComplete(requested, []string{requested[1], requested[0]}); err != nil {
		t.Fatalf("same scope in different order rejected: %v", err)
	}
}

func TestEventEvidenceInsideRepositoryIsRejectedBeforeParsing(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	event := filepath.Join(root, "e")
	if err := os.WriteFile(event, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadEventEvidence(event, root, true); AsGuardError(err).Code != "event-file-inside-repository" {
		t.Fatalf("inside event accepted: %v", err)
	}
}
