package guard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHumanJSONSARIFFindingDecisionAndExternalControlParity(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	stageWorkflow(t, fixture, ".github/workflows/a b#é.yml", badWorkflow)
	envelope, err := Scan(ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	if envelope.Decision.Outcome != "rejected" {
		t.Fatalf("expected rejection, got %s", envelope.Decision.Outcome)
	}
	human, err := RenderRun(envelope, "human")
	if err != nil {
		t.Fatal(err)
	}
	jsonOutput, err := RenderRun(envelope, "json")
	if err != nil {
		t.Fatal(err)
	}
	sarifOutput, err := RenderRun(envelope, "sarif")
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := envelope.Findings[0].Fingerprint
	for name, output := range map[string][]byte{"human": human, "json": jsonOutput, "sarif": sarifOutput} {
		text := string(output)
		if !strings.Contains(text, "rejected") || !strings.Contains(text, fingerprint) ||
			!strings.Contains(text, "not-observed") || !strings.Contains(text, "local-advisory") {
			t.Fatalf("%s parity failed: %s", name, text)
		}
	}
	if !strings.Contains(string(sarifOutput), ".github/workflows/a%20b%23%C3%A9.yml") {
		t.Fatalf("SARIF path was not URI encoded: %s", sarifOutput)
	}
	var jsonEnvelope RunEnvelope
	if err := json.Unmarshal(jsonOutput, &jsonEnvelope); err != nil {
		t.Fatal(err)
	}
	if jsonEnvelope.RunDigest != envelope.RunDigest ||
		jsonEnvelope.Decision.Counts != envelope.Decision.Counts {
		t.Fatal("JSON renderer changed canonical decision")
	}
	valid := runSARIF(envelope)
	mutate := func(change func(map[string]any)) {
		t.Helper()
		bytes, _ := CanonicalJSON(valid)
		parsed, err := ParseJSONStrict(bytes)
		if err != nil {
			t.Fatal(err)
		}
		candidate := parsed.(map[string]any)
		change(candidate)
		if err := ValidateSARIF(candidate); AsGuardError(err).Code != "sarif-conformance-failed" {
			t.Fatalf("malformed SARIF accepted: %v", err)
		}
	}
	mutate(func(candidate map[string]any) { candidate["unexpected"] = true })
	mutate(func(candidate map[string]any) {
		run := candidate["runs"].([]any)[0].(map[string]any)
		result := run["results"].([]any)[0].(map[string]any)
		location := result["locations"].([]any)[0].(map[string]any)
		physical := location["physicalLocation"].(map[string]any)
		physical["artifactLocation"].(map[string]any)["uri"] = "../escape.yml"
	})
	mutate(func(candidate map[string]any) {
		run := candidate["runs"].([]any)[0].(map[string]any)
		run["properties"].(map[string]any)["findingFingerprints"] = []any{strings.Repeat("0", 64)}
	})
}

func TestAdapterErrorsRenderAsErrorsNotCleanResults(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	stageWorkflow(t, fixture, ".github/workflows/clean.yml", cleanWorkflow)
	if err := os.Chmod(fixture.ToolPath, 0o777); err != nil {
		t.Fatal(err)
	}
	envelope, err := Scan(ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	if envelope.Decision.Outcome != "error" || ExitCode(envelope) != 2 ||
		len(envelope.Errors) != 1 || len(envelope.Findings) != 0 {
		t.Fatalf("adapter error was weakened: %#v", envelope.Decision)
	}
	for _, format := range []string{"human", "json", "sarif"} {
		output, err := RenderRun(envelope, format)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if !strings.Contains(string(output), envelope.Errors[0].Code) ||
			!strings.Contains(string(output), "error") ||
			!strings.Contains(string(output), "not-observed") {
			t.Fatalf("%s error parity failed: %s", format, output)
		}
		if format == "sarif" && strings.Contains(string(output), `"results":[{`) {
			t.Fatal("execution error became a SARIF security result")
		}
	}
}

func TestDoctorAndCanaryRemainTypedLocalAdvisoryEvidence(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	doctor, err := Doctor(fixture.Root, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	if doctor.Authority != "local-advisory" || doctor.Status != "ready" {
		t.Fatalf("doctor strengthened its authority: %#v", doctor)
	}
	if _, err := RenderDoctor(doctor, "json"); err != nil {
		t.Fatalf("typed doctor evidence rejected: %v", err)
	}
	canary, err := Canary(fixture.Root, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	if !canary.Passed || canary.Authority != "local-advisory" ||
		canary.CandidateScanned || len(canary.Cases) != 3 {
		t.Fatalf("canary evidence was incomplete or strengthened: %#v", canary)
	}
	if _, err := RenderCanary(canary, "sarif"); err != nil {
		t.Fatalf("typed canary evidence rejected: %v", err)
	}
}

func TestCLIUnsupportedAndCIPreconditionsUseRequestedEnvelopeFormat(t *testing.T) {
	for _, format := range []string{"human", "json", "sarif"} {
		var output strings.Builder
		exit := RunCLI([]string{"scan", "ci", "--format", format}, &output, false)
		if exit != 2 || !strings.Contains(output.String(), "invalid-ci-identity") ||
			!strings.Contains(output.String(), "unavailable") ||
			strings.Contains(output.String(), filepath.Clean("/tmp/private")) {
			t.Fatalf("%s CLI error envelope: exit=%d output=%s", format, exit, output.String())
		}
	}
}

func TestCLIHelpPrintsUsageAndExitsZero(t *testing.T) {
	cases := [][]string{
		{"--help"},
		{"-h"},
		{"doctor", "--help"},
		{"doctor", "-h"},
		{"scan", "--help"},
		{"scan", "-h"},
		{"scan", "fast", "--help"},
		{"scan", "fast", "-h"},
		{"scan", "full", "--help"},
		{"scan", "full", "-h"},
		{"scan", "ci", "--help"},
		{"scan", "ci", "-h"},
		{"canary", "--help"},
		{"canary", "-h"},
	}
	for _, argv := range cases {
		var output strings.Builder
		if exit := RunCLI(argv, &output, false); exit != 0 {
			t.Fatalf("%v help exit=%d output=%s", argv, exit, output.String())
		}
		if !strings.HasPrefix(output.String(), "usage: security-guard ") {
			t.Fatalf("%v did not print usage: %q", argv, output.String())
		}
		if len(argv) > 1 && argv[0] != "scan" &&
			!strings.Contains(output.String(), "summary-json") {
			t.Fatalf("%v did not advertise summary-json: %q", argv, output.String())
		}
		if len(argv) > 2 && argv[0] == "scan" && argv[1] != "ci" &&
			!strings.Contains(output.String(), "summary-json") {
			t.Fatalf("%v did not advertise summary-json: %q", argv, output.String())
		}
		if len(argv) > 2 && argv[0] == "scan" && argv[1] == "ci" &&
			strings.Contains(output.String(), "summary-json") {
			t.Fatalf("%v incorrectly advertised summary-json: %q", argv, output.String())
		}
	}
}

func TestCLIFullRequiresExactRefBeforeRuntimeBootstrap(t *testing.T) {
	t.Setenv("GIT_EXEC_PATH", "LEAK_CANARY")
	for _, argv := range [][]string{
		{"scan", "full"},
		{"scan", "full", "--ref", "HEAD"},
		{"scan", "full", "--candidate", strings.Repeat("a", 40)},
	} {
		var output strings.Builder
		exit := RunCLI(argv, &output, false)
		if exit != 2 || strings.Contains(output.String(), "forbidden-runtime-environment") ||
			(!strings.Contains(output.String(), "invalid-full-identity") &&
				!strings.Contains(output.String(), "unsupported-option")) {
			t.Fatalf("%v full identity did not fail before bootstrap: exit=%d output=%s", argv, exit, output.String())
		}
	}
}

func TestCLIInvalidOptionsRemainExitTwoInSelectedFormat(t *testing.T) {
	for _, format := range []string{"human", "json", "sarif"} {
		var output strings.Builder
		exit := RunCLI([]string{"doctor", "--format", format, "--bogus", "value"}, &output, false)
		if exit != 2 || !strings.Contains(output.String(), "unsupported-option") ||
			!strings.Contains(output.String(), "unavailable") {
			t.Fatalf("%s invalid option: exit=%d output=%s", format, exit, output.String())
		}
		if format != "human" {
			var value any
			if err := json.Unmarshal([]byte(output.String()), &value); err != nil {
				t.Fatalf("%s invalid option did not use selected JSON envelope: %v", format, err)
			}
		}
	}
}

func TestCLIPanicRecoveryIsFixedRedactedAndFormatAware(t *testing.T) {
	defer func() {
		cliPanicHook = nil
		cliRenderError = RenderError
	}()
	for _, format := range []string{"human", "json", "sarif"} {
		cliPanicHook = func() { panic("LEAK_CANARY /tmp/private panic text") }
		var output strings.Builder
		exit := RunCLI([]string{"doctor", "--format", format}, &output, false)
		text := output.String()
		if exit != 2 || !strings.Contains(text, "unexpected-error") ||
			!strings.Contains(text, "unavailable") ||
			strings.Contains(text, "LEAK_CANARY") || strings.Contains(text, "/tmp/private") ||
			strings.Contains(text, "panic text") {
			t.Fatalf("%s recovered panic unsafely: exit=%d output=%s", format, exit, text)
		}
		if format != "human" {
			var value any
			if err := json.Unmarshal([]byte(text), &value); err != nil {
				t.Fatalf("%s panic recovery was not valid JSON: %v", format, err)
			}
		}
	}
}

func TestCLIErrorRenderingPanicFallsBackToNonemptyStaticEnvelope(t *testing.T) {
	defer func() { cliRenderError = RenderError }()
	value, err := ParseJSONStrict([]byte(emergencyErrorJSON))
	if err != nil {
		t.Fatal(err)
	}
	object := value.(map[string]any)
	delete(object, "runDigest")
	digest, err := DigestJSON(object)
	if err != nil || digest != emergencyRunDigest {
		t.Fatalf("emergency error digest mismatch: digest=%s err=%v", digest, err)
	}
	cliRenderError = func(error, string, string, any) ([]byte, error) {
		panic("LEAK_CANARY /tmp/private")
	}
	for _, format := range []string{"human", "json", "sarif"} {
		var output strings.Builder
		exit := RunCLI([]string{"unknown", "--format", format}, &output, false)
		if exit != 2 || output.Len() == 0 ||
			!strings.Contains(output.String(), "unexpected-error") ||
			!strings.Contains(output.String(), "unavailable") ||
			!strings.Contains(output.String(), "not-observed") ||
			!strings.Contains(output.String(), emergencyRunDigest) ||
			strings.Contains(output.String(), "LEAK_CANARY") ||
			strings.Contains(output.String(), "/tmp/private") {
			t.Fatalf("%s unsafe emergency fallback: exit=%d output=%q", format, exit, output.String())
		}
		if format != "human" {
			var parsed any
			if err := json.Unmarshal([]byte(output.String()), &parsed); err != nil {
				t.Fatalf("%s emergency fallback is not JSON: %v", format, err)
			}
		}
		if format == "sarif" {
			var parsed map[string]any
			if err := json.Unmarshal([]byte(output.String()), &parsed); err != nil {
				t.Fatal(err)
			}
			if err := ValidateSARIF(parsed); err != nil {
				t.Fatalf("emergency SARIF failed local conformance: %v", err)
			}
		}
	}
}

type failingCLIWriter struct {
	limit int
}

func (writer failingCLIWriter) Write(value []byte) (int, error) {
	if len(value) > writer.limit {
		return writer.limit, nil
	}
	return len(value), nil
}

type panickingCLIWriter struct{}

func (panickingCLIWriter) Write([]byte) (int, error) {
	panic("LEAK_CANARY")
}

func TestCLIShortWritesFailClosed(t *testing.T) {
	if exit := RunCLI([]string{"--help"}, failingCLIWriter{limit: 1}, false); exit != 2 {
		t.Fatalf("help short write returned %d", exit)
	}
	if exit := RunCLI([]string{"unknown"}, failingCLIWriter{limit: 1}, false); exit != 2 {
		t.Fatalf("error short write returned %d", exit)
	}
	if exit := RunCLI([]string{"--help"}, panickingCLIWriter{}, false); exit != 2 {
		t.Fatalf("writer panic returned %d", exit)
	}
}

func TestCLIRejectsUnknownDispatchBeforeRuntimeBootstrap(t *testing.T) {
	t.Setenv("GIT_EXEC_PATH", "LEAK_CANARY")
	for _, argv := range [][]string{{"unknown"}, {"scan", "unknown"}} {
		var output strings.Builder
		exit := RunCLI(argv, &output, false)
		if exit != 2 || strings.Contains(output.String(), "forbidden-runtime-environment") ||
			!strings.Contains(output.String(), "unsupported-") {
			t.Fatalf("%v was not rejected before bootstrap: exit=%d output=%s", argv, exit, output.String())
		}
	}
}

func TestWaiverVerificationCommandRemainsExplicitlyUnsupported(t *testing.T) {
	var output strings.Builder
	exit := RunCLI([]string{"waivers", "verify", "--format", "json"}, &output, false)
	if exit != 2 || !strings.Contains(output.String(), "unsupported-command") ||
		!strings.Contains(output.String(), `"outcome":"error"`) {
		t.Fatalf("unsupported waiver verification was overstated: exit=%d output=%s", exit, output.String())
	}
}
