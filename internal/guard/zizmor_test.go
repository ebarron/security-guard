package guard

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ebarron/security-guard/schemas"
)

func TestZizmorCleanFindingPerFileAndRedaction(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	if err := schemas.Validate("config", fixture.Config); err != nil {
		t.Fatalf("diagnostic config schema: %v", err)
	}
	_, _, policy, err := commandPolicy(fixture.Root, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	tool, err := VerifyLockedZizmor(policy, fixture.Runtime.Config)
	if err != nil {
		t.Fatal(err)
	}
	defer tool.Cleanup()
	subject := t.TempDir()
	paths := []string{
		".github/workflows/finding-one.yml",
		".github/workflows/secret-finding-two.yml",
	}
	for _, name := range paths {
		writeFile(t, filepath.Join(subject, filepath.FromSlash(name)), badWorkflow)
	}
	run, err := RunZizmor(tool, policy.AdapterDefinitions["zizmor"], subject, paths, defaultTestLimits(), map[string]any{"test": true})
	if err != nil {
		t.Fatal(err)
	}
	if run.Response.Status != "completed" || len(run.Response.Findings) != 2 ||
		len(run.Response.ObservedScope) != 2 {
		t.Fatalf("per-file scope not independently observed: %#v", run.Response)
	}
	output, err := CanonicalJSON(run.Response)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(output), "SUPER_SECRET") || strings.Contains(string(output), "LEAK_CANARY") ||
		strings.Contains(string(output), subject) {
		t.Fatalf("native content or host path leaked: %s", output)
	}
}

func TestZizmorResourceLimitsUseOneAggregateDeadline(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	_, _, policy, err := commandPolicy(fixture.Root, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	tool, err := VerifyLockedZizmor(policy, fixture.Runtime.Config)
	if err != nil {
		t.Fatal(err)
	}
	defer tool.Cleanup()
	subject := t.TempDir()
	runCase := func(name string, paths []string, limits AdapterLimits, expected string) {
		t.Helper()
		for _, path := range paths {
			writeFile(t, filepath.Join(subject, filepath.FromSlash(path)), cleanWorkflow)
		}
		_, err := RunZizmor(tool, policy.AdapterDefinitions["zizmor"], subject, paths, limits, map[string]any{"case": name})
		if AsGuardError(err).Code != expected {
			t.Fatalf("%s: expected %s, got %v", name, expected, err)
		}
	}
	deadline := defaultTestLimits()
	deadline.TimeoutMS = 120
	runCase("aggregate deadline",
		[]string{".github/workflows/slow-one.yml", ".github/workflows/slow-two.yml"},
		deadline, "process-timeout")
	output := defaultTestLimits()
	output.MaxOutputBytes = 1024
	runCase("output", []string{".github/workflows/output.yml"}, output, "process-output-limit")
	for range 5 {
		runCase("fast output", []string{".github/workflows/fast-output.yml"}, output, "process-output-limit")
	}
	temp := defaultTestLimits()
	temp.MaxTempBytes = 1024
	runCase("temp", []string{".github/workflows/temp.yml"}, temp, "process-temp-limit")
	for range 5 {
		runCase("fast temp", []string{".github/workflows/fast-temp.yml"}, temp, "process-temp-limit")
	}
	findings := defaultTestLimits()
	findings.MaxFindings = 2
	runCase("findings", []string{".github/workflows/many.yml"}, findings, "finding-limit-exceeded")
	argv := defaultTestLimits()
	argv.MaxArgBytes = 64
	runCase("argv", []string{".github/workflows/clean.yml"}, argv, "arg-limit-exceeded")
}

func TestZizmorRejectsMalformedDuplicateAndExitMismatch(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	_, _, policy, err := commandPolicy(fixture.Root, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	tool, err := VerifyLockedZizmor(policy, fixture.Runtime.Config)
	if err != nil {
		t.Fatal(err)
	}
	defer tool.Cleanup()
	subject := t.TempDir()
	cases := map[string]string{
		"malformed.yml":       "zizmor-malformed-output",
		"duplicate.yml":       "duplicate-json-key",
		"wrong-exit.yml":      "zizmor-exit-output-mismatch",
		"unknown-finding.yml": "zizmor-incompatible-output",
	}
	for name, expected := range cases {
		path := ".github/workflows/" + name
		writeFile(t, filepath.Join(subject, filepath.FromSlash(path)), cleanWorkflow)
		_, err := RunZizmor(tool, policy.AdapterDefinitions["zizmor"], subject, []string{path}, defaultTestLimits(), map[string]any{"case": name})
		if AsGuardError(err).Code != expected {
			t.Fatalf("%s: expected %s, got %v", name, expected, err)
		}
	}
}

func TestZizmor132SanitizedLocationVariants(t *testing.T) {
	subject := t.TempDir()
	requested := ".github/workflows/fixture.yml"
	fingerprints := map[string]bool{}
	for _, fixtureName := range []string{"location-normal.json", "location-key-only.json", "location-subfeature.json"} {
		bytes, err := os.ReadFile(filepath.Join("testdata", "zizmor-1.32.0", fixtureName))
		if err != nil {
			t.Fatal(err)
		}
		bytes = []byte(strings.ReplaceAll(string(bytes), "__SUBJECT__", filepath.ToSlash(subject)))
		value, err := ParseJSONStrict(bytes)
		if err != nil {
			t.Fatalf("%s: %v", fixtureName, err)
		}
		value.(map[string]any)["url"] = "https://docs.zizmor.sh/native?secret=LEAK_CANARY#fragment"
		finding, err := normalizeZizmorFinding(value, 0, subject, requested, ZizmorVersion)
		if err != nil {
			t.Fatalf("%s: %v", fixtureName, err)
		}
		expectedHelp := "https://docs.zizmor.sh/audits/#" + finding.RuleID
		if finding.Locations[0].Path != requested || !requireHex(finding.Fingerprint, 64) ||
			finding.HelpURI == nil || *finding.HelpURI != expectedHelp {
			t.Fatalf("%s normalized incorrectly: %#v", fixtureName, finding)
		}
		if fingerprints[finding.Fingerprint] {
			t.Fatalf("%s collided with another feature/route variant", fixtureName)
		}
		fingerprints[finding.Fingerprint] = true
	}
}

func TestZizmorPrimaryLocationIdentityIsUnambiguousAndOrderIndependent(t *testing.T) {
	subject := t.TempDir()
	requested := ".github/workflows/fixture.yml"
	bytes, err := os.ReadFile(filepath.Join("testdata", "zizmor-1.32.0", "location-normal.json"))
	if err != nil {
		t.Fatal(err)
	}
	bytes = []byte(strings.ReplaceAll(string(bytes), "__SUBJECT__", filepath.ToSlash(subject)))
	parse := func() map[string]any {
		t.Helper()
		value, err := ParseJSONStrict(bytes)
		if err != nil {
			t.Fatal(err)
		}
		return value.(map[string]any)
	}

	first := parse()
	primary := first["locations"].([]any)[0].(map[string]any)
	hidden := cloneJSONMap(t, primary)
	hidden["symbolic"].(map[string]any)["kind"] = "Hidden"
	first["locations"] = []any{hidden, primary}
	findingOne, err := normalizeZizmorFinding(first, 0, subject, requested, ZizmorVersion)
	if err != nil {
		t.Fatal(err)
	}
	second := parse()
	primary = second["locations"].([]any)[0].(map[string]any)
	hidden = cloneJSONMap(t, primary)
	hidden["symbolic"].(map[string]any)["kind"] = "Hidden"
	second["locations"] = []any{primary, hidden}
	findingTwo, err := normalizeZizmorFinding(second, 0, subject, requested, ZizmorVersion)
	if err != nil {
		t.Fatal(err)
	}
	if findingOne.Fingerprint != findingTwo.Fingerprint {
		t.Fatal("native location reordering changed the stable finding identity")
	}
	malformedRelated := parse()
	primary = malformedRelated["locations"].([]any)[0].(map[string]any)
	hidden = cloneJSONMap(t, primary)
	hidden["symbolic"].(map[string]any)["kind"] = "Related"
	hidden["concrete"].(map[string]any)["location"].(map[string]any)["start_point"].(map[string]any)["row"] = "0"
	malformedRelated["locations"] = []any{primary, hidden}
	if _, err := normalizeZizmorFinding(malformedRelated, 0, subject, requested, ZizmorVersion); AsGuardError(err).Code != "zizmor-region-invalid" {
		t.Fatalf("malformed non-primary location was not rejected: %v", err)
	}

	multiple := parse()
	primary = multiple["locations"].([]any)[0].(map[string]any)
	multiple["locations"] = []any{primary, cloneJSONMap(t, primary)}
	if _, err := normalizeZizmorFinding(multiple, 0, subject, requested, ZizmorVersion); AsGuardError(err).Code != "zizmor-primary-location-ambiguous" {
		t.Fatalf("multiple primary locations were not rejected: %v", err)
	}
	missing := parse()
	missing["locations"].([]any)[0].(map[string]any)["symbolic"].(map[string]any)["kind"] = "Related"
	if _, err := normalizeZizmorFinding(missing, 0, subject, requested, ZizmorVersion); AsGuardError(err).Code != "zizmor-primary-location-missing" {
		t.Fatalf("missing primary location was not rejected: %v", err)
	}
}

func TestZizmorRouteAndSubfeatureValuesAreTypedAndBounded(t *testing.T) {
	subject := t.TempDir()
	requested := ".github/workflows/fixture.yml"
	baseBytes, err := os.ReadFile(filepath.Join("testdata", "zizmor-1.32.0", "location-subfeature.json"))
	if err != nil {
		t.Fatal(err)
	}
	baseBytes = []byte(strings.ReplaceAll(string(baseBytes), "__SUBJECT__", filepath.ToSlash(subject)))
	cases := map[string]func(map[string]any){
		"key-number": func(symbolic map[string]any) {
			symbolic["route"] = map[string]any{"route": []any{map[string]any{"Key": json.Number("1")}}}
		},
		"empty-key": func(symbolic map[string]any) {
			symbolic["route"] = map[string]any{"route": []any{map[string]any{"Key": ""}}}
		},
		"index-string": func(symbolic map[string]any) {
			symbolic["route"] = map[string]any{"route": []any{map[string]any{"Index": "0"}}}
		},
		"negative-index": func(symbolic map[string]any) {
			symbolic["route"] = map[string]any{"route": []any{map[string]any{"Index": json.Number("-1")}}}
		},
		"fractional-index": func(symbolic map[string]any) {
			symbolic["route"] = map[string]any{"route": []any{map[string]any{"Index": json.Number("0.5")}}}
		},
		"oversized-index": func(symbolic map[string]any) {
			symbolic["route"] = map[string]any{"route": []any{map[string]any{"Index": json.Number("2147483648")}}}
		},
		"unknown-segment": func(symbolic map[string]any) {
			symbolic["route"] = map[string]any{"route": []any{map[string]any{"Arbitrary": "value"}}}
		},
		"multi-form-segment": func(symbolic map[string]any) {
			symbolic["route"] = map[string]any{"route": []any{map[string]any{"Key": "jobs", "Index": json.Number("0")}}}
		},
		"subfeature-after-string": func(symbolic map[string]any) {
			symbolic["feature_kind"].(map[string]any)["Subfeature"].(map[string]any)["after"] = "7"
		},
		"subfeature-raw-object": func(symbolic map[string]any) {
			symbolic["feature_kind"].(map[string]any)["Subfeature"].(map[string]any)["fragment"] = map[string]any{"Raw": map[string]any{}}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			value, err := ParseJSONStrict(baseBytes)
			if err != nil {
				t.Fatal(err)
			}
			object := value.(map[string]any)
			symbolic := object["locations"].([]any)[0].(map[string]any)["symbolic"].(map[string]any)
			mutate(symbolic)
			if _, err := normalizeZizmorFinding(object, 0, subject, requested, ZizmorVersion); AsGuardError(err).Code != "zizmor-incompatible-output" {
				t.Fatalf("malformed route value reached normalization: %v", err)
			}
		})
	}
}

func TestOptionalCachedZizmor132BehavioralParity(t *testing.T) {
	path := os.Getenv("SECURITY_GUARD_TEST_ZIZMOR")
	digest := os.Getenv("SECURITY_GUARD_TEST_ZIZMOR_SHA256")
	if path == "" && digest == "" {
		t.Skip("set SECURITY_GUARD_TEST_ZIZMOR and SECURITY_GUARD_TEST_ZIZMOR_SHA256 for offline real-tool parity")
	}
	if !filepath.IsAbs(path) || !requireHex(digest, 64) {
		t.Fatal("real-tool parity needs an absolute executable path and SHA-256")
	}
	bytes, err := os.ReadFile(path)
	if err != nil || SHA256(bytes) != digest {
		t.Fatal("approved Zizmor executable is unavailable or has the wrong digest")
	}
	captured, err := inspectExecutable(path, digest, false, true)
	if err != nil {
		t.Fatalf("cached behavioral binary: %v", err)
	}
	defer captured.Cleanup()
	t.Logf("behavioral parity only; cached executable sha256=%s (not authenticated release provenance)", digest)
	subject := t.TempDir()
	requested := ".github/workflows/fixture.yml"
	source, err := os.ReadFile(filepath.Join("testdata", "workflows", "template-injection.yml"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(subject, filepath.FromSlash(requested)), string(source))
	tool := &VerifiedTool{Executable: captured.Path, ExecutableSHA256: digest, ExecutableBytes: int64(len(bytes)), Version: ZizmorVersion}
	definition := AdapterDefinition{
		Kind: "security-guard/adapter-definition", Version: 1, ID: "zizmor", ProtocolVersion: 1,
		Native: NativeAdapter{ToolID: "zizmor", Version: ZizmorVersion, OutputFormat: "json-v1", CleanExitCode: 0, FindingExitCode: 14},
	}
	run, err := RunZizmor(tool, definition, subject, []string{requested}, defaultTestLimits(), map[string]any{"parity": "behavioral"})
	if err != nil {
		t.Fatalf("behavioral parity failed with %s: %v", AsGuardError(err).Code, err)
	}
	seen := map[string]bool{}
	for _, finding := range run.Response.Findings {
		seen[finding.RuleID] = true
	}
	if !seen["template-injection"] || !seen["excessive-permissions"] {
		t.Fatalf("cached 1.32.0 behavior did not match fixture expectations: %#v", seen)
	}
}

func TestProcessGroupCleanupAndMonitorExit(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	_, _, policy, err := commandPolicy(fixture.Root, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	tool, err := VerifyLockedZizmor(policy, fixture.Runtime.Config)
	if err != nil {
		t.Fatal(err)
	}
	defer tool.Cleanup()
	subject := t.TempDir()
	path := ".github/workflows/leak.yml"
	writeFile(t, filepath.Join(subject, filepath.FromSlash(path)), cleanWorkflow)
	before := runtime.NumGoroutine()
	limits := defaultTestLimits()
	limits.TimeoutMS = 100
	for range 3 {
		_, err := RunZizmor(tool, policy.AdapterDefinitions["zizmor"], subject, []string{path}, limits, map[string]any{"cleanup": true})
		if AsGuardError(err).Code != "process-timeout" {
			t.Fatalf("process-group cleanup run: %v", err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	after := runtime.NumGoroutine()
	if after > before+2 {
		t.Fatalf("monitor goroutines leaked: before=%d after=%d", before, after)
	}
}

func TestProcessGroupKillsClosedOutputChildAfterNormalExit(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	_, _, policy, err := commandPolicy(fixture.Root, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	tool, err := VerifyLockedZizmor(policy, fixture.Runtime.Config)
	if err != nil {
		t.Fatal(err)
	}
	defer tool.Cleanup()
	subject := t.TempDir()
	path := ".github/workflows/orphan.yml"
	input := filepath.Join(subject, filepath.FromSlash(path))
	writeFile(t, input, cleanWorkflow)
	before := runtime.NumGoroutine()
	if _, err := RunZizmor(tool, policy.AdapterDefinitions["zizmor"], subject, []string{path}, defaultTestLimits(), map[string]any{"cleanup": "normal"}); err != nil {
		t.Fatal(err)
	}
	pidBytes, err := os.ReadFile(input + ".pid")
	if err != nil {
		t.Fatalf("same-group child did not report its pid: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(pidBytes)))
	if err != nil || pid <= 0 {
		t.Fatalf("invalid child pid %q", pidBytes)
	}
	deadline := time.Now().Add(2 * time.Second)
	for syscall.Kill(pid, 0) == nil && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if err := syscall.Kill(pid, 0); err != syscall.ESRCH {
		t.Fatalf("same-process-group child survived normal parent completion: pid=%d err=%v", pid, err)
	}
	time.Sleep(20 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > before+2 {
		t.Fatalf("cleanup goroutines leaked: before=%d after=%d", before, after)
	}
}

func TestProcessGroupKillsClosedOutputChildAfterErrorExit(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	_, _, policy, err := commandPolicy(fixture.Root, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	tool, err := VerifyLockedZizmor(policy, fixture.Runtime.Config)
	if err != nil {
		t.Fatal(err)
	}
	defer tool.Cleanup()
	subject := t.TempDir()
	path := ".github/workflows/orphan-error.yml"
	input := filepath.Join(subject, filepath.FromSlash(path))
	writeFile(t, input, cleanWorkflow)
	_, err = RunZizmor(tool, policy.AdapterDefinitions["zizmor"], subject, []string{path}, defaultTestLimits(), map[string]any{"cleanup": "error"})
	if AsGuardError(err).Code != "zizmor-execution-failed" {
		t.Fatalf("error parent did not preserve typed failure: %v", err)
	}
	pidBytes, err := os.ReadFile(input + ".pid")
	if err != nil {
		t.Fatalf("same-group error child did not report its pid: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(pidBytes)))
	if err != nil || pid <= 0 {
		t.Fatalf("invalid child pid %q", pidBytes)
	}
	deadline := time.Now().Add(2 * time.Second)
	for syscall.Kill(pid, 0) == nil && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if err := syscall.Kill(pid, 0); err != syscall.ESRCH {
		t.Fatalf("same-process-group child survived error parent completion: pid=%d err=%v", pid, err)
	}
}

func TestAggregateTempBudgetIncludesFixedAndProcessUsage(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	_, _, policy, err := commandPolicy(fixture.Root, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	tool, err := VerifyLockedZizmor(policy, fixture.Runtime.Config)
	if err != nil {
		t.Fatal(err)
	}
	defer tool.Cleanup()
	runRoot, err := NewRunRoot()
	if err != nil {
		t.Fatal(err)
	}
	defer runRoot.Cleanup()
	if err := runRoot.SetLimit(2 * 1024 * 1024); err != nil {
		t.Fatal(err)
	}
	subject, err := runRoot.Subdir("subject")
	if err != nil {
		t.Fatal(err)
	}
	fixed := make([]byte, 1024*1024)
	if err := runRoot.ReserveKnown(int64(len(fixed))); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runRoot.Path, "fixed"), fixed, 0o600); err != nil {
		t.Fatal(err)
	}
	path := ".github/workflows/temp.yml"
	writeFile(t, filepath.Join(subject, filepath.FromSlash(path)), cleanWorkflow)
	limits := defaultTestLimits()
	limits.MaxTempBytes = 8 * 1024 * 1024
	_, err = RunZizmor(tool, policy.AdapterDefinitions["zizmor"], subject, []string{path}, limits, map[string]any{"aggregate": true}, runRoot)
	if AsGuardError(err).Code != "process-temp-limit" {
		t.Fatalf("fixed plus process bytes did not trip aggregate run-root budget: %v", err)
	}
}

func TestDetachedInheritedOutputCannotHangProcessWait(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	_, _, policy, err := commandPolicy(fixture.Root, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	tool, err := VerifyLockedZizmor(policy, fixture.Runtime.Config)
	if err != nil {
		t.Fatal(err)
	}
	defer tool.Cleanup()
	subject := t.TempDir()
	path := ".github/workflows/detached-pipe.yml"
	input := filepath.Join(subject, filepath.FromSlash(path))
	writeFile(t, input, cleanWorkflow)
	started := time.Now()
	_, err = RunZizmor(tool, policy.AdapterDefinitions["zizmor"], subject, []string{path}, defaultTestLimits(), map[string]any{"detached": true})
	if AsGuardError(err).Code != "process-tree-not-clean" {
		t.Fatalf("detached inherited pipe was not reported: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("detached inherited pipe stalled process wait for %s", elapsed)
	}
	pidBytes, readErr := os.ReadFile(input + ".pid")
	if readErr != nil {
		t.Fatalf("detached child did not report pid: %v", readErr)
	}
	pid, parseErr := strconv.Atoi(strings.TrimSpace(string(pidBytes)))
	if parseErr != nil || pid <= 0 {
		t.Fatalf("invalid detached pid %q", pidBytes)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
}

func TestRunRootLimitChecksExistingUnreservedUsage(t *testing.T) {
	runRoot, err := NewRunRoot()
	if err != nil {
		t.Fatal(err)
	}
	defer runRoot.Cleanup()
	if err := os.WriteFile(filepath.Join(runRoot.Path, "unreserved"), make([]byte, 2048), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runRoot.SetLimits(1024, 10); AsGuardError(err).Code != "process-temp-limit" {
		t.Fatalf("existing unreserved usage was ignored: %v", err)
	}
}

func TestExecutableDigestSymlinkVersionAndSwapBoundaries(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	if _, err := inspectExecutable(fixture.ToolPath, strings.Repeat("0", 64), false, true); AsGuardError(err).Code != "tool-checksum-mismatch" {
		t.Fatalf("wrong digest: %v", err)
	}
	symlink := filepath.Join(t.TempDir(), "zizmor")
	if err := os.Symlink(fixture.ToolPath, symlink); err != nil {
		t.Fatal(err)
	}
	if _, err := inspectExecutable(symlink, "", false, true); err == nil {
		t.Fatal("symlink executable was accepted")
	}
	oversized := filepath.Join(t.TempDir(), "oversized-zizmor")
	oversizedFile, err := os.OpenFile(oversized, os.O_CREATE|os.O_WRONLY, 0o500)
	if err != nil {
		t.Fatal(err)
	}
	if err := oversizedFile.Truncate(maxBootstrapRunBytes + 1); err != nil {
		_ = oversizedFile.Close()
		t.Fatal(err)
	}
	if err := oversizedFile.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := inspectExecutable(oversized, "", false, true); AsGuardError(err).Code != "tool-not-executable" {
		t.Fatalf("oversized executable was read: %v", err)
	}
	_, _, policy, err := commandPolicy(fixture.Root, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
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
	policy.Lock.Tools[0].Platforms[0].ExecutableSHA256 = SHA256(wrongVersion)
	if _, err := VerifyLockedZizmor(policy, fixture.Runtime.Config); AsGuardError(err).Code != "tool-version-mismatch" {
		t.Fatalf("wrong tool version: %v", err)
	}
	fakeBytes, err := os.ReadFile(fakeZizmorBinary)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(fixture.ToolPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.ToolPath, fakeBytes, 0o500); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(fixture.ToolPath, 0o500); err != nil {
		t.Fatal(err)
	}
	bytes, err := os.ReadFile(fixture.ToolPath)
	if err != nil {
		t.Fatal(err)
	}
	captured, err := inspectExecutable(fixture.ToolPath, SHA256(bytes), false, true)
	if err != nil {
		t.Fatal(err)
	}
	defer captured.Cleanup()
	if err := os.Chmod(fixture.ToolPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.ToolPath, []byte("#!/bin/sh\necho swapped\n"), 0o500); err != nil {
		t.Fatal(err)
	}
	result, err := RunProcess(context.Background(), captured.Path, []string{"--version"}, t.TempDir(), ProcessLimits{
		TerminationGrace: 20 * time.Millisecond, MaxOutputBytes: 1024,
		MaxTempBytes: 1024, MaxTempEntries: 100, MaxArgBytes: 1024,
	})
	if err != nil || string(result.Stdout) != "zizmor 1.32.0\n" {
		t.Fatalf("verified copy changed after source swap: %v %q", err, result.Stdout)
	}
}
