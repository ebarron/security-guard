package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func buildSecurityGuard(t *testing.T) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "security-guard")
	command := exec.Command("go", "build", "-o", binary, ".")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build command: %v\n%s", err, output)
	}
	return binary
}

func TestCommandHelpAndUnsupportedExitSemantics(t *testing.T) {
	binary := buildSecurityGuard(t)

	help := exec.Command(binary, "--help")
	helpOutput, err := help.Output()
	if err != nil {
		t.Fatalf("--help failed: %v", err)
	}
	usage := string(helpOutput)
	for _, command := range []string{"doctor", "scan", "canary"} {
		if !strings.Contains(usage, command) {
			t.Fatalf("--help omitted %q: %q", command, usage)
		}
	}
	for _, argv := range [][]string{
		{"doctor", "--help"},
		{"scan", "fast", "--help"},
		{"scan", "full", "--help"},
		{"canary", "--help"},
	} {
		help := exec.Command(binary, argv...)
		output, err := help.Output()
		if err != nil {
			t.Fatalf("%v failed: %v", argv, err)
		}
		if !strings.Contains(string(output), "summary-json") {
			t.Fatalf("%v omitted summary-json: %q", argv, output)
		}
	}
	ciHelp := exec.Command(binary, "scan", "ci", "--help")
	ciOutput, err := ciHelp.Output()
	if err != nil {
		t.Fatalf("scan ci --help failed: %v", err)
	}
	if strings.Contains(string(ciOutput), "summary-json") {
		t.Fatalf("scan ci --help incorrectly advertised summary-json: %q", ciOutput)
	}

	unsupported := exec.Command(binary, "not-a-command")
	var stderr bytes.Buffer
	unsupported.Stderr = &stderr
	output, err := unsupported.Output()
	var exitError *exec.ExitError
	if !errors.As(err, &exitError) || exitError.ExitCode() != 2 {
		t.Fatalf("unsupported command exit = %v, want 2", err)
	}
	if stderr.Len() != 0 {
		t.Fatalf("unsupported command leaked stderr: %q", stderr.String())
	}
	var envelope struct {
		Kind   string `json:"kind"`
		Errors []struct {
			Code string `json:"code"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(output, &envelope); err != nil {
		t.Fatalf("unsupported command output is not JSON: %v", err)
	}
	if envelope.Kind != "security-guard/error" ||
		len(envelope.Errors) != 1 ||
		envelope.Errors[0].Code != "unsupported-command" {
		t.Fatalf("unexpected unsupported-command envelope: %#v", envelope)
	}
}
