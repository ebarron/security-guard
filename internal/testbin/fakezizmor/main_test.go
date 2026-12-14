package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func buildFakeZizmor(t *testing.T) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "fakezizmor")
	command := exec.Command("go", "build", "-o", binary, ".")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build fake zizmor: %v\n%s", err, output)
	}
	return binary
}

func TestVersionAndArgumentExitSemantics(t *testing.T) {
	binary := buildFakeZizmor(t)

	output, err := exec.Command(binary, "--version").Output()
	if err != nil {
		t.Fatalf("--version failed: %v", err)
	}
	if string(output) != "zizmor 1.32.0\n" {
		t.Fatalf("--version output = %q", output)
	}

	command := exec.Command(binary)
	err = command.Run()
	var exitError *exec.ExitError
	if !errors.As(err, &exitError) || exitError.ExitCode() != 2 {
		t.Fatalf("missing-input exit = %v, want 2", err)
	}
}

func TestWorkflowFindingAndCleanOutput(t *testing.T) {
	binary := buildFakeZizmor(t)
	directory := t.TempDir()

	clean := filepath.Join(directory, "clean.yml")
	if err := os.WriteFile(clean, []byte("name: clean\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	output, err := exec.Command(binary, clean).Output()
	if err != nil {
		t.Fatalf("clean workflow failed: %v", err)
	}
	if string(output) != "[]" {
		t.Fatalf("clean workflow output = %q", output)
	}

	finding := filepath.Join(directory, "finding.yml")
	if err := os.WriteFile(
		finding,
		[]byte("on:\n  pull_request_target:\n"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(binary, finding)
	output, err = command.Output()
	var exitError *exec.ExitError
	if !errors.As(err, &exitError) || exitError.ExitCode() != 14 {
		t.Fatalf("finding workflow exit = %v, want 14", err)
	}
	var findings []struct {
		Ident          string `json:"ident"`
		Determinations struct {
			Confidence string `json:"confidence"`
			Severity   string `json:"severity"`
		} `json:"determinations"`
		Locations []json.RawMessage `json:"locations"`
	}
	if err := json.Unmarshal(output, &findings); err != nil {
		t.Fatalf("finding output is not JSON: %v", err)
	}
	if len(findings) != 1 ||
		findings[0].Ident != "dangerous-triggers" ||
		findings[0].Determinations.Confidence != "High" ||
		findings[0].Determinations.Severity != "High" ||
		len(findings[0].Locations) != 1 {
		t.Fatalf("unexpected finding output: %#v", findings)
	}
}
