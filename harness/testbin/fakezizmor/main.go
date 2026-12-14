// fakezizmor is the repository-pinned offline Zizmor protocol fixture used by
// the second-repository harness. Behavior is selected by fixture bytes, never
// by fixed-repository paths or repository names.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

var expectedScanArgs = []string{
	"--offline",
	"--no-config",
	"--no-ignores",
	"--strict-collection",
	"--no-progress",
	"--color",
	"never",
	"--format",
	"json-v1",
	"--min-severity",
	"low",
	"--min-confidence",
	"medium",
}

const rootTimeoutObservation = "/tmp/security-guard-timeout-observation"

func main() {
	if len(os.Args) == 4 && os.Args[1] == "__fixture_timeout_child" {
		_ = os.WriteFile(
			os.Args[3],
			[]byte(fmt.Sprintf("%d %d\n", os.Getpid(), syscall.Getpgrp())),
			0o600,
		)
		time.Sleep(30 * time.Second)
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Print("zizmor 1.32.0\n")
		return
	}
	if len(os.Args) != len(expectedScanArgs)+2 ||
		!slices.Equal(os.Args[1:len(os.Args)-1], expectedScanArgs) {
		_, _ = fmt.Fprintln(os.Stderr, "fakezizmor: incompatible invocation")
		os.Exit(64)
	}
	input := os.Args[len(os.Args)-1]
	content, err := os.ReadFile(input)
	if err != nil {
		os.Exit(3)
	}
	text := string(content)
	switch {
	case strings.Contains(text, "guard-fixture: malformed-output"):
		fmt.Print("{")
		return
	case strings.Contains(text, "guard-fixture: timeout"):
		pidMarker, aliveMarker := timeoutMarkers(input)
		_ = os.MkdirAll(filepath.Dir(pidMarker), 0o700)
		child := exec.Command(os.Args[0], "__fixture_timeout_child", pidMarker, aliveMarker)
		child.Stdout = os.Stdout
		child.Stderr = os.Stderr
		if child.Start() == nil {
			_ = os.WriteFile(pidMarker, []byte(fmt.Sprintf("%d\n", child.Process.Pid)), 0o600)
		}
		time.Sleep(2 * time.Second)
		fmt.Print("[]")
		return
	case strings.Contains(text, "guard-fixture: incompatible-output"):
		fmt.Print(`{"unexpected":true}`)
		return
	case !strings.Contains(text, "guard-fixture: known-bad") &&
		!strings.Contains(text, "pull_request_target"):
		fmt.Print("[]")
		return
	}
	location := input
	if strings.Contains(text, "guard-fixture: outside-path") {
		location = filepath.Join(filepath.Dir(input), "..", "..", "outside.yml")
	}
	finding := map[string]any{
		"ident": "dangerous-triggers",
		"desc":  "repository-neutral fixture finding",
		"url":   "https://docs.zizmor.sh/audits/#dangerous-triggers",
		"determinations": map[string]any{
			"confidence": "High",
			"severity":   "High",
			"persona":    "Pedantic",
		},
		"locations": []any{map[string]any{
			"symbolic": map[string]any{
				"key": map[string]any{
					"Local": map[string]any{"verbatim_path": location},
				},
				"annotation":   nil,
				"route":        map[string]any{"route": []any{map[string]any{"Key": "on"}, map[string]any{"Index": 0}}},
				"feature_kind": "Normal",
				"kind":         "Primary",
			},
			"concrete": map[string]any{
				"location": map[string]any{
					"start_point": map[string]any{"row": 1, "column": 0},
					"end_point":   map[string]any{"row": 1, "column": 1},
					"offset_span": map[string]any{"start": 1, "end": 2},
				},
				"feature":  "on",
				"comments": []any{},
			},
		}},
		"ignored": false,
		"fixes":   []any{},
	}
	if strings.Contains(text, "guard-fixture: secret-canary") {
		finding["desc"] = "SECRET_TOKEN_CANARY"
		_, _ = fmt.Fprintln(os.Stderr, "SUPER_SECRET_MARKER")
	}
	encoded, _ := json.Marshal([]any{finding})
	_, _ = os.Stdout.Write(encoded)
	os.Exit(14)
}

func timeoutMarkers(input string) (string, string) {
	if strings.HasPrefix(os.Getenv("TMPDIR"), "/tmp/security-guard-run-") {
		return filepath.Join(rootTimeoutObservation, "child.pid"),
			filepath.Join(rootTimeoutObservation, "child.alive")
	}
	return input + ".child-pid", input + ".child-alive"
}
