package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) == 3 && (os.Args[1] == "__same_group_child" || os.Args[1] == "__detached_child") {
		_ = os.WriteFile(os.Args[2], []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o600)
		time.Sleep(30 * time.Second)
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Print("zizmor 1.32.0\n")
		return
	}
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	input := os.Args[len(os.Args)-1]
	base := filepath.Base(input)
	switch {
	case strings.Contains(base, "fast-output"):
		fmt.Print(strings.Repeat("x", 2*1024*1024))
		return
	case strings.Contains(base, "fast-temp"):
		_ = os.WriteFile(filepath.Join(os.TempDir(), "large"), make([]byte, 2*1024*1024), 0o600)
		fmt.Print("[]")
		return
	case strings.Contains(base, "detached-pipe"):
		pidFile := input + ".pid"
		child := exec.Command(os.Args[0], "__detached_child", pidFile)
		child.Stdin = os.Stdin
		child.Stdout = os.Stdout
		child.Stderr = os.Stderr
		child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		_ = child.Start()
		for range 100 {
			if _, err := os.Stat(pidFile); err == nil {
				break
			}
			time.Sleep(time.Millisecond)
		}
		fmt.Print("[]")
		return
	case strings.Contains(base, "timeout"):
		time.Sleep(2 * time.Second)
		fmt.Print("[]")
		return
	case strings.Contains(base, "slow"):
		time.Sleep(80 * time.Millisecond)
		fmt.Print("[]")
		return
	case strings.Contains(base, "output"):
		fmt.Print(strings.Repeat("x", 2*1024*1024))
		return
	case strings.Contains(base, "temp"):
		_ = os.WriteFile(filepath.Join(os.TempDir(), "large"), make([]byte, 2*1024*1024), 0o600)
		time.Sleep(100 * time.Millisecond)
		fmt.Print("[]")
		return
	case strings.Contains(base, "malformed"):
		fmt.Print("{")
		return
	case strings.Contains(base, "duplicate"):
		fmt.Print(`[{"ident":"first","ident":"second"}]`)
		os.Exit(14)
	case strings.Contains(base, "wrong-exit"):
		fmt.Print("[]")
		os.Exit(14)
	case strings.Contains(base, "leak"):
		child := exec.Command("/bin/sleep", "5")
		child.Stdout = os.Stdout
		child.Stderr = os.Stderr
		_ = child.Start()
		fmt.Print("[]")
		return
	case strings.Contains(base, "orphan"):
		pidFile := input + ".pid"
		devnull, _ := os.OpenFile(os.DevNull, os.O_RDWR, 0)
		child := exec.Command(os.Args[0], "__same_group_child", pidFile)
		child.Stdin = devnull
		child.Stdout = devnull
		child.Stderr = devnull
		_ = child.Start()
		_ = devnull.Close()
		for range 100 {
			if _, err := os.Stat(pidFile); err == nil {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if strings.Contains(base, "error") {
			os.Exit(9)
		}
		fmt.Print("[]")
		return
	}
	bytes, _ := os.ReadFile(input)
	if !strings.Contains(string(bytes), "pull_request_target") &&
		!strings.Contains(base, "finding") &&
		!strings.Contains(base, "many") &&
		!strings.Contains(base, "secret") {
		fmt.Print("[]")
		return
	}
	count := 1
	if strings.Contains(base, "many") {
		count = 4
	}
	findings := make([]any, 0, count)
	for index := 0; index < count; index++ {
		rule := "dangerous-triggers"
		if index > 0 {
			rule = fmt.Sprintf("dangerous-triggers-%d", index)
		}
		description := "safe"
		if strings.Contains(base, "secret") {
			description = "SECURITY_GUARD_LEAK_CANARY"
			fmt.Fprint(os.Stderr, "SUPER_SECRET_MARKER")
		}
		finding := map[string]any{
			"ident": rule,
			"desc":  description,
			"url":   "https://docs.zizmor.sh/audits/#dangerous-triggers",
			"determinations": map[string]any{
				"confidence": "High", "severity": "High", "persona": "Pedantic",
			},
			"locations": []any{map[string]any{
				"symbolic": map[string]any{
					"key":          map[string]any{"Local": map[string]any{"verbatim_path": input}},
					"annotation":   nil,
					"route":        map[string]any{"route": []any{map[string]any{"Key": "on"}, map[string]any{"Index": index}}},
					"feature_kind": "Normal",
					"kind":         "Primary",
				},
				"concrete": map[string]any{
					"location": map[string]any{
						"start_point": map[string]any{"row": index, "column": 0},
						"end_point":   map[string]any{"row": index, "column": 1},
						"offset_span": map[string]any{"start": index, "end": index + 1},
					},
					"feature":  "on",
					"comments": []any{},
				},
			}},
			"ignored": false,
			"fixes":   []any{},
		}
		if strings.Contains(base, "unknown") {
			finding["unexpected"] = true
		}
		findings = append(findings, finding)
	}
	encoded, _ := json.Marshal(findings)
	_, _ = os.Stdout.Write(encoded)
	os.Exit(14)
}
