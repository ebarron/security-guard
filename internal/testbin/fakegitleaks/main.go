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

type finding struct {
	RuleID      string   `json:"RuleID"`
	Description string   `json:"Description"`
	StartLine   int      `json:"StartLine"`
	EndLine     int      `json:"EndLine"`
	StartColumn int      `json:"StartColumn"`
	EndColumn   int      `json:"EndColumn"`
	Match       string   `json:"Match"`
	Secret      string   `json:"Secret"`
	File        string   `json:"File"`
	SymlinkFile string   `json:"SymlinkFile"`
	Commit      string   `json:"Commit"`
	Entropy     float64  `json:"Entropy"`
	Author      string   `json:"Author"`
	Email       string   `json:"Email"`
	Date        string   `json:"Date"`
	Message     string   `json:"Message"`
	Tags        []string `json:"Tags"`
	Fingerprint string   `json:"Fingerprint"`
}

type scannedFile struct {
	Path    string
	Content []byte
	Commit  string
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "version" {
		if _, err := os.Stat(filepath.Join(".", "fake-gitleaks-wrong-version")); err == nil {
			fmt.Println("9.9.9")
			return
		}
		fmt.Println("8.30.1")
		return
	}
	if len(os.Args) < 3 || (os.Args[1] != "dir" && os.Args[1] != "git") {
		os.Exit(2)
	}
	target := os.Args[len(os.Args)-1]
	mode := os.Args[1]
	commit := ""
	for _, argument := range os.Args[2:] {
		if strings.HasPrefix(argument, "--log-opts=") {
			_, commit, _ = strings.Cut(strings.TrimPrefix(argument, "--log-opts="), "..")
		}
	}
	files := scanFiles(mode, target, commit)
	for _, file := range files {
		base := filepath.Base(file.Path)
		switch {
		case strings.Contains(base, "gitleaks-crash"):
			os.Exit(3)
		case strings.Contains(base, "gitleaks-timeout"):
			time.Sleep(3 * time.Second)
		case strings.Contains(base, "gitleaks-signal"):
			_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
			time.Sleep(time.Second)
		case strings.Contains(base, "gitleaks-malformed"):
			fmt.Print("{")
			return
		case strings.Contains(base, "gitleaks-truncated"):
			fmt.Print(`[{"RuleID":"truncated"}`)
			return
		case strings.Contains(base, "gitleaks-oversized"):
			fmt.Print(strings.Repeat("x", 2*1024*1024))
			return
		}
	}
	output := make([]finding, 0)
	for _, file := range files {
		if !strings.Contains(string(file.Content), "HARMLESS_SECURITY_CANARY_REJECT") &&
			!strings.Contains(filepath.Base(file.Path), "gitleaks-finding") &&
			!strings.Contains(filepath.Base(file.Path), "gitleaks-duplicate") &&
			!strings.Contains(filepath.Base(file.Path), "gitleaks-unredacted") {
			continue
		}
		relative := file.Path
		if mode == "dir" {
			relative, _ = filepath.Rel(target, file.Path)
		}
		match, secret := "REDACTED", "REDACTED"
		if strings.Contains(filepath.Base(file.Path), "gitleaks-unredacted") {
			match = "ghp_SECURITY_GUARD_LEAK_CANARY"
			secret = match
		}
		entry := finding{
			RuleID: "harmless-security-canary", Description: "discarded native description",
			StartLine: 1, EndLine: 1, StartColumn: 1, EndColumn: 32,
			Match: match, Secret: secret, File: filepath.ToSlash(relative),
			Commit: file.Commit, Entropy: 3.14, Tags: []string{},
			Fingerprint: filepath.ToSlash(relative) + ":harmless-security-canary:1",
		}
		output = append(output, entry)
		if strings.Contains(filepath.Base(file.Path), "gitleaks-duplicate") {
			output = append(output, entry)
		}
	}
	encoded, _ := json.Marshal(output)
	_, _ = os.Stdout.Write(encoded)
	if len(output) != 0 {
		os.Exit(1)
	}
}

func scanFiles(mode, target, rangeCandidate string) []scannedFile {
	if mode == "dir" {
		var files []scannedFile
		_ = filepath.WalkDir(target, func(path string, entry os.DirEntry, err error) error {
			if err != nil || entry.IsDir() || entry.Type()&os.ModeSymlink != 0 ||
				strings.Contains(path, string(filepath.Separator)+".git"+string(filepath.Separator)) {
				return nil
			}
			content, _ := os.ReadFile(path)
			files = append(files, scannedFile{Path: path, Content: content})
			return nil
		})
		return files
	}
	revision := "--all"
	if rangeCandidate != "" {
		for _, argument := range os.Args[2:] {
			if strings.HasPrefix(argument, "--log-opts=") {
				revision = strings.TrimPrefix(argument, "--log-opts=")
			}
		}
	}
	command := exec.Command("git", "-C", target, "rev-list", revision)
	command.Env = os.Environ()
	output, err := command.Output()
	if err != nil {
		return nil
	}
	var files []scannedFile
	for _, commit := range strings.Fields(string(output)) {
		tree := exec.Command("git", "-C", target, "ls-tree", "-r", "--name-only", commit)
		tree.Env = os.Environ()
		names, err := tree.Output()
		if err != nil {
			continue
		}
		for _, name := range strings.Split(strings.TrimSpace(string(names)), "\n") {
			if name == "" {
				continue
			}
			show := exec.Command("git", "-C", target, "show", commit+":"+name)
			show.Env = os.Environ()
			content, err := show.Output()
			if err == nil {
				files = append(files, scannedFile{
					Path: filepath.ToSlash(name), Content: content, Commit: commit,
				})
			}
		}
	}
	return files
}
