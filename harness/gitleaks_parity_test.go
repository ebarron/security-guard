package harness_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	guard "github.com/ebarron/security-guard/internal/guard"
)

func readParityGitleaks(t *testing.T) ([]byte, string) {
	t.Helper()
	path := os.Getenv("SECURITY_GUARD_TEST_GITLEAKS")
	digest := os.Getenv("SECURITY_GUARD_TEST_GITLEAKS_SHA256")
	if path == "" && digest == "" {
		t.Skip("set SECURITY_GUARD_TEST_GITLEAKS and SECURITY_GUARD_TEST_GITLEAKS_SHA256 for offline real-tool parity")
	}
	if !filepath.IsAbs(path) || len(digest) != 64 {
		t.Fatal("real-tool parity needs an absolute executable path and SHA-256")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		t.Fatal("approved Gitleaks executable is unavailable")
	}
	content, err := os.ReadFile(path)
	if err != nil || guard.SHA256(content) != digest {
		t.Fatal("approved Gitleaks executable digest mismatch")
	}
	return content, digest
}

func TestGitleaksDisposableDirectToolParity(t *testing.T) {
	sourceBytes, executableDigest := readParityGitleaks(t)

	root := t.TempDir()
	executable := filepath.Join(root, "gitleaks")
	if err := os.WriteFile(executable, sourceBytes, 0o500); err != nil {
		t.Fatal(err)
	}
	subject := filepath.Join(root, "subject")
	if err := os.Mkdir(subject, 0o700); err != nil {
		t.Fatal(err)
	}
	cleanPath := filepath.Join(subject, "clean.txt")
	badPath := filepath.Join(subject, "known-bad.txt")
	if err := os.WriteFile(cleanPath, []byte("clean\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	canarySecret := controlledGenericSecretA()
	if err := os.WriteFile(badPath, []byte("token = "+canarySecret+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	config := []byte(`[extend]
useDefault = true
`)
	configPath := filepath.Join(root, "gitleaks.toml")
	ignorePath := filepath.Join(root, "empty-ignore")
	if err := os.WriteFile(configPath, config, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ignorePath, []byte{}, 0o400); err != nil {
		t.Fatal(err)
	}
	history := []byte(`{"$schema":"./gitleaks-historical-exceptions.schema.json","version":1,"exceptions":[]}`)
	definition := guard.AdapterDefinition{
		Kind: "security-guard/adapter-definition", Version: 1,
		ID: "gitleaks", ProtocolVersion: 1,
		Native: guard.NativeAdapter{
			ToolID: "gitleaks", Version: guard.GitleaksVersion,
			OutputFormat: "json", CleanExitCode: 0, FindingExitCode: 1,
		},
		PolicyFiles: []guard.AdapterPolicyFile{
			{Path: "gitleaks.toml", SHA256: guard.SHA256(config), Role: "config"},
			{Path: "history.json", SHA256: guard.SHA256(history), Role: "historical-exceptions"},
		},
		AuthorizedOwners: []string{"fixture-owner"},
	}
	common := []string{
		"dir", "--config", configPath, "--gitleaks-ignore-path", ignorePath,
		"--ignore-gitleaks-allow", "--no-banner", "--no-color", "--redact",
		"--log-level", "error", "--exit-code", "1", "--report-format", "json",
		"--report-path", "-", "--max-archive-depth", "0", "--max-decode-depth", "5",
		"--timeout", "120", subject,
	}
	direct, err := guard.RunProcess(
		context.Background(), executable, common, subject,
		guard.ProcessLimits{
			TerminationGrace: 100 * time.Millisecond, MaxOutputBytes: 1024 * 1024,
			MaxTempBytes: 8 * 1024 * 1024, MaxTempEntries: 1000, MaxArgBytes: 64 * 1024,
		},
	)
	if err != nil || direct.Status != 1 {
		t.Fatalf("direct Gitleaks result=%#v err=%v", direct, err)
	}
	var directFindings []map[string]any
	if err := json.Unmarshal(direct.Stdout, &directFindings); err != nil ||
		len(directFindings) != 1 ||
		directFindings[0]["RuleID"] != "generic-api-key" ||
		directFindings[0]["Secret"] != "REDACTED" {
		t.Fatalf("direct redacted machine result drifted")
	}
	tool := &guard.VerifiedTool{
		ID: "gitleaks", Executable: executable,
		ExecutableSHA256: executableDigest,
		ExecutableBytes:  int64(len(sourceBytes)), Version: guard.GitleaksVersion,
	}
	runRoot, err := guard.NewRunRoot()
	if err != nil {
		t.Fatal(err)
	}
	defer runRoot.Cleanup()
	if err := runRoot.SetLimits(16*1024*1024, 1000); err != nil {
		t.Fatal(err)
	}
	run, err := guard.RunGitleaks(
		tool, definition,
		guard.GitleaksOptions{
			SubjectRoot: subject, ScopeKind: "current-source",
			RequestedScope: []string{"clean.txt", "known-bad.txt"},
			PolicyFiles: map[string]guard.GitBlob{
				"config":                {Path: "gitleaks.toml", Bytes: config},
				"historical-exceptions": {Path: "history.json", Bytes: history},
			},
			EvaluationTime: time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC),
			ContextResolver: func(path, commit string, startLine, endLine int) (string, error) {
				content, err := os.ReadFile(filepath.Join(subject, filepath.FromSlash(path)))
				if err != nil {
					return "", err
				}
				return guard.RedactedContextDigest(content, startLine, endLine)
			},
		},
		guard.AdapterLimits{
			TimeoutMS: 120000, TerminationGraceMS: 100,
			MaxOutputBytes: 1024 * 1024, MaxFindings: 100,
			MaxArgBytes: 64 * 1024, MaxTempBytes: 16 * 1024 * 1024,
			MaxTempEntries: 1000,
		},
		map[string]any{"parity": "disposable-direct-tool"}, runRoot,
	)
	directPath, pathOK := directFindings[0]["File"].(string)
	directPath = strings.TrimPrefix(
		filepath.ToSlash(directPath), filepath.ToSlash(subject)+"/",
	)
	if err != nil || len(run.Response.Findings) != 1 ||
		!pathOK ||
		run.Response.Findings[0].RuleID != directFindings[0]["RuleID"] ||
		run.Response.Findings[0].Locations[0].Path != directPath {
		t.Fatalf("direct/adapter semantic parity failed: run=%#v err=%v", run, err)
	}
}

func TestRealGitleaksRejectsSuppressiveTrustedTOML(t *testing.T) {
	executableBytes, _ := readParityGitleaks(t)
	root := t.TempDir()
	executable := filepath.Join(root, "gitleaks")
	if err := os.WriteFile(executable, executableBytes, 0o500); err != nil {
		t.Fatal(err)
	}
	subject := filepath.Join(root, "subject")
	if err := os.Mkdir(subject, 0o700); err != nil {
		t.Fatal(err)
	}
	secret := controlledGenericSecretA()
	if err := os.WriteFile(
		filepath.Join(subject, "generic.txt"),
		[]byte("api_key = \""+secret+"\"\n"),
		0o400,
	); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(
		filepath.Join(subject, "custom.txt"),
		[]byte("HARMLESS_SECURITY_CANARY_REJECT\n"),
		0o400,
	); err != nil {
		t.Fatal(err)
	}
	ignorePath := filepath.Join(root, "empty-ignore")
	if err := os.WriteFile(ignorePath, []byte{}, 0o400); err != nil {
		t.Fatal(err)
	}
	run := func(name string, config []byte) guard.ProcessResult {
		t.Helper()
		configPath := filepath.Join(root, name+".toml")
		if err := os.WriteFile(configPath, config, 0o400); err != nil {
			t.Fatal(err)
		}
		result, err := guard.RunProcess(
			context.Background(), executable,
			[]string{
				"dir", "--config", configPath,
				"--gitleaks-ignore-path", ignorePath,
				"--ignore-gitleaks-allow", "--no-banner", "--no-color",
				"--redact", "--log-level", "error", "--exit-code", "1",
				"--report-format", "json", "--report-path", "-",
				"--max-archive-depth", "0", "--max-decode-depth", "5",
				"--timeout", "30", subject,
			},
			subject,
			guard.ProcessLimits{
				TerminationGrace: 200 * time.Millisecond,
				MaxOutputBytes:   1024 * 1024,
				MaxTempBytes:     8 * 1024 * 1024,
				MaxTempEntries:   1000,
				MaxArgBytes:      64 * 1024,
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	baseline := []byte("[extend]\nuseDefault = true\n")
	if result := run("baseline", baseline); result.Status != 1 {
		t.Fatalf("baseline detector did not reject the controlled fixture")
	}
	disabled := []byte(`[extend]
useDefault = true
disabledRules = ["generic-api-key"]
`)
	if result := run("disabled", disabled); result.Status != 0 {
		t.Fatalf("real disabledRules config did not suppress its target rule")
	}
	emptyHistory := []byte(
		`{"$schema":"./gitleaks-historical-exceptions.schema.json","version":1,"exceptions":[]}`,
	)
	now := time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)
	if err := guard.ValidateGitleaksPolicy(
		disabled, emptyHistory, now, []string{"fixture-owner"},
	); err == nil {
		t.Fatal("trusted policy accepted real disabledRules suppression")
	}

	customRule := []byte(`[[rules]]
id = "harmless-security-canary"
description = "Synthetic non-secret scanner canary"
regex = '''HARMLESS_SECURITY_CANARY_[A-Z]+'''
`)
	if result := run("custom-baseline", customRule); result.Status != 1 {
		t.Fatal("custom baseline did not reject the controlled fixture")
	}
	ruleAllowlist := []byte(`[[rules]]
id = "harmless-security-canary"
description = "Synthetic non-secret scanner canary"
regex = '''HARMLESS_SECURITY_CANARY_[A-Z]+'''
[[rules.allowlists]]
regexTarget = "match"
regexes = ['''HARMLESS_SECURITY_CANARY_[A-Z]+''']
`)
	if result := run("rule-allowlist", ruleAllowlist); result.Status != 0 {
		t.Fatal("real rule-local allowlist did not suppress its target finding")
	}
	if err := guard.ValidateGitleaksPolicy(
		ruleAllowlist, emptyHistory, now, []string{"fixture-owner"},
	); err == nil {
		t.Fatal("trusted policy accepted real rule-local suppression")
	}

	for name, config := range map[string][]byte{
		"malformed": []byte("[extend\nuseDefault = true\n"),
		"duplicate": []byte("[extend]\nuseDefault = true\nuseDefault = true\n"),
		"alternate": []byte(
			"extend.useDefault = true\nrules.allowlists.regexes = [\"CANARY\"]\n",
		),
	} {
		t.Run(name, func(t *testing.T) {
			if err := guard.ValidateGitleaksPolicy(
				config, emptyHistory, now, []string{"fixture-owner"},
			); err == nil {
				t.Fatal("trusted policy accepted invalid or alternate suppression syntax")
			}
		})
	}
}

func TestRealGitleaksRangeHistoryDeletionAndRenameParity(t *testing.T) {
	executableBytes, executableDigest := readParityGitleaks(t)
	root := t.TempDir()
	executable := filepath.Join(root, "gitleaks")
	if err := os.WriteFile(executable, executableBytes, 0o500); err != nil {
		t.Fatal(err)
	}
	repository := filepath.Join(root, "repository")
	if err := os.Mkdir(repository, 0o700); err != nil {
		t.Fatal(err)
	}
	runGitleaksParityGit(t, repository, "init", "-q")
	if err := os.WriteFile(
		filepath.Join(repository, "README.md"), []byte("clean\n"), 0o600,
	); err != nil {
		t.Fatal(err)
	}
	runGitleaksParityGit(t, repository, "add", "--", "README.md")
	runGitleaksParityGit(t, repository, "commit", "-qm", "root")
	base := strings.TrimSpace(runGitleaksParityGit(t, repository, "rev-parse", "HEAD"))

	firstSecret := controlledGenericSecretA()
	if err := os.WriteFile(
		filepath.Join(repository, "old.txt"),
		[]byte("api_key = \""+firstSecret+"\"\n"), 0o600,
	); err != nil {
		t.Fatal(err)
	}
	runGitleaksParityGit(t, repository, "add", "--", "old.txt")
	runGitleaksParityGit(t, repository, "commit", "-qm", "add controlled finding")
	addCommit := strings.TrimSpace(runGitleaksParityGit(t, repository, "rev-parse", "HEAD"))

	runGitleaksParityGit(t, repository, "mv", "--", "old.txt", "renamed.txt")
	secondSecret := controlledGenericSecretB()
	if err := os.WriteFile(
		filepath.Join(repository, "renamed.txt"),
		[]byte("api_key = \""+secondSecret+"\"\n"), 0o600,
	); err != nil {
		t.Fatal(err)
	}
	runGitleaksParityGit(t, repository, "add", "--", "renamed.txt")
	runGitleaksParityGit(t, repository, "commit", "-qm", "rename controlled finding")
	renameCommit := strings.TrimSpace(runGitleaksParityGit(t, repository, "rev-parse", "HEAD"))

	runGitleaksParityGit(t, repository, "rm", "-q", "--", "renamed.txt")
	runGitleaksParityGit(t, repository, "commit", "-qm", "delete controlled finding")
	head := strings.TrimSpace(runGitleaksParityGit(t, repository, "rev-parse", "HEAD"))

	config := []byte("[extend]\nuseDefault = true\n")
	history := []byte(
		`{"$schema":"./gitleaks-historical-exceptions.schema.json","version":1,"exceptions":[]}`,
	)
	configPath := filepath.Join(root, "gitleaks.toml")
	ignorePath := filepath.Join(root, "empty-ignore")
	if err := os.WriteFile(configPath, config, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ignorePath, []byte{}, 0o400); err != nil {
		t.Fatal(err)
	}
	definition := guard.AdapterDefinition{
		Kind: "security-guard/adapter-definition", Version: 1,
		ID: "gitleaks", ProtocolVersion: 1,
		Native: guard.NativeAdapter{
			ToolID: "gitleaks", Version: guard.GitleaksVersion,
			OutputFormat: "json", CleanExitCode: 0, FindingExitCode: 1,
		},
		PolicyFiles: []guard.AdapterPolicyFile{
			{Path: "gitleaks.toml", SHA256: guard.SHA256(config), Role: "config"},
			{Path: "history.json", SHA256: guard.SHA256(history), Role: "historical-exceptions"},
		},
		AuthorizedOwners: []string{"fixture-owner"},
	}
	tool := &guard.VerifiedTool{
		ID: "gitleaks", Executable: executable,
		ExecutableSHA256: executableDigest,
		ExecutableBytes:  int64(len(executableBytes)),
		Version:          guard.GitleaksVersion,
	}
	limits := guard.AdapterLimits{
		TimeoutMS: 30000, TerminationGraceMS: 200,
		MaxOutputBytes: 1024 * 1024, MaxFindings: 100,
		MaxArgBytes: 64 * 1024, MaxTempBytes: 32 * 1024 * 1024,
		MaxTempEntries: 1000,
	}
	resolve := func(path, commit string, startLine, endLine int) (string, error) {
		command := parityGitCommand(
			repository, "show", commit+":"+path,
		)
		content, err := command.Output()
		if err != nil {
			return "", err
		}
		return guard.RedactedContextDigest(content, startLine, endLine)
	}
	runAdapter := func(scopeKind, historyRange string) *guard.GitleaksRun {
		t.Helper()
		runRoot, err := guard.NewRunRoot()
		if err != nil {
			t.Fatal(err)
		}
		defer runRoot.Cleanup()
		if err := runRoot.SetLimits(
			int64(limits.MaxTempBytes), limits.MaxTempEntries,
		); err != nil {
			t.Fatal(err)
		}
		run, err := guard.RunGitleaks(
			tool, definition,
			guard.GitleaksOptions{
				SubjectRoot: repository, RepositoryRoot: repository,
				ScopeKind: scopeKind, HistoryRange: historyRange,
				RequestedScope: []string{
					"history/" + scopeKind + "/" +
						strings.ReplaceAll(historyRange, "..", "/"),
				},
				PolicyFiles: map[string]guard.GitBlob{
					"config": {Path: "gitleaks.toml", Bytes: config},
					"historical-exceptions": {
						Path: "history.json", Bytes: history,
					},
				},
				EvaluationTime:  time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC),
				ContextResolver: resolve, GitExecutable: "/usr/bin/git",
			},
			limits, map[string]any{"parity": scopeKind, "range": historyRange},
			runRoot,
		)
		if err != nil {
			t.Fatal(err)
		}
		return run
	}
	runDirect := func(historyRange string) map[string]bool {
		t.Helper()
		argv := []string{
			"git", "--config", configPath,
			"--gitleaks-ignore-path", ignorePath, "--ignore-gitleaks-allow",
			"--no-banner", "--no-color", "--redact", "--log-level", "error",
			"--exit-code", "1", "--report-format", "json", "--report-path", "-",
			"--max-archive-depth", "0", "--max-decode-depth", "5",
			"--log-opts=" + historyRange, repository,
		}
		result, err := guard.RunProcess(
			context.Background(), executable, argv, repository,
			guard.ProcessLimits{
				TerminationGrace: 200 * time.Millisecond,
				MaxOutputBytes:   1024 * 1024, MaxTempBytes: 8 * 1024 * 1024,
				MaxTempEntries: 1000, MaxArgBytes: 64 * 1024,
				ExtraEnv: []string{
					"PATH=/usr/bin:/bin", "GIT_CONFIG_GLOBAL=/dev/null",
					"GIT_CONFIG_NOSYSTEM=1", "GIT_ATTR_NOSYSTEM=1",
					"GIT_NO_LAZY_FETCH=1", "GIT_NO_REPLACE_OBJECTS=1",
					"GIT_OPTIONAL_LOCKS=0",
				},
			},
		)
		if err != nil ||
			(result.Status != definition.Native.CleanExitCode &&
				result.Status != definition.Native.FindingExitCode) {
			t.Fatalf("direct history scan failed: status=%d err=%v", result.Status, err)
		}
		var findings []map[string]any
		if err := json.Unmarshal(result.Stdout, &findings); err != nil {
			t.Fatal(err)
		}
		output := map[string]bool{}
		for _, finding := range findings {
			commit, commitOK := finding["Commit"].(string)
			path, pathOK := finding["File"].(string)
			rule, ruleOK := finding["RuleID"].(string)
			line, lineOK := finding["StartLine"].(float64)
			secret, secretOK := finding["Secret"].(string)
			if !commitOK || !pathOK || !ruleOK || !lineOK ||
				!secretOK || secret != "REDACTED" {
				t.Fatal("direct history output was malformed or unredacted")
			}
			output[fmt.Sprintf("%s:%s:%s:%d", commit, path, rule, int(line))] = true
		}
		return output
	}
	adapterSet := func(run *guard.GitleaksRun) map[string]bool {
		t.Helper()
		output := map[string]bool{}
		for _, finding := range run.Response.Findings {
			commit, ok := finding.Identity["commit"].(string)
			if !ok || len(finding.Locations) != 1 {
				t.Fatal("adapter history identity is incomplete")
			}
			location := finding.Locations[0]
			output[fmt.Sprintf(
				"%s:%s:%s:%d",
				commit, location.Path, finding.RuleID, location.StartLine,
			)] = true
		}
		return output
	}
	assertParity := func(scopeKind, historyRange string, expectedCount int) map[string]bool {
		t.Helper()
		direct := runDirect(historyRange)
		adapted := adapterSet(runAdapter(scopeKind, historyRange))
		if len(direct) != expectedCount || len(adapted) != len(direct) {
			t.Fatalf(
				"%s %s count direct=%d adapter=%d expected=%d",
				scopeKind, historyRange, len(direct), len(adapted), expectedCount,
			)
		}
		for identity := range direct {
			if !adapted[identity] {
				t.Fatalf("adapter omitted direct identity %s", identity)
			}
		}
		return adapted
	}
	rangeFindings := assertParity("pr-range", base+".."+renameCommit, 2)
	renameFindings := assertParity(
		"pr-range", addCommit+".."+renameCommit, 1,
	)
	assertParity("pr-range", renameCommit+".."+head, 0)
	historyFindings := assertParity("full-history", head, 2)
	if !containsParityPath(rangeFindings, "old.txt") ||
		!containsParityPath(rangeFindings, "renamed.txt") ||
		containsParityPath(renameFindings, "old.txt") ||
		!containsParityPath(renameFindings, "renamed.txt") ||
		!containsParityPath(historyFindings, "old.txt") ||
		!containsParityPath(historyFindings, "renamed.txt") {
		t.Fatal("range/history rename path normalization drifted")
	}
}

func parityGitCommand(root string, args ...string) *exec.Cmd {
	command := exec.Command("/usr/bin/git", append([]string{"-C", root}, args...)...)
	command.Env = []string{
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_ATTR_NOSYSTEM=1", "GIT_NO_LAZY_FETCH=1",
		"GIT_NO_REPLACE_OBJECTS=1", "GIT_OPTIONAL_LOCKS=0",
		"GIT_TERMINAL_PROMPT=0", "LANG=C.UTF-8", "LC_ALL=C.UTF-8", "TZ=UTC",
		"GIT_AUTHOR_NAME=Security Canary",
		"GIT_AUTHOR_EMAIL=security-canary@example.invalid",
		"GIT_COMMITTER_NAME=Security Canary",
		"GIT_COMMITTER_EMAIL=security-canary@example.invalid",
	}
	return command
}

func runGitleaksParityGit(t *testing.T, root string, args ...string) string {
	t.Helper()
	output, err := parityGitCommand(root, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v", args, err)
	}
	return string(output)
}

func containsParityPath(findings map[string]bool, path string) bool {
	needle := ":" + path + ":"
	for identity := range findings {
		if strings.Contains(identity, needle) {
			return true
		}
	}
	return false
}

func controlledGenericSecretA() string {
	return strings.Join(
		[]string{"9f86D081", "884c7D65", "9A2feAA0", "c55ad015", "A3bf4f1B"},
		"",
	)
}

func controlledGenericSecretB() string {
	return strings.Join(
		[]string{"7c222fb2", "927d828a", "f22f5921", "34e89324", "80637c0d"},
		"",
	)
}
