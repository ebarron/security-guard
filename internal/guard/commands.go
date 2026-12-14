package guard

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type DoctorResult struct {
	Kind             string              `json:"kind"`
	Version          int                 `json:"version"`
	Status           string              `json:"status"`
	Authority        string              `json:"authority"`
	ReadOnly         bool                `json:"readOnly"`
	Network          string              `json:"network"`
	PolicySource     string              `json:"policySource"`
	PolicyDigest     string              `json:"policyDigest"`
	LockDigest       string              `json:"lockDigest"`
	Platform         string              `json:"platform"`
	Tool             map[string]string   `json:"tool,omitempty"`
	Tools            []map[string]string `json:"tools,omitempty"`
	Limitations      []string            `json:"limitations"`
	ExternalControls []ExternalControl   `json:"externalControls"`
	summaryScope     []string
}

type CanaryCase struct {
	ID          string  `json:"id"`
	Outcome     string  `json:"outcome"`
	RuleID      *string `json:"ruleId"`
	Fingerprint *string `json:"fingerprint"`
	ErrorCode   *string `json:"errorCode"`
}

type CanaryResult struct {
	Kind             string              `json:"kind"`
	Version          int                 `json:"version"`
	Passed           bool                `json:"passed"`
	Authority        string              `json:"authority"`
	CandidateScanned bool                `json:"candidateScanned"`
	ExternalControls []ExternalControl   `json:"externalControls"`
	Cases            []CanaryCase        `json:"cases"`
	SummaryTools     []map[string]string `json:"-"`
}

func (result *DoctorResult) summaryTools() []map[string]string {
	if result.Tool != nil {
		return []map[string]string{result.Tool}
	}
	return result.Tools
}

func Doctor(root string, runtimeContext *Runtime) (*DoctorResult, error) {
	repository, head, policy, err := commandPolicy(root, runtimeContext)
	if err != nil {
		return nil, err
	}
	result := &DoctorResult{
		Kind: "security-guard/doctor", Version: 1, Status: "ready",
		Authority: "local-advisory", ReadOnly: true, Network: "deny",
		PolicySource: head, PolicyDigest: policy.PolicyDigest, LockDigest: policy.LockDigest,
		Platform: runtime.GOOS + "/" + runtime.GOARCH,
		Limitations: []string{
			"local advisory only; no enforcement claim",
			"provider-authenticated event acquisition is not implemented",
			"process groups and resource bounds are not an operating-system sandbox",
			"detached-session escape requires an operating-system sandbox",
			"external server controls are not observed",
		},
		ExternalControls: externalControls(),
	}
	tools := make([]map[string]string, 0, len(policy.Config.Adapters))
	for _, adapter := range policy.Config.Adapters {
		tool, err := VerifyLockedTool(policy, adapter.ID, runtimeContext.Config)
		if err != nil {
			return nil, err
		}
		defer tool.Cleanup()
		if adapter.ID == "gitleaks" {
			if err := validateTrustedGitleaksCommandPolicy(
				repository, policy, adapter, tool,
				runtimeContext.Config.Now().UTC(), runtimeContext.Git.Path,
				"doctor",
			); err != nil {
				return nil, err
			}
		}
		tools = append(tools, map[string]string{
			"id": adapter.ID, "version": tool.Version,
			"executableSha256": tool.ExecutableSHA256,
		})
	}
	if len(tools) == 1 {
		result.Tool = tools[0]
	} else {
		result.Tools = tools
	}
	if err := repository.VerifyConsumedObjects(); err != nil {
		return nil, err
	}
	result.summaryScope = policy.ProtectedPaths
	return result, nil
}

func Canary(root string, runtimeContext *Runtime) (*CanaryResult, error) {
	repository, _, policy, err := commandPolicy(root, runtimeContext)
	if err != nil {
		return nil, err
	}
	temporary, err := os.MkdirTemp(privateTempRoot, "security-guard-canary-")
	if err != nil {
		return nil, fail("execution", "process-temp-limit")
	}
	defer os.RemoveAll(temporary)
	cases := make([]CanaryCase, 0, len(policy.Config.Adapters)*3)
	summaryTools := make([]map[string]string, 0, len(policy.Config.Adapters))
	for _, adapter := range policy.Config.Adapters {
		tool, err := VerifyLockedTool(policy, adapter.ID, runtimeContext.Config)
		if err != nil {
			return nil, err
		}
		summaryTools = append(summaryTools, map[string]string{
			"id": adapter.ID, "version": tool.Version,
			"executableSha256": tool.ExecutableSHA256,
		})
		if adapter.ID == "gitleaks" {
			if err := validateTrustedGitleaksCommandPolicy(
				repository, policy, adapter, tool,
				runtimeContext.Config.Now().UTC(), runtimeContext.Git.Path,
				"canary",
			); err != nil {
				tool.Cleanup()
				return nil, err
			}
		}
		adapterCases, err := runAdapterCanary(
			temporary, adapter, policy.AdapterDefinitions[adapter.ID], tool,
		)
		tool.Cleanup()
		if err != nil {
			return nil, err
		}
		if len(policy.Config.Adapters) > 1 {
			for index := range adapterCases {
				adapterCases[index].ID = adapter.ID + "/" + adapterCases[index].ID
			}
		}
		cases = append(cases, adapterCases...)
	}
	result := &CanaryResult{
		Kind: "security-guard/canary", Version: 1, Passed: true,
		Authority: "local-advisory", CandidateScanned: false,
		ExternalControls: externalControls(),
		Cases:            cases,
		SummaryTools:     summaryTools,
	}
	if err := repository.VerifyConsumedObjects(); err != nil {
		return nil, err
	}
	return result, nil
}

func validateTrustedGitleaksCommandPolicy(
	repository *GitRepository,
	policy *TrustedPolicy,
	adapter ConfigAdapter,
	tool *VerifiedTool,
	evaluationTime time.Time,
	gitExecutable, command string,
) error {
	runRoot, err := NewRunRoot()
	if err != nil {
		return err
	}
	defer runRoot.Cleanup()
	if err := runRoot.SetLimits(
		int64(adapter.Limits.MaxTempBytes), adapter.Limits.MaxTempEntries,
	); err != nil {
		return err
	}
	run, err := RunGitleaks(
		tool, policy.AdapterDefinitions["gitleaks"],
		GitleaksOptions{
			SubjectRoot: repository.Root, RepositoryRoot: repository.Root,
			ScopeKind: "current-source", RequestedScope: []string{},
			PolicyRef:      policy.SourceCommit,
			PolicyFiles:    policy.AdapterPolicyFiles["gitleaks"],
			EvaluationTime: evaluationTime,
			ContextResolver: func(string, string, int, int) (string, error) {
				return "", fail("evidence", "gitleaks-finding-invalid")
			},
			HistoricalSourceResolver: func(commit, path string) ([]byte, error) {
				blob, err := repository.BlobAt(commit, path)
				if err != nil {
					return nil, err
				}
				return blob.Bytes, nil
			},
			GitExecutable: gitExecutable,
		},
		adapter.Limits, map[string]any{"command": command}, runRoot,
	)
	if err != nil {
		return err
	}
	if run.Response.Status != "not-applicable" ||
		len(run.Response.Findings) != 0 {
		return fail("evidence", "unexpected-error")
	}
	return nil
}

func runAdapterCanary(
	root string,
	adapter ConfigAdapter,
	definition AdapterDefinition,
	tool *VerifiedTool,
) ([]CanaryCase, error) {
	switch adapter.ID {
	case "zizmor":
		return runZizmorCanary(root, adapter, definition, tool)
	case "gitleaks":
		return runGitleaksCanary(root, adapter, definition, tool)
	default:
		return nil, fail("config", "adapter-definition-mismatch")
	}
}

func runZizmorCanary(
	root string,
	adapter ConfigAdapter,
	definition AdapterDefinition,
	tool *VerifiedTool,
) ([]CanaryCase, error) {
	clean := ".github/workflows/clean.yml"
	bad := ".github/workflows/known-bad.yml"
	if err := writeCanary(root, clean, cleanWorkflow); err != nil {
		return nil, err
	}
	cleanRun, err := RunZizmor(
		tool, definition, root, []string{clean}, adapter.Limits,
		map[string]any{"canary": "clean"},
	)
	if err != nil || len(cleanRun.Response.Findings) != 0 {
		return nil, fail("evidence", "unexpected-error")
	}
	if err := writeCanary(root, bad, badWorkflow); err != nil {
		return nil, err
	}
	badRun, err := RunZizmor(
		tool, definition, root, []string{bad}, adapter.Limits,
		map[string]any{"canary": "known-bad"},
	)
	if err != nil {
		return nil, err
	}
	var selected *Finding
	for index := range badRun.Response.Findings {
		if badRun.Response.Findings[index].RuleID == "dangerous-triggers" {
			selected = &badRun.Response.Findings[index]
			break
		}
	}
	if selected == nil {
		return nil, fail("evidence", "unexpected-error")
	}
	missingTool := *tool
	missingTool.Executable = filepath.Join(root, "missing-zizmor")
	_, failureErr := RunZizmor(
		&missingTool, definition, root, []string{clean}, adapter.Limits,
		map[string]any{"canary": "failure"},
	)
	return completedCanaryCases(selected, failureErr)
}

func runGitleaksCanary(
	root string,
	adapter ConfigAdapter,
	definition AdapterDefinition,
	tool *VerifiedTool,
) ([]CanaryCase, error) {
	canaryRoot := filepath.Join(root, "gitleaks")
	if err := os.MkdirAll(canaryRoot, 0o700); err != nil {
		return nil, fail("execution", "process-temp-limit")
	}
	clean := "clean.txt"
	if err := writeCanary(canaryRoot, clean, "clean canary input\n"); err != nil {
		return nil, err
	}
	config := []byte(`[extend]
useDefault = true

[[rules]]
id = "harmless-security-canary"
description = "Synthetic non-secret scanner canary"
regex = '''HARMLESS_SECURITY_CANARY_[A-Z]+'''
`)
	configPath := filepath.Join(root, "gitleaks-canary.toml")
	ignorePath := filepath.Join(root, "gitleaks-empty-ignore")
	if err := writePrivateFile(configPath, config); err != nil {
		return nil, err
	}
	if err := writePrivateFile(ignorePath, []byte{}); err != nil {
		return nil, err
	}
	resolver := func(path, commit string, startLine, endLine int) (string, error) {
		if commit != "" {
			return "", fail("scope", "gitleaks-scope-mismatch")
		}
		content, err := os.ReadFile(filepath.Join(canaryRoot, filepath.FromSlash(path)))
		if err != nil {
			return "", fail("evidence", "gitleaks-finding-invalid")
		}
		return RedactedContextDigest(content, startLine, endLine)
	}
	run := func(candidateTool *VerifiedTool) ([]Finding, error) {
		ctx, cancel := context.WithTimeout(
			context.Background(), time.Duration(adapter.Limits.TimeoutMS)*time.Millisecond,
		)
		defer cancel()
		argv := append(
			[]string{"dir"},
			gitleaksCommonArgv(configPath, ignorePath, definition)...,
		)
		argv = append(
			argv, "--timeout",
			strconv.Itoa((adapter.Limits.TimeoutMS+999)/1000),
			canaryRoot,
		)
		result, err := RunProcess(
			ctx, candidateTool.Executable, argv, canaryRoot,
			ProcessLimits{
				TerminationGrace: time.Duration(
					adapter.Limits.TerminationGraceMS,
				) * time.Millisecond,
				MaxOutputBytes: adapter.Limits.MaxOutputBytes,
				MaxTempBytes:   int64(adapter.Limits.MaxTempBytes),
				MaxTempEntries: adapter.Limits.MaxTempEntries,
				MaxArgBytes:    adapter.Limits.MaxArgBytes,
			},
		)
		if err != nil {
			return nil, err
		}
		if result.Status != definition.Native.CleanExitCode &&
			result.Status != definition.Native.FindingExitCode {
			return nil, fail("execution", "gitleaks-execution-failed")
		}
		native, err := ParseJSONStrict(result.Stdout)
		if err != nil {
			return nil, fail("parser", "gitleaks-malformed-output")
		}
		array, ok := native.([]any)
		if !ok || len(array) > adapter.Limits.MaxFindings ||
			(result.Status == definition.Native.FindingExitCode && len(array) == 0) ||
			(result.Status == definition.Native.CleanExitCode && len(array) != 0) {
			return nil, fail("evidence", "gitleaks-exit-output-mismatch")
		}
		findings := make([]Finding, 0, len(array))
		for _, raw := range array {
			finding, err := normalizeGitleaksFinding(
				raw, candidateTool.Version, "current-source", canaryRoot, resolver,
			)
			if err != nil {
				return nil, err
			}
			findings = append(findings, finding)
		}
		return findings, nil
	}
	cleanFindings, err := run(tool)
	if err != nil || len(cleanFindings) != 0 {
		return nil, fail("evidence", "unexpected-error")
	}
	bad := "known-bad.txt"
	if err := writeCanary(canaryRoot, bad, "HARMLESS_SECURITY_CANARY_REJECT\n"); err != nil {
		return nil, err
	}
	badFindings, err := run(tool)
	if err != nil || len(badFindings) != 1 {
		return nil, fail("evidence", "unexpected-error")
	}
	missingTool := *tool
	missingTool.Executable = filepath.Join(root, "missing-gitleaks")
	_, failureErr := run(&missingTool)
	return completedCanaryCases(&badFindings[0], failureErr)
}

func completedCanaryCases(selected *Finding, failureErr error) ([]CanaryCase, error) {
	failure := AsGuardError(failureErr)
	if selected == nil || failure.Code != "process-spawn-failed" {
		return nil, fail("evidence", "unexpected-error")
	}
	ruleID, fingerprint, failureCode := selected.RuleID, selected.Fingerprint, failure.Code
	return []CanaryCase{
		{ID: "clean", Outcome: "accepted"},
		{ID: "known-bad", Outcome: "rejected", RuleID: &ruleID, Fingerprint: &fingerprint},
		{ID: "failure", Outcome: "error", ErrorCode: &failureCode},
	}, nil
}

func commandPolicy(root string, runtimeContext *Runtime) (*GitRepository, string, *TrustedPolicy, error) {
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, "", nil, fail("config", "repository-root-missing")
	}
	repository := &GitRepository{
		Root: resolved, Executable: runtimeContext.Git.Path,
		ExecutableHash: runtimeContext.Git.SHA256,
		ExpectedHash:   runtimeContext.Config.ExpectedGitSHA256,
		TestMode:       runtimeContext.Config.TestMode,
		workspace:      runtimeContext.Config.summaryWorkspace,
	}
	objectFormat, err := repository.ObjectFormat()
	if err != nil {
		return nil, "", nil, err
	}
	runtimeContext.Identity.Git.ObjectFormat = objectFormat
	head, err := repository.Head()
	if err != nil {
		return nil, "", nil, err
	}
	policy, err := LoadTrustedPolicy(repository, head)
	if err != nil {
		return nil, "", nil, err
	}
	if policy.Config.Repository.ObjectFormat != objectFormat {
		return nil, "", nil, fail("trust", "git-object-format-mismatch")
	}
	return repository, head, policy, nil
}

func writeCanary(root, name, contents string) error {
	destination := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		return fail("execution", "process-temp-limit")
	}
	if err := os.WriteFile(destination, []byte(contents), 0o400); err != nil {
		return fail("execution", "process-temp-limit")
	}
	return nil
}

func RenderDoctor(result *DoctorResult, format string) ([]byte, error) {
	if err := AssertPublicEvidence(result); err != nil {
		return nil, err
	}
	if format == "json" {
		return canonicalLine(result)
	}
	if format != "human" {
		return nil, fail("config", "unsupported-format")
	}
	lines := []string{
		"security-guard doctor: ready (local/advisory; not enforced)",
		"authority: " + result.Authority,
		"policy-source: " + result.PolicySource,
		"policy: " + result.PolicyDigest,
	}
	if result.Tool != nil {
		lines = append(lines, "tool: "+result.Tool["id"]+" "+result.Tool["version"]+" "+result.Tool["executableSha256"])
	} else {
		for _, tool := range result.Tools {
			lines = append(lines, "tool: "+tool["id"]+" "+tool["version"]+" "+tool["executableSha256"])
		}
	}
	lines = append(lines, "network: deny", "install/fetch: not performed")
	for _, limitation := range result.Limitations {
		lines = append(lines, "limitation: "+limitation)
	}
	for _, control := range result.ExternalControls {
		lines = append(lines, "external-control: "+control.ID+"="+control.Status)
	}
	return []byte(stringsJoinLines(lines)), nil
}

func RenderCanary(result *CanaryResult, format string) ([]byte, error) {
	if err := AssertPublicEvidence(result); err != nil {
		return nil, err
	}
	if format == "json" {
		return canonicalLine(result)
	}
	if format == "human" {
		lines := []string{
			"security-guard canary: passed (local/advisory; not enforced)",
			"authority: " + result.Authority, "candidate-scanned: false",
		}
		for _, entry := range result.Cases {
			lines = append(lines, entry.ID+": expected "+entry.Outcome+" observed")
		}
		for _, control := range result.ExternalControls {
			lines = append(lines, "external-control: "+control.ID+"="+control.Status)
		}
		return []byte(stringsJoinLines(lines)), nil
	}
	if format == "sarif" {
		digest, err := DigestJSON(result)
		if err != nil {
			return nil, err
		}
		decision := Decision{Outcome: "accepted", Authority: "local-advisory", Counts: DecisionCounts{}}
		sarif := sarifLog(
			digest, decision, result.ExternalControls,
			[]any{}, []any{}, []any{}, []string{}, []string{}, []string{},
		)
		if err := ValidateSARIF(sarif); err != nil {
			return nil, err
		}
		return canonicalLine(sarif)
	}
	return nil, fail("config", "invalid-format")
}

func stringsJoinLines(lines []string) string {
	return strings.Join(append(lines, ""), "\n")
}

const cleanWorkflow = `name: clean
on: push
permissions:
  contents: read
jobs:
  clean:
    runs-on: ubuntu-latest
    steps:
      - run: echo clean
`

const badWorkflow = `name: known bad
on: pull_request_target
permissions: write-all
jobs:
  bad:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@main
`
