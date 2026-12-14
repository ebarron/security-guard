package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pelletier/go-toml/v2"
)

const GitleaksEvidence = "gitleaks/redacted-context/v1"

type GitleaksRun struct {
	Response         AdapterResponse
	ArgvDigest       string
	EnvironmentNames []string
}

type GitleaksContextResolver func(path, commit string, startLine, endLine int) (string, error)
type GitleaksHistoricalSourceResolver func(commit, path string) ([]byte, error)

type GitleaksOptions struct {
	SubjectRoot              string
	RepositoryRoot           string
	ScopeKind                string
	HistoryRange             string
	RequestedScope           []string
	PolicyRef                string
	PolicyFiles              map[string]GitBlob
	EvaluationTime           time.Time
	ContextResolver          GitleaksContextResolver
	HistoricalSourceResolver GitleaksHistoricalSourceResolver
	GitExecutable            string
	summaryOnly              bool
}

type gitleaksHistoryPolicy struct {
	Schema     string                        `json:"$schema"`
	Version    int                           `json:"version"`
	Exceptions []gitleaksHistoricalException `json:"exceptions"`
}

type gitleaksHistoricalException struct {
	ID                  string   `json:"id"`
	Rule                string   `json:"rule"`
	Commits             []string `json:"commits"`
	Path                string   `json:"path"`
	Lines               []int    `json:"lines"`
	LinePattern         string   `json:"linePattern"`
	Fingerprints        []string `json:"fingerprints"`
	Owner               string   `json:"owner"`
	OwnerStatus         string   `json:"ownerStatus"`
	IssuedOn            string   `json:"issuedOn"`
	ExpiresOn           string   `json:"expiresOn"`
	Reason              string   `json:"reason"`
	Risk                string   `json:"risk"`
	RotationDecision    string   `json:"rotationDecision"`
	HostedEvidence      []string `json:"hostedEvidence"`
	RemovalConditions   []string `json:"removalConditions"`
	RenewalRequirements []string `json:"renewalRequirements"`
}

type gitleaksConfigPolicy struct {
	Allowlists []gitleaksConfigAllowlist
}

type gitleaksConfigDocument struct {
	Extend     *gitleaksConfigExtend     `toml:"extend"`
	Allowlists []gitleaksConfigAllowlist `toml:"allowlists,omitempty"`
}

type gitleaksConfigExtend struct {
	UseDefault bool `toml:"useDefault"`
}

type gitleaksConfigAllowlist struct {
	Description string   `toml:"description,omitempty"`
	TargetRules []string `toml:"targetRules"`
	Condition   string   `toml:"condition,omitempty"`
	Commits     []string `toml:"commits,omitempty"`
	Paths       []string `toml:"paths"`
	RegexTarget string   `toml:"regexTarget,omitempty"`
	Regexes     []string `toml:"regexes,omitempty"`
}

func gitleaksRequestDigest(
	requestIdentity map[string]any,
	scopeKind string,
	scope []string,
	policyRef string,
) (string, error) {
	request := map[string]any{}
	for key, value := range requestIdentity {
		request[key] = value
	}
	request["adapter"] = "gitleaks"
	request["scopeKind"] = scopeKind
	request["requestedScope"] = scope
	request["policyRef"] = policyRef
	return DigestJSON(request)
}

func gitleaksArgvDigest(
	scopeKind string,
	definition AdapterDefinition,
	limits AdapterLimits,
) (string, error) {
	common := []any{
		map[string]string{"literal": "--config"},
		map[string]string{"variable": "trustedConfig"},
		map[string]string{"literal": "--gitleaks-ignore-path"},
		map[string]string{"variable": "trustedEmptyIgnore"},
		map[string]string{"literal": "--ignore-gitleaks-allow"},
		map[string]string{"literal": "--no-banner"},
		map[string]string{"literal": "--no-color"},
		map[string]string{"literal": "--redact"},
		map[string]string{"literal": "--log-level"},
		map[string]string{"literal": "error"},
		map[string]string{"literal": "--exit-code"},
		map[string]int{"literalInteger": definition.Native.FindingExitCode},
		map[string]string{"literal": "--report-format"},
		map[string]string{"literal": "json"},
		map[string]string{"literal": "--report-path"},
		map[string]string{"literal": "-"},
		map[string]string{"literal": "--max-archive-depth"},
		map[string]string{"literal": "0"},
		map[string]string{"literal": "--max-decode-depth"},
		map[string]string{"literal": "5"},
	}
	model := []any{
		map[string]string{"contract": "gitleaks-argv-security/v3"},
		map[string]any{
			"processLimits": map[string]int{
				"timeoutMs":                limits.TimeoutMS,
				"terminationGraceMs":       limits.TerminationGraceMS,
				"maxOutputBytesPerProcess": limits.MaxOutputBytes,
				"maxFindingsPerProcess":    limits.MaxFindings,
				"maxArgBytes":              limits.MaxArgBytes,
				"maxTempBytes":             limits.MaxTempBytes,
				"maxTempEntries":           limits.MaxTempEntries,
			},
		},
		map[string]any{
			"baseEnvironment": "minimal-v1",
			"gitEnvironmentWhenRequired": []any{
				map[string]string{"name": "PATH", "variable": "privateGitBin"},
				map[string]string{"name": "GIT_ATTR_NOSYSTEM", "literal": "1"},
				map[string]string{"name": "GIT_NO_LAZY_FETCH", "literal": "1"},
				map[string]string{"name": "GIT_NO_REPLACE_OBJECTS", "literal": "1"},
				map[string]string{"name": "GIT_OPTIONAL_LOCKS", "literal": "0"},
				map[string]string{"name": "GIT_CONFIG_COUNT", "literal": "2"},
				map[string]string{"name": "GIT_CONFIG_KEY_0", "literal": "core.fsmonitor"},
				map[string]string{"name": "GIT_CONFIG_VALUE_0", "literal": "false"},
				map[string]string{"name": "GIT_CONFIG_KEY_1", "literal": "core.hooksPath"},
				map[string]string{"name": "GIT_CONFIG_VALUE_1", "literal": "/dev/null"},
			},
			"network":       "deny",
			"processRunner": "bounded-process-group/v1",
			"shell":         false,
		},
	}
	switch scopeKind {
	case "current-source":
		model = append(model, map[string]string{"literal": "dir"})
		model = append(model, common...)
		model = append(model,
			map[string]string{"literal": "--timeout"},
			map[string]int{"literalInteger": (limits.TimeoutMS + 999) / 1000},
			map[string]string{"variable": "subjectRoot"},
		)
	case "pr-range", "full-history":
		model = append(model, map[string]string{"literal": "git"})
		model = append(model, common...)
		model = append(model,
			map[string]string{"variable": "--log-opts=<validated-" + scopeKind + ">"},
			map[string]string{"variable": "repositoryRoot"},
		)
	default:
		return "", fail("scope", "partial-scope")
	}
	probe := []any{map[string]string{"literal": "git"}}
	probe = append(probe, common...)
	probe = append(probe,
		map[string]string{"variable": "--log-opts=<trusted-policy-commit>"},
		map[string]string{"variable": "repositoryRoot"},
	)
	model = append(model, map[string]any{
		"historicalValidation": "native-control-differential/v1",
		"when":                 "governed-history-nonempty",
		"controlProbeArgv":     probe,
		"trustedProbeArgv":     probe,
		"probeCountPerCommit":  2,
	})
	return DigestJSON(model)
}

func gitleaksCommonArgv(
	configPath, ignorePath string,
	definition AdapterDefinition,
) []string {
	return []string{
		"--config", configPath,
		"--gitleaks-ignore-path", ignorePath,
		"--ignore-gitleaks-allow",
		"--no-banner",
		"--no-color",
		"--redact",
		"--log-level", "error",
		"--exit-code", strconv.Itoa(definition.Native.FindingExitCode),
		"--report-format", "json",
		"--report-path", "-",
		"--max-archive-depth", "0",
		"--max-decode-depth", "5",
	}
}

func RunGitleaks(
	tool *VerifiedTool,
	definition AdapterDefinition,
	options GitleaksOptions,
	limits AdapterLimits,
	requestIdentity map[string]any,
	runRoot *RunRoot,
) (*GitleaksRun, error) {
	if err := validateAdapterDefinition(definition); err != nil || definition.ID != "gitleaks" {
		return nil, fail("config", "adapter-definition-mismatch")
	}
	if options.ContextResolver == nil || options.EvaluationTime.IsZero() {
		return nil, fail("config", "gitleaks-history-policy-invalid")
	}
	configBlob, configOK := options.PolicyFiles["config"]
	historyBlob, historyOK := options.PolicyFiles["historical-exceptions"]
	if !configOK || !historyOK ||
		SHA256(configBlob.Bytes) != policyBindingDigest(definition, "config") ||
		SHA256(historyBlob.Bytes) != policyBindingDigest(definition, "historical-exceptions") {
		return nil, fail("trust", "adapter-policy-mismatch")
	}
	configPolicy, historyPolicy, err := loadValidatedGitleaksPolicy(
		configBlob.Bytes, historyBlob.Bytes, options.EvaluationTime,
		definition.AuthorizedOwners,
	)
	if err != nil {
		return nil, err
	}
	if err := validateGitleaksHistoricalSources(
		historyPolicy, options.HistoricalSourceResolver,
	); err != nil {
		return nil, err
	}
	scope, err := StableUnique(append([]string{}, options.RequestedScope...))
	if err != nil {
		return nil, err
	}
	if !equalStrings(scope, options.RequestedScope) {
		return nil, fail("scope", "partial-scope")
	}
	if options.ScopeKind != "current-source" &&
		options.ScopeKind != "pr-range" &&
		options.ScopeKind != "full-history" {
		return nil, fail("scope", "partial-scope")
	}
	requestDigest, err := gitleaksRequestDigest(
		requestIdentity, options.ScopeKind, scope, options.PolicyRef,
	)
	if err != nil {
		return nil, err
	}
	argvDigest, err := gitleaksArgvDigest(options.ScopeKind, definition, limits)
	if err != nil {
		return nil, err
	}
	policyRoot, err := runRoot.Subdir("gitleaks-policy")
	if err != nil {
		return nil, err
	}
	if err := runRoot.ReserveKnown(int64(len(configBlob.Bytes))); err != nil {
		return nil, err
	}
	configPath := filepath.Join(policyRoot, "config.toml")
	ignorePath := filepath.Join(policyRoot, "empty-ignore")
	if err := writePrivateFile(configPath, configBlob.Bytes); err != nil {
		return nil, err
	}
	if err := writePrivateFile(ignorePath, []byte{}); err != nil {
		return nil, err
	}
	extraEnv := []string{}
	environmentNames := []string{}
	if options.ScopeKind != "current-source" || len(historyPolicy.Exceptions) != 0 {
		if !filepath.IsAbs(options.RepositoryRoot) || !filepath.IsAbs(options.GitExecutable) {
			return nil, fail("scope", "absolute-path-required")
		}
		extraEnv, environmentNames, err = gitleaksGitEnvironment(
			runRoot, options.GitExecutable,
		)
		if err != nil {
			return nil, err
		}
	}
	ctx, cancel := context.WithTimeout(
		context.Background(), time.Duration(limits.TimeoutMS)*time.Millisecond,
	)
	defer cancel()
	if err := validateGitleaksNativeHistoricalSuppression(
		ctx, tool, definition, options, limits, configPolicy, historyPolicy,
		configPath, ignorePath, extraEnv, runRoot,
	); err != nil {
		return nil, err
	}
	if options.ScopeKind == "current-source" && len(scope) == 0 {
		run := completedGitleaksNoScope(tool, requestDigest, argvDigest)
		if err := validateAdapterEvidence(&run.Response, options.summaryOnly); err != nil {
			return nil, err
		}
		return run, nil
	}
	common := gitleaksCommonArgv(configPath, ignorePath, definition)
	var argv []string
	cwd := options.SubjectRoot
	switch options.ScopeKind {
	case "current-source":
		if !filepath.IsAbs(options.SubjectRoot) {
			return nil, fail("scope", "absolute-path-required")
		}
		timeoutSeconds := (limits.TimeoutMS + 999) / 1000
		argv = append([]string{"dir"}, common...)
		argv = append(argv, "--timeout", strconv.Itoa(timeoutSeconds), options.SubjectRoot)
	case "pr-range", "full-history":
		cwd = options.RepositoryRoot
		argv = append([]string{"git"}, common...)
		if options.HistoryRange == "" || strings.ContainsAny(options.HistoryRange, "\x00\r\n") {
			return nil, fail("scope", "partial-scope")
		}
		argv = append(argv, "--log-opts="+options.HistoryRange)
		argv = append(argv, options.RepositoryRoot)
	}
	result, err := RunProcess(ctx, tool.Executable, argv, cwd, ProcessLimits{
		TerminationGrace:    time.Duration(limits.TerminationGraceMS) * time.Millisecond,
		MaxOutputBytes:      limits.MaxOutputBytes,
		MaxTempBytes:        int64(limits.MaxTempBytes),
		MaxTempEntries:      limits.MaxTempEntries,
		MaxArgBytes:         limits.MaxArgBytes,
		ExtraEnv:            extraEnv,
		TempParent:          runRootPath(runRoot),
		AggregateRoot:       runRootPath(runRoot),
		MaxAggregateBytes:   runRootLimit(runRoot),
		MaxAggregateEntries: runRootEntryLimit(runRoot),
	})
	if err != nil {
		return nil, err
	}
	if result.Status != definition.Native.CleanExitCode &&
		result.Status != definition.Native.FindingExitCode {
		return nil, fail("execution", "gitleaks-execution-failed")
	}
	native, err := ParseJSONStrict(result.Stdout)
	if err != nil {
		if AsGuardError(err).Code == "duplicate-json-key" {
			return nil, err
		}
		return nil, fail("parser", "gitleaks-malformed-output")
	}
	array, ok := native.([]any)
	if !ok {
		return nil, fail("parser", "gitleaks-malformed-output")
	}
	if (result.Status == definition.Native.FindingExitCode && len(array) == 0) ||
		(result.Status == definition.Native.CleanExitCode && len(array) != 0) {
		return nil, fail("evidence", "gitleaks-exit-output-mismatch")
	}
	if len(array) > limits.MaxFindings {
		return nil, fail("execution", "finding-limit-exceeded")
	}
	findings := make([]Finding, 0, len(array))
	requestedSet := map[string]bool{}
	for _, name := range scope {
		requestedSet[name] = true
	}
	for _, raw := range array {
		finding, err := normalizeGitleaksFinding(
			raw, tool.Version, options.ScopeKind, options.SubjectRoot, options.ContextResolver,
		)
		if err != nil {
			return nil, err
		}
		if options.ScopeKind == "current-source" &&
			!requestedSet[finding.Locations[0].Path] {
			return nil, fail("scope", "gitleaks-scope-mismatch")
		}
		findings = append(findings, finding)
	}
	sortFindings(findings)
	for index := 1; index < len(findings); index++ {
		if findings[index-1].Fingerprint == findings[index].Fingerprint {
			return nil, fail("evidence", "duplicate-fingerprint")
		}
	}
	observed := append([]string{}, scope...)
	run := &GitleaksRun{
		ArgvDigest:       argvDigest,
		EnvironmentNames: environmentNames,
		Response: AdapterResponse{
			Kind: "security-guard/adapter-response", Version: 1,
			RequestDigest: requestDigest,
			Adapter:       map[string]string{"id": "gitleaks", "version": "1"},
			Tool: map[string]string{
				"id": "gitleaks", "version": tool.Version,
				"executableSha256": tool.ExecutableSHA256,
			},
			Status: "completed", ScopeKind: options.ScopeKind,
			RequestedScope: scope, ObservedScope: observed,
			Findings: findings, Diagnostics: []GuardErrorRecord{},
		},
	}
	if err := validateAdapterEvidence(&run.Response, options.summaryOnly); err != nil {
		return nil, err
	}
	return run, nil
}

func completedGitleaksNoScope(tool *VerifiedTool, requestDigest, argvDigest string) *GitleaksRun {
	return &GitleaksRun{
		ArgvDigest: argvDigest,
		Response: AdapterResponse{
			Kind: "security-guard/adapter-response", Version: 1,
			RequestDigest: requestDigest,
			Adapter:       map[string]string{"id": "gitleaks", "version": "1"},
			Tool: map[string]string{
				"id": "gitleaks", "version": tool.Version,
				"executableSha256": tool.ExecutableSHA256,
			},
			Status: "not-applicable", ScopeKind: "current-source",
			RequestedScope: []string{}, ObservedScope: []string{},
			Findings: []Finding{}, Diagnostics: []GuardErrorRecord{{
				ID: "diagnostic:gitleaks:no-source-files", Kind: "scope",
				Code: "no-source-files", Message: "No source files were applicable.",
			}},
		},
	}
}

func policyBindingDigest(definition AdapterDefinition, role string) string {
	for _, binding := range definition.PolicyFiles {
		if binding.Role == role {
			return binding.SHA256
		}
	}
	return ""
}

func writePrivateFile(path string, content []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
	if err != nil {
		return fail("execution", "process-temp-limit")
	}
	_, writeErr := file.Write(content)
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		return fail("execution", "process-temp-limit")
	}
	return nil
}

func gitleaksGitEnvironment(
	runRoot *RunRoot,
	gitExecutable string,
) ([]string, []string, error) {
	gitBin, err := runRoot.Subdir("gitleaks-git-bin")
	if err != nil {
		return nil, nil, err
	}
	if err := os.Symlink(gitExecutable, filepath.Join(gitBin, "git")); err != nil {
		return nil, nil, fail("execution", "process-spawn-failed")
	}
	environment := []string{
		"PATH=" + gitBin,
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_CONFIG_COUNT=2",
		"GIT_CONFIG_KEY_0=core.fsmonitor",
		"GIT_CONFIG_VALUE_0=false",
		"GIT_CONFIG_KEY_1=core.hooksPath",
		"GIT_CONFIG_VALUE_1=/dev/null",
	}
	names := []string{
		"GIT_ATTR_NOSYSTEM", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0",
		"GIT_CONFIG_KEY_1", "GIT_CONFIG_VALUE_0", "GIT_CONFIG_VALUE_1",
		"GIT_NO_LAZY_FETCH", "GIT_NO_REPLACE_OBJECTS", "GIT_OPTIONAL_LOCKS", "PATH",
	}
	return environment, names, nil
}

// Vary only the governed historical allowlists. Both runs retain the same
// independently approved exact-path fixture allowlists and default detectors.
func gitleaksHistoricalControlConfig(policy gitleaksConfigPolicy) ([]byte, error) {
	control := gitleaksConfigDocument{Extend: &gitleaksConfigExtend{UseDefault: true}}
	for _, allowlist := range policy.Allowlists {
		if len(allowlist.Commits) == 0 {
			control.Allowlists = append(control.Allowlists, allowlist)
		}
	}
	content, err := toml.Marshal(control)
	if err != nil {
		return nil, fail("config", "gitleaks-history-policy-invalid")
	}
	return content, nil
}

func validateGitleaksNativeHistoricalSuppression(
	ctx context.Context,
	tool *VerifiedTool,
	definition AdapterDefinition,
	options GitleaksOptions,
	limits AdapterLimits,
	config gitleaksConfigPolicy,
	policy gitleaksHistoryPolicy,
	trustedConfigPath, ignorePath string,
	extraEnv []string,
	runRoot *RunRoot,
) error {
	if len(policy.Exceptions) == 0 {
		return nil
	}
	if (!requireHex(options.PolicyRef, 40) && !requireHex(options.PolicyRef, 64)) ||
		allZero(options.PolicyRef) {
		return fail("config", "gitleaks-history-policy-invalid")
	}
	controlConfig, err := gitleaksHistoricalControlConfig(config)
	if err != nil {
		return err
	}
	if err := runRoot.ReserveKnown(int64(len(controlConfig))); err != nil {
		return err
	}
	controlPath := filepath.Join(filepath.Dir(trustedConfigPath), "control.toml")
	if err := writePrivateFile(controlPath, controlConfig); err != nil {
		return err
	}
	control, err := runGitleaksHistoricalProbe(
		ctx, tool, definition, options, limits,
		controlPath, ignorePath, options.PolicyRef, extraEnv, runRoot,
	)
	if err != nil {
		return err
	}
	trusted, err := runGitleaksHistoricalProbe(
		ctx, tool, definition, options, limits,
		trustedConfigPath, ignorePath, options.PolicyRef, extraEnv, runRoot,
	)
	if err != nil {
		return err
	}
	return validateNativeGitleaksSuppressionSets(policy, control, trusted)
}

func validateNativeGitleaksSuppressionSets(
	policy gitleaksHistoryPolicy,
	controlSet, trustedSet map[string]bool,
) error {
	suppressed := make([]string, 0)
	for fingerprint := range trustedSet {
		if !controlSet[fingerprint] {
			return fail("config", "gitleaks-history-policy-invalid")
		}
	}
	for fingerprint := range controlSet {
		if !trustedSet[fingerprint] {
			suppressed = append(suppressed, fingerprint)
		}
	}
	sort.Strings(suppressed)
	expected := make([]string, 0)
	for _, exception := range policy.Exceptions {
		expected = append(expected, exception.Fingerprints...)
	}
	sort.Strings(expected)
	if !equalStrings(suppressed, expected) {
		return fail("config", "gitleaks-history-policy-invalid")
	}
	return nil
}

func runGitleaksHistoricalProbe(
	ctx context.Context,
	tool *VerifiedTool,
	definition AdapterDefinition,
	options GitleaksOptions,
	limits AdapterLimits,
	configPath, ignorePath, logRange string,
	extraEnv []string,
	runRoot *RunRoot,
) (map[string]bool, error) {
	argv := append([]string{"git"}, gitleaksCommonArgv(configPath, ignorePath, definition)...)
	argv = append(argv, "--log-opts="+logRange, options.RepositoryRoot)
	result, err := RunProcess(ctx, tool.Executable, argv, options.RepositoryRoot, ProcessLimits{
		TerminationGrace:    time.Duration(limits.TerminationGraceMS) * time.Millisecond,
		MaxOutputBytes:      limits.MaxOutputBytes,
		MaxTempBytes:        int64(limits.MaxTempBytes),
		MaxTempEntries:      limits.MaxTempEntries,
		MaxArgBytes:         limits.MaxArgBytes,
		ExtraEnv:            extraEnv,
		TempParent:          runRootPath(runRoot),
		AggregateRoot:       runRootPath(runRoot),
		MaxAggregateBytes:   runRootLimit(runRoot),
		MaxAggregateEntries: runRootEntryLimit(runRoot),
	})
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
	if !ok || len(array) > limits.MaxFindings ||
		(result.Status == definition.Native.FindingExitCode && len(array) == 0) ||
		(result.Status == definition.Native.CleanExitCode && len(array) != 0) {
		return nil, fail("evidence", "gitleaks-exit-output-mismatch")
	}
	findings := make(map[string]bool, len(array))
	for _, raw := range array {
		fingerprint, err := nativeGitleaksHistoricalIdentity(raw)
		if err != nil {
			return nil, err
		}
		if findings[fingerprint] {
			return nil, fail("config", "gitleaks-history-policy-invalid")
		}
		findings[fingerprint] = true
	}
	return findings, nil
}

func nativeGitleaksHistoricalIdentity(value any) (string, error) {
	object, ok := value.(map[string]any)
	required := []string{
		"RuleID", "Description", "StartLine", "EndLine", "StartColumn", "EndColumn",
		"Match", "Secret", "File", "SymlinkFile", "Commit", "Entropy", "Author",
		"Email", "Date", "Message", "Tags", "Fingerprint",
	}
	allowed := append(append([]string{}, required...), "Link")
	if !ok || !exactKeys(object, allowed, required) {
		return "", fail("parser", "gitleaks-finding-invalid")
	}
	ruleID, ruleOK := object["RuleID"].(string)
	rawPath, pathOK := object["File"].(string)
	commit, commitOK := object["Commit"].(string)
	match, matchOK := object["Match"].(string)
	secret, secretOK := object["Secret"].(string)
	symlink, symlinkOK := object["SymlinkFile"].(string)
	line, lineOK := boundedJSONInteger(object["StartLine"], 1, 1<<31-1)
	if !ruleOK || !ruleIDPattern.MatchString(ruleID) ||
		!pathOK || !commitOK ||
		(!requireHex(commit, 40) && !requireHex(commit, 64)) || allZero(commit) ||
		!matchOK || len(match) > 1024*1024 || strings.ContainsRune(match, 0) ||
		!secretOK || secret != "REDACTED" || !symlinkOK || symlink != "" ||
		!lineOK {
		return "", fail("config", "gitleaks-history-policy-invalid")
	}
	if link, exists := object["Link"]; exists {
		text, ok := link.(string)
		if !ok || len(text) > 1024*1024 || strings.ContainsRune(text, 0) {
			return "", fail("config", "gitleaks-history-policy-invalid")
		}
	}
	safePath, err := normalizeGitleaksPath(rawPath, "", "full-history")
	if err != nil {
		return "", fail("config", "gitleaks-history-policy-invalid")
	}
	return commit + ":" + safePath + ":" + ruleID + ":" + strconv.Itoa(line), nil
}

func validateGitleaksConfig(content []byte) error {
	_, err := parseGitleaksConfig(content)
	return err
}

// An independently reviewed build can bind one exact pair of policy files
// with the linker. The stock build approves no suppressions. Git, environment
// variables and CLI flags cannot authorize a pair.
var reviewedGitleaksPolicySHA256 string

func gitleaksPolicyPairDigest(config, history []byte) string {
	return SHA256([]byte("security-guard/gitleaks-policy-pair/v1:" +
		SHA256(config) + ":" + SHA256(history)))
}

func parseGitleaksConfig(content []byte) (gitleaksConfigPolicy, error) {
	if !utf8.Valid(content) || len(content) == 0 || len(content) > 4*1024*1024 {
		return gitleaksConfigPolicy{}, fail("config", "gitleaks-config-invalid")
	}
	var document gitleaksConfigDocument
	decoder := toml.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil ||
		document.Extend == nil || !document.Extend.UseDefault {
		return gitleaksConfigPolicy{}, fail("config", "gitleaks-config-invalid")
	}
	if len(document.Allowlists) > 100 {
		return gitleaksConfigPolicy{}, fail("config", "gitleaks-config-invalid")
	}
	for _, allowlist := range document.Allowlists {
		if !validGitleaksAllowlist(allowlist) {
			return gitleaksConfigPolicy{}, fail("config", "gitleaks-config-invalid")
		}
	}
	return gitleaksConfigPolicy{
		Allowlists: append([]gitleaksConfigAllowlist{}, document.Allowlists...),
	}, nil
}

func validGitleaksAllowlist(allowlist gitleaksConfigAllowlist) bool {
	if len(allowlist.TargetRules) == 0 || len(allowlist.TargetRules) > 32 ||
		len(allowlist.Paths) == 0 || len(allowlist.Paths) > 32 {
		return false
	}
	for _, rule := range allowlist.TargetRules {
		if !ruleIDPattern.MatchString(rule) {
			return false
		}
	}
	for _, pattern := range allowlist.Paths {
		path := gitleaksPathFromPattern(pattern)
		safePath, err := SafeRepositoryPath(path)
		if err != nil || safePath != path ||
			(pattern != "^"+regexp.QuoteMeta(path)+"$" &&
				pattern != "(^|/)"+regexp.QuoteMeta(path)+"$") {
			return false
		}
	}
	if len(allowlist.Commits) == 0 {
		return allowlist.Condition == "" && allowlist.RegexTarget == "" &&
			len(allowlist.Regexes) == 0
	}
	return len(allowlist.TargetRules) == 1 && len(allowlist.Paths) == 1 &&
		strings.HasPrefix(allowlist.Paths[0], "^") &&
		allowlist.Condition == "AND" && allowlist.RegexTarget == "line" &&
		len(allowlist.Regexes) == 1
}

func ValidateGitleaksPolicy(
	config, history []byte,
	evaluationTime time.Time,
	authorizedOwners ...[]string,
) error {
	_, _, err := loadValidatedGitleaksPolicy(
		config, history, evaluationTime, authorizedOwners...,
	)
	return err
}

func loadValidatedGitleaksPolicy(
	config, history []byte,
	evaluationTime time.Time,
	authorizedOwners ...[]string,
) (gitleaksConfigPolicy, gitleaksHistoryPolicy, error) {
	configPolicy, err := parseGitleaksConfig(config)
	if err != nil {
		return gitleaksConfigPolicy{}, gitleaksHistoryPolicy{}, err
	}
	if len(configPolicy.Allowlists) != 0 &&
		gitleaksPolicyPairDigest(config, history) != reviewedGitleaksPolicySHA256 {
		return gitleaksConfigPolicy{}, gitleaksHistoryPolicy{},
			fail("config", "gitleaks-config-invalid")
	}
	owners := []string{}
	if len(authorizedOwners) == 1 {
		owners = authorizedOwners[0]
	} else if len(authorizedOwners) > 1 {
		return gitleaksConfigPolicy{}, gitleaksHistoryPolicy{},
			fail("config", "gitleaks-history-policy-invalid")
	}
	historyPolicy, err := parseGitleaksHistoryPolicy(history, evaluationTime, owners)
	if err != nil {
		return gitleaksConfigPolicy{}, gitleaksHistoryPolicy{}, err
	}
	if err := validateGitleaksHistoricalBindings(configPolicy, historyPolicy); err != nil {
		return gitleaksConfigPolicy{}, gitleaksHistoryPolicy{}, err
	}
	return configPolicy, historyPolicy, nil
}

func validateGitleaksHistoryPolicy(
	content []byte,
	evaluationTime time.Time,
	authorizedOwners ...[]string,
) error {
	owners := []string{}
	if len(authorizedOwners) == 1 {
		owners = authorizedOwners[0]
	}
	_, err := parseGitleaksHistoryPolicy(content, evaluationTime, owners)
	return err
}

func parseGitleaksHistoryPolicy(
	content []byte,
	evaluationTime time.Time,
	authorizedOwners []string,
) (gitleaksHistoryPolicy, error) {
	policy, err := DecodeStrict[gitleaksHistoryPolicy](content)
	if err != nil || policy.Version != 1 ||
		policy.Schema != "./gitleaks-historical-exceptions.schema.json" ||
		len(policy.Exceptions) > 100 {
		return gitleaksHistoryPolicy{}, fail("config", "gitleaks-history-policy-invalid")
	}
	ids := map[string]bool{}
	owners := map[string]bool{}
	for _, owner := range authorizedOwners {
		owners[owner] = true
	}
	for _, exception := range policy.Exceptions {
		if ids[exception.ID] || !safeWaiverIdentifier(exception.ID) ||
			!ruleIDPattern.MatchString(exception.Rule) ||
			exception.OwnerStatus != "confirmed" ||
			!safeWaiverIdentifier(exception.Owner) || !owners[exception.Owner] ||
			len(exception.Commits) == 0 || len(exception.Commits) > 32 ||
			len(exception.Lines) == 0 || len(exception.Lines) > 128 ||
			len(exception.Fingerprints) != len(exception.Commits)*len(exception.Lines) ||
			!safeHistoricalText(exception.Reason) ||
			!safeHistoricalText(exception.Risk) ||
			!safeHistoricalText(exception.RotationDecision) {
			return gitleaksHistoryPolicy{}, fail("config", "gitleaks-history-policy-invalid")
		}
		ids[exception.ID] = true
		path, pathErr := SafeRepositoryPath(exception.Path)
		if pathErr != nil || path != exception.Path {
			return gitleaksHistoryPolicy{}, fail("config", "gitleaks-history-policy-invalid")
		}
		if _, regexErr := regexp.Compile(exception.LinePattern); regexErr != nil ||
			len(exception.LinePattern) < 20 || len(exception.LinePattern) > 2000 {
			return gitleaksHistoryPolicy{}, fail("config", "gitleaks-history-policy-invalid")
		}
		commits, sortErr := stableUniqueStrings(exception.Commits)
		if sortErr != nil || !equalStrings(commits, exception.Commits) {
			return gitleaksHistoryPolicy{}, fail("config", "gitleaks-history-policy-invalid")
		}
		for _, commit := range exception.Commits {
			if !requireHex(commit, 40) || allZero(commit) {
				return gitleaksHistoryPolicy{}, fail("config", "gitleaks-history-policy-invalid")
			}
		}
		for index, line := range exception.Lines {
			if line < 1 || (index > 0 && exception.Lines[index-1] >= line) {
				return gitleaksHistoryPolicy{}, fail("config", "gitleaks-history-policy-invalid")
			}
		}
		expected := make([]string, 0, len(exception.Fingerprints))
		for _, commit := range exception.Commits {
			for _, line := range exception.Lines {
				expected = append(expected, commit+":"+exception.Path+":"+exception.Rule+":"+strconv.Itoa(line))
			}
		}
		sort.Strings(expected)
		if !equalStrings(expected, exception.Fingerprints) {
			return gitleaksHistoryPolicy{}, fail("config", "gitleaks-history-policy-invalid")
		}
		issued, issuedErr := time.Parse("2006-01-02", exception.IssuedOn)
		expires, expiresErr := time.Parse("2006-01-02", exception.ExpiresOn)
		evaluationDate := evaluationTime.UTC().Truncate(24 * time.Hour)
		if issuedErr != nil || expiresErr != nil || !expires.After(issued) ||
			expires.Sub(issued) > MaxWaiverValidity ||
			issued.After(evaluationDate) ||
			!evaluationTime.UTC().Before(expires) {
			return gitleaksHistoryPolicy{}, fail("config", "gitleaks-history-policy-invalid")
		}
		for _, values := range [][]string{
			exception.HostedEvidence, exception.RemovalConditions, exception.RenewalRequirements,
		} {
			if len(values) == 0 || len(values) > 32 {
				return gitleaksHistoryPolicy{}, fail("config", "gitleaks-history-policy-invalid")
			}
			sorted, uniqueErr := stableUniqueStrings(values)
			if uniqueErr != nil || !equalStrings(sorted, values) {
				return gitleaksHistoryPolicy{}, fail("config", "gitleaks-history-policy-invalid")
			}
			for _, value := range values {
				if !safeHistoricalText(value) {
					return gitleaksHistoryPolicy{}, fail("config", "gitleaks-history-policy-invalid")
				}
			}
		}
	}
	return policy, nil
}

func validateGitleaksHistoricalBindings(
	config gitleaksConfigPolicy, history gitleaksHistoryPolicy,
) error {
	if len(history.Exceptions) == 0 {
		if len(config.Allowlists) != 0 {
			return fail("config", "gitleaks-history-policy-invalid")
		}
		return nil
	}
	var historical []gitleaksConfigAllowlist
	for _, allowlist := range config.Allowlists {
		if len(allowlist.Commits) != 0 {
			historical = append(historical, allowlist)
		}
	}
	if len(historical) != len(history.Exceptions) {
		return fail("config", "gitleaks-history-policy-invalid")
	}
	matched := make([]bool, len(historical))
	for _, exception := range history.Exceptions {
		found := -1
		for index, allowlist := range historical {
			if matched[index] ||
				!equalStrings(allowlist.TargetRules, []string{exception.Rule}) ||
				!equalStrings(allowlist.Commits, exception.Commits) ||
				!equalStrings(allowlist.Regexes, []string{exception.LinePattern}) ||
				allowlist.Condition != "AND" || allowlist.RegexTarget != "line" ||
				len(allowlist.Paths) != 1 ||
				gitleaksPathFromPattern(allowlist.Paths[0]) != exception.Path {
				continue
			}
			found = index
			break
		}
		if found < 0 {
			return fail("config", "gitleaks-history-policy-invalid")
		}
		matched[found] = true
	}
	return nil
}

func validateGitleaksHistoricalSources(
	policy gitleaksHistoryPolicy,
	resolve GitleaksHistoricalSourceResolver,
) error {
	if len(policy.Exceptions) == 0 {
		return nil
	}
	if resolve == nil {
		return fail("config", "gitleaks-history-policy-invalid")
	}
	for _, exception := range policy.Exceptions {
		pattern, err := regexp.Compile(exception.LinePattern)
		if err != nil {
			return fail("config", "gitleaks-history-policy-invalid")
		}
		for _, commit := range exception.Commits {
			content, err := resolve(commit, exception.Path)
			if err != nil || !utf8.Valid(content) {
				return fail("config", "gitleaks-history-policy-invalid")
			}
			lines := bytes.Split(content, []byte{'\n'})
			for _, line := range exception.Lines {
				if line < 1 || line > len(lines) || !pattern.Match(lines[line-1]) {
					return fail("config", "gitleaks-history-policy-invalid")
				}
			}
		}
	}
	return nil
}

func gitleaksPathFromPattern(value string) string {
	value = strings.TrimPrefix(value, "(^|/)")
	value = strings.TrimPrefix(value, "^")
	value = strings.TrimSuffix(value, "$")
	return strings.ReplaceAll(value, `\.`, ".")
}

func safeHistoricalText(value string) bool {
	return len(value) >= 20 && len(value) <= 2000 &&
		strings.TrimSpace(value) == value && !strings.ContainsRune(value, 0)
}

func normalizeGitleaksFinding(
	value any,
	version, scopeKind, subjectRoot string,
	resolve GitleaksContextResolver,
) (Finding, error) {
	object, ok := value.(map[string]any)
	required := []string{
		"RuleID", "Description", "StartLine", "EndLine", "StartColumn", "EndColumn",
		"Match", "Secret", "File", "SymlinkFile", "Commit", "Entropy", "Author",
		"Email", "Date", "Message", "Tags", "Fingerprint",
	}
	allowed := append(append([]string{}, required...), "Link")
	if !ok || !exactKeys(object, allowed, required) {
		return Finding{}, fail("parser", "gitleaks-finding-invalid")
	}
	ruleID, ruleOK := object["RuleID"].(string)
	rawPath, pathOK := object["File"].(string)
	commit, commitOK := object["Commit"].(string)
	match, matchOK := object["Match"].(string)
	secret, secretOK := object["Secret"].(string)
	symlink, symlinkOK := object["SymlinkFile"].(string)
	if !ruleOK || !ruleIDPattern.MatchString(ruleID) ||
		!pathOK || !commitOK || !matchOK || !secretOK || !symlinkOK ||
		len(match) > 1024*1024 || strings.ContainsRune(match, 0) ||
		secret != "REDACTED" || symlink != "" {
		return Finding{}, fail("evidence", "gitleaks-redaction-failed")
	}
	for _, key := range []string{"Description", "Author", "Email", "Date", "Message", "Fingerprint"} {
		text, ok := object[key].(string)
		if !ok || len(text) > 1024*1024 || strings.ContainsRune(text, 0) {
			return Finding{}, fail("parser", "gitleaks-finding-invalid")
		}
	}
	if link, exists := object["Link"]; exists {
		text, ok := link.(string)
		if !ok || len(text) > 1024*1024 || strings.ContainsRune(text, 0) {
			return Finding{}, fail("parser", "gitleaks-finding-invalid")
		}
	}
	if _, ok := object["Entropy"].(json.Number); !ok {
		return Finding{}, fail("parser", "gitleaks-finding-invalid")
	}
	tags, ok := object["Tags"].([]any)
	if !ok || len(tags) > 1000 {
		return Finding{}, fail("parser", "gitleaks-finding-invalid")
	}
	for _, tag := range tags {
		if text, ok := tag.(string); !ok || len(text) > 1024 {
			return Finding{}, fail("parser", "gitleaks-finding-invalid")
		}
	}
	startLine, startOK := boundedJSONInteger(object["StartLine"], 1, 1<<31-1)
	endLine, endOK := boundedJSONInteger(object["EndLine"], 1, 1<<31-1)
	startColumn, columnOK := boundedJSONInteger(object["StartColumn"], 1, 1<<31-1)
	if _, ok := boundedJSONInteger(object["EndColumn"], 1, 1<<31-1); !ok ||
		!startOK || !endOK || !columnOK || endLine < startLine {
		return Finding{}, fail("parser", "gitleaks-finding-invalid")
	}
	safePath, err := normalizeGitleaksPath(rawPath, subjectRoot, scopeKind)
	if err != nil {
		return Finding{}, err
	}
	if scopeKind == "current-source" {
		if commit != "" {
			return Finding{}, fail("scope", "gitleaks-scope-mismatch")
		}
	} else if (!requireHex(commit, 40) && !requireHex(commit, 64)) || allZero(commit) {
		return Finding{}, fail("scope", "gitleaks-scope-mismatch")
	}
	contextDigest, err := resolve(safePath, commit, startLine, endLine)
	if err != nil || !requireHex(contextDigest, 64) {
		return Finding{}, fail("evidence", "gitleaks-finding-invalid")
	}
	identity := map[string]any{
		"kind": "gitleaks/secret", "detector": ruleID, "contextDigest": contextDigest,
	}
	if commit != "" {
		identity["commit"] = commit
	}
	fingerprint, err := DigestJSON(map[string]any{
		"fingerprintVersion": 1, "adapterNamespace": "gitleaks",
		"adapterFingerprintMajor": 1, "ruleId": ruleID,
		"category": "secret-scanning",
		"repositoryRelativePathOrArtifactIdentity": safePath,
		"semanticIdentity":                         identity,
	})
	if err != nil {
		return Finding{}, err
	}
	evidenceDigest, err := DigestJSON(map[string]any{
		"kind": GitleaksEvidence, "ruleId": ruleID, "path": safePath,
		"contextDigest": contextDigest, "commit": commit,
	})
	if err != nil {
		return Finding{}, err
	}
	help := "https://github.com/gitleaks/gitleaks#readme"
	return Finding{
		Kind: "security-guard/finding", Version: 1, FingerprintVersion: 1,
		Fingerprint: fingerprint, AdapterID: "gitleaks", AdapterVersion: version,
		RuleID: ruleID, Category: "secret-scanning", Severity: "high",
		Confidence: "high", Title: "Gitleaks detector " + ruleID,
		Message: "Secret scanning reported detector " + ruleID + ".",
		Locations: []FindingLocation{{
			Path: safePath, StartLine: startLine, StartColumn: startColumn,
		}},
		Scope: []string{safePath}, Identity: identity,
		Evidence:        map[string]string{"kind": "redacted-normalized", "sha256": evidenceDigest},
		HelpURI:         &help,
		RuleEvidence:    &RuleEvidence{Kind: GitleaksEvidence, SemanticDigest: contextDigest},
		ComparisonState: "new", Disposition: "blocking", Waiver: nil,
	}, nil
}

func normalizeGitleaksPath(raw, subjectRoot, scopeKind string) (string, error) {
	if filepath.IsAbs(raw) {
		if scopeKind != "current-source" || !filepath.IsAbs(subjectRoot) {
			return "", fail("evidence", "gitleaks-path-outside-subject")
		}
		relative, err := filepath.Rel(subjectRoot, raw)
		if err != nil || relative == ".." ||
			strings.HasPrefix(relative, ".."+string(filepath.Separator)) ||
			filepath.IsAbs(relative) {
			return "", fail("evidence", "gitleaks-path-outside-subject")
		}
		raw = relative
	}
	safe, err := SafeRepositoryPath(filepath.ToSlash(raw))
	if err != nil {
		return "", err
	}
	return safe, nil
}

func RedactedContextDigest(content []byte, startLine, endLine int) (string, error) {
	if startLine < 1 || endLine < startLine {
		return "", fail("evidence", "gitleaks-finding-invalid")
	}
	lines := bytes.Split(content, []byte{'\n'})
	if startLine > len(lines) || endLine > len(lines) {
		return "", fail("evidence", "gitleaks-finding-invalid")
	}
	beforeStart := startLine - 3
	if beforeStart < 0 {
		beforeStart = 0
	}
	afterEnd := endLine + 2
	if afterEnd > len(lines) {
		afterEnd = len(lines)
	}
	digest := bytes.NewBuffer(nil)
	for _, line := range lines[beforeStart : startLine-1] {
		digest.Write(line)
		digest.WriteByte('\n')
	}
	digest.WriteString("<redacted-secret-span>\n")
	for _, line := range lines[endLine:afterEnd] {
		digest.Write(line)
		digest.WriteByte('\n')
	}
	return SHA256(digest.Bytes()), nil
}

func sortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Fingerprint != findings[j].Fingerprint {
			return findings[i].Fingerprint < findings[j].Fingerprint
		}
		left, right := findings[i].Locations[0], findings[j].Locations[0]
		if left.Path != right.Path {
			return left.Path < right.Path
		}
		if left.StartLine != right.StartLine {
			return left.StartLine < right.StartLine
		}
		return findings[i].RuleID < findings[j].RuleID
	})
}
