package harness_test

import (
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/ebarron/security-guard/schemas"
)

const (
	fixedGitDate       = "2026-11-18T12:00:00Z"
	defaultWorkflow    = ".github/workflows/tenant-blue/security/deep/review.yaml"
	lockPath           = ".security-guard/locks/offline-tools.json"
	definitionPath     = ".security-guard/adapters/workflows/zizmor-v1.json"
	rootIntegrationEnv = "SECURITY_GUARD_ROOT_INTEGRATION"
	pinnedRootImage    = "sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb"
	pinnedRootArch     = "arm64"
	pinnedRootGit      = "git version 2.54.0"
	pinnedRootGitHash  = "bcbd198c0f82e788da87293cebffc5b0fa39784ad1b9e32c83dfe9b12b86b50e"
)

var (
	moduleRoot           string
	suiteRoot            string
	suiteHome            string
	productionGuard      string
	fakeZizmor           string
	wrongZizmor          string
	fakeZizmorDigest     string
	wrongZizmorDigest    string
	gitDigest            string
	linuxProductionGuard string
	linuxFakeZizmor      string
	linuxFakeDigest      string
)

func TestMain(m *testing.M) {
	os.Exit(runHarnessTests(m))
}

func runHarnessTests(m *testing.M) (exitCode int) {
	var err error
	moduleRoot, err = filepath.Abs("..")
	if err != nil {
		fmt.Fprintf(os.Stderr, "harness setup: module root: %v\n", err)
		return 2
	}
	suiteRoot, err = os.MkdirTemp("", "security-guard-neutral-harness-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "harness setup: temporary root: %v\n", err)
		return 2
	}
	defer func() {
		if cleanupErr := os.RemoveAll(suiteRoot); cleanupErr != nil && exitCode == 0 {
			fmt.Fprintf(os.Stderr, "harness cleanup: %v\n", cleanupErr)
			exitCode = 2
		}
	}()
	setupFailed := func(err error) int {
		fmt.Fprintf(os.Stderr, "harness setup: %v\n", err)
		return 2
	}
	suiteHome = filepath.Join(suiteRoot, "home")
	if err := os.MkdirAll(suiteHome, 0o700); err != nil {
		return setupFailed(err)
	}
	productionGuard = filepath.Join(suiteRoot, "security-guard")
	fakeZizmor = filepath.Join(suiteRoot, "fake-zizmor")
	wrongZizmor = filepath.Join(suiteRoot, "wrong-zizmor")
	for _, build := range []struct {
		destination string
		source      string
		goos        string
		goarch      string
	}{
		{productionGuard, "./cmd/security-guard", runtime.GOOS, runtime.GOARCH},
		{fakeZizmor, "./harness/testbin/fakezizmor", runtime.GOOS, runtime.GOARCH},
		{wrongZizmor, "./harness/testbin/wrongzizmor", runtime.GOOS, runtime.GOARCH},
	} {
		if err := buildBinary(build.destination, build.source, build.goos, build.goarch); err != nil {
			return setupFailed(err)
		}
	}
	if fakeZizmorDigest, err = fileSHA256(fakeZizmor); err != nil {
		return setupFailed(err)
	}
	if wrongZizmorDigest, err = fileSHA256(wrongZizmor); err != nil {
		return setupFailed(err)
	}
	if gitDigest, err = fileSHA256("/usr/bin/git"); err != nil {
		return setupFailed(err)
	}
	if os.Getenv(rootIntegrationEnv) == "1" {
		linuxProductionGuard = filepath.Join(suiteRoot, "security-guard-linux-arm64")
		linuxFakeZizmor = filepath.Join(suiteRoot, "fake-zizmor-linux-arm64")
		if err := buildBinary(
			linuxProductionGuard,
			"./cmd/security-guard",
			"linux",
			"arm64",
		); err != nil {
			return setupFailed(err)
		}
		if err := buildBinary(
			linuxFakeZizmor,
			"./harness/testbin/fakezizmor",
			"linux",
			"arm64",
		); err != nil {
			return setupFailed(err)
		}
		if linuxFakeDigest, err = fileSHA256(linuxFakeZizmor); err != nil {
			return setupFailed(err)
		}
	}
	return m.Run()
}

func buildBinary(destination, source, goos, goarch string) error {
	command := exec.Command(
		"go", "build", "-trimpath", "-buildvcs=false",
		"-ldflags=-buildid=", "-o", destination, source,
	)
	command.Dir = moduleRoot
	command.Env = append(goOfflineEnvironment(),
		"CGO_ENABLED=0",
		"GOOS="+goos,
		"GOARCH="+goarch,
	)
	if output, err := command.CombinedOutput(); err != nil {
		return fmt.Errorf("build %s for %s/%s: %w\n%s", source, goos, goarch, err, output)
	}
	return nil
}

func goOfflineEnvironment() []string {
	environment := filteredEnvironment(
		"CGO_ENABLED", "GOARCH", "GOENV", "GOFLAGS", "GOINSECURE",
		"GONOPROXY", "GONOSUMDB", "GOOS", "GOPRIVATE", "GOPROXY",
		"GOSUMDB", "GOTOOLCHAIN", "GOWORK",
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
		"http_proxy", "https_proxy", "all_proxy", "no_proxy",
	)
	return append(environment,
		"GOENV=off",
		"GOFLAGS=",
		"GOINSECURE=",
		"GONOPROXY=",
		"GONOSUMDB=",
		"GOPRIVATE=",
		"GOPROXY=off",
		"GOSUMDB=off",
		"GOTOOLCHAIN=local",
		"GOWORK=off",
	)
}

func filteredEnvironment(names ...string) []string {
	rejected := map[string]bool{}
	for _, name := range names {
		rejected[name] = true
	}
	output := make([]string, 0, len(os.Environ()))
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if !rejected[name] {
			output = append(output, entry)
		}
	}
	return output
}

type toolState string

const (
	toolReady   toolState = "ready"
	toolMissing toolState = "missing"
	toolWrong   toolState = "wrong"
)

type repositoryOptions struct {
	ObjectFormat    string
	WorkflowPath    string
	Marker          string
	TimeoutMS       int
	Tool            toolState
	IdentityOrdinal int
	TargetOS        string
	TargetArch      string
	ToolBinary      string
	ToolDigest      string
}

type fixtureRepository struct {
	Root               string
	ToolRoot           string
	ToolPath           string
	ObjectFormat       string
	WorkflowPath       string
	ToolRelativePath   string
	Config             map[string]any
	Lock               map[string]any
	Definition         map[string]any
	RepositoryIdentity map[string]any
}

func newFixtureRepository(t *testing.T, options repositoryOptions) *fixtureRepository {
	t.Helper()
	repository := newEmptyRepository(t, options)
	repository.writePolicy(t)
	writeFile(t, filepath.Join(repository.Root, filepath.FromSlash(repository.WorkflowPath)), workflow(options.Marker))
	writeFile(t, filepath.Join(repository.Root, "docs", "architecture", "overview.md"), "second repository fixture\n")
	git(t, repository.Root, "add", "--", ".")
	commit(t, repository.Root, "repository-neutral base")
	return repository
}

func newEmptyRepository(t *testing.T, options repositoryOptions) *fixtureRepository {
	t.Helper()
	if options.ObjectFormat == "" {
		options.ObjectFormat = "sha1"
	}
	if options.WorkflowPath == "" {
		options.WorkflowPath = defaultWorkflow
	}
	if options.Marker == "" {
		options.Marker = "guard-fixture: clean"
	}
	if options.TimeoutMS == 0 {
		options.TimeoutMS = 2000
	}
	if options.Tool == "" {
		options.Tool = toolReady
	}
	if options.TargetOS == "" {
		options.TargetOS = runtime.GOOS
	}
	if options.TargetArch == "" {
		options.TargetArch = runtime.GOARCH
	}
	if options.ToolBinary == "" {
		options.ToolBinary = fakeZizmor
	}
	if options.ToolDigest == "" {
		options.ToolDigest = fakeZizmorDigest
	}
	parent := t.TempDir()
	parent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(parent, "materialized-second-repository")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if output, err := gitCommand(root, "init", "-q", "--object-format="+options.ObjectFormat); err != nil {
		t.Fatalf("git init %s: %v\n%s", options.ObjectFormat, err, output)
	}
	toolRoot := filepath.Join(parent, "offline-tool-root")
	if err := os.MkdirAll(toolRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	relative := filepath.ToSlash(filepath.Join(
		"repository-fixtures", "workflow-analysis", "zizmor", "1.32.0",
		options.TargetOS+"-"+options.TargetArch, "runner",
	))
	source := options.ToolBinary
	expectedDigest := options.ToolDigest
	switch options.Tool {
	case toolReady:
	case toolMissing:
		source = ""
	case toolWrong:
		source = wrongZizmor
		expectedDigest = wrongZizmorDigest
	default:
		t.Fatalf("unknown tool state %q", options.Tool)
	}
	destination := filepath.Join(toolRoot, filepath.FromSlash(relative))
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		t.Fatal(err)
	}
	if source != "" {
		copyExecutable(t, source, destination)
	}
	ordinal := options.IdentityOrdinal
	if ordinal == 0 {
		ordinal = 1
	}
	identity := map[string]any{
		"provider":      "github",
		"numericId":     strconv.Itoa(882000 + ordinal),
		"nodeId":        fmt.Sprintf("R_neutral_second_repository_%d", ordinal),
		"canonicalSlug": fmt.Sprintf("neutral-labs/second-repository-%d", ordinal),
		"objectFormat":  options.ObjectFormat,
	}
	repository := &fixtureRepository{
		Root:               root,
		ToolRoot:           toolRoot,
		ToolPath:           destination,
		ObjectFormat:       options.ObjectFormat,
		WorkflowPath:       options.WorkflowPath,
		ToolRelativePath:   relative,
		RepositoryIdentity: identity,
	}
	config, lock, definition := repository.policyDocuments(options.TimeoutMS, options.TargetOS, options.TargetArch)
	platform := lock["tools"].([]any)[0].(map[string]any)["platforms"].([]any)[0].(map[string]any)
	platform["executableSha256"] = expectedDigest
	platform["artifactSha256"] = expectedDigest
	repository.Config = config
	repository.Lock = lock
	repository.Definition = definition
	return repository
}

func (repository *fixtureRepository) policyDocuments(timeoutMS int, targetOS, targetArch string) (map[string]any, map[string]any, map[string]any) {
	config := map[string]any{
		"kind":                   "security-guard/config",
		"version":                1,
		"profile":                "repository-neutral-second-repository",
		"network":                "deny",
		"lockFile":               lockPath,
		"adapterDefinitionPaths": []any{definitionPath},
		"waiverFiles":            []any{},
		"waiverPolicy": map[string]any{
			"maxValidityDays":        90,
			"authorizedApprovers":    []any{},
			"highSeverityExceptions": []any{},
		},
		"repository": repository.RepositoryIdentity,
		"subjectLimits": map[string]any{
			"maxManifestEntries":        10000,
			"maxWorkflowFiles":          1000,
			"maxWorkflowBytes":          1048576,
			"maxAggregateWorkflowBytes": 16777216,
		},
		"adapters": []any{map[string]any{
			"id":             "zizmor",
			"required":       true,
			"category":       "workflow-analysis",
			"policy":         "absolute-zero",
			"definitionPath": definitionPath,
			"limits": map[string]any{
				"timeoutMs":          timeoutMS,
				"terminationGraceMs": 25,
				"maxOutputBytes":     4194304,
				"maxFindings":        1000,
				"maxArgBytes":        65536,
				"maxTempBytes":       33554432,
				"maxTempEntries":     10000,
			},
		}},
	}
	lock := map[string]any{
		"kind":    "security-guard/tool-lock",
		"version": 1,
		"tools": []any{map[string]any{
			"id":       "zizmor",
			"provider": "repository-pinned-offline-fixture",
			"version":  "1.32.0",
			"platforms": []any{map[string]any{
				"os":               targetOS,
				"arch":             targetArch,
				"artifactUrl":      "https://example.invalid/offline/zizmor-1.32.0.tar.zst",
				"artifactSha256":   fakeZizmorDigest,
				"archiveMember":    "bin/zizmor",
				"executablePath":   repository.ToolRelativePath,
				"executableSha256": fakeZizmorDigest,
				"versionProbe": map[string]any{
					"argv":           []any{"--version"},
					"expectedStdout": "zizmor 1.32.0\n",
				},
			}},
		}},
	}
	definition := map[string]any{
		"kind":            "security-guard/adapter-definition",
		"version":         1,
		"id":              "zizmor",
		"protocolVersion": 1,
		"native": map[string]any{
			"toolId":          "zizmor",
			"version":         "1.32.0",
			"outputFormat":    "json-v1",
			"cleanExitCode":   0,
			"findingExitCode": 14,
		},
	}
	return config, lock, definition
}

func (repository *fixtureRepository) writePolicy(t *testing.T) {
	t.Helper()
	for name, value := range map[string]any{
		"config":             repository.Config,
		"tool-lock":          repository.Lock,
		"adapter-definition": repository.Definition,
	} {
		if err := schemas.Validate(name, value); err != nil {
			t.Fatalf("%s fixture schema: %v", name, err)
		}
	}
	writeJSON(t, filepath.Join(repository.Root, ".security-guard", "config.json"), repository.Config)
	writeJSON(t, filepath.Join(repository.Root, filepath.FromSlash(lockPath)), repository.Lock)
	writeJSON(t, filepath.Join(repository.Root, filepath.FromSlash(definitionPath)), repository.Definition)
}

func workflow(marker string) string {
	marker = strings.ReplaceAll(marker, "\n", "\n# ")
	return `name: repository neutral fixture
# ` + marker + `
on:
  push:
permissions:
  contents: read
jobs:
  inspect:
    runs-on: ubuntu-latest
    steps:
      - run: echo fixture
`
}

func writeJSON(t *testing.T, name string, value any) []byte {
	t.Helper()
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	writeBytes(t, name, data)
	return data
}

func writeFile(t *testing.T, name, value string) {
	t.Helper()
	writeBytes(t, name, []byte(value))
}

func writeBytes(t *testing.T, name string, value []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, value, 0o600); err != nil {
		t.Fatal(err)
	}
}

func copyExecutable(t *testing.T, source, destination string) {
	t.Helper()
	data, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(destination, data, 0o500); err != nil {
		t.Fatal(err)
	}
}

func fileSHA256(name string) (string, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return "", err
	}
	return bytesSHA256(data), nil
}

func bytesSHA256(value []byte) string {
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:])
}

func git(t *testing.T, root string, args ...string) string {
	t.Helper()
	output, err := gitCommand(root, args...)
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, output)
	}
	return strings.TrimSpace(string(output))
}

func gitCommand(root string, args ...string) ([]byte, error) {
	commandArgs := []string{
		"--no-replace-objects",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-C", root,
	}
	commandArgs = append(commandArgs, args...)
	command := exec.Command("/usr/bin/git", commandArgs...)
	command.Env = []string{
		"GIT_AUTHOR_DATE=" + fixedGitDate,
		"GIT_COMMITTER_DATE=" + fixedGitDate,
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_TERMINAL_PROMPT=0",
		"HOME=" + suiteHome,
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
		"PATH=/usr/bin:/bin",
		"TZ=UTC",
	}
	return command.CombinedOutput()
}

func commit(t *testing.T, root, message string) string {
	t.Helper()
	git(
		t, root,
		"-c", "user.name=Neutral Fixture",
		"-c", "user.email=neutral-fixture@example.invalid",
		"commit", "-qm", message,
	)
	return git(t, root, "rev-parse", "HEAD")
}

type cliResult struct {
	ExitCode int
	Stdout   []byte
	Stderr   []byte
}

func (repository *fixtureRepository) runGuard(t *testing.T, argv ...string) cliResult {
	t.Helper()
	argv = append(argv,
		"--root", repository.Root,
		"--git", "/usr/bin/git",
		"--git-sha256", gitDigest,
	)
	return runProcess(t, productionGuard, productionEnvironment(nil), argv...)
}

func (repository *fixtureRepository) runGuardWithEnvironment(t *testing.T, extra map[string]string, argv ...string) cliResult {
	t.Helper()
	argv = append(argv,
		"--root", repository.Root,
		"--git", "/usr/bin/git",
		"--git-sha256", gitDigest,
	)
	return runProcess(t, productionGuard, productionEnvironment(extra), argv...)
}

func runHelp(t *testing.T, argv ...string) cliResult {
	t.Helper()
	return runProcess(t, productionGuard, productionEnvironment(nil), argv...)
}

func productionEnvironment(extra map[string]string) []string {
	environment := map[string]string{
		"HOME":   suiteHome,
		"LANG":   "C.UTF-8",
		"LC_ALL": "C.UTF-8",
		"PATH":   "/usr/bin:/bin",
		"TMPDIR": suiteRoot,
		"TZ":     "UTC",
	}
	for name, value := range extra {
		environment[name] = value
	}
	output := make([]string, 0, len(environment))
	for name, value := range environment {
		output = append(output, name+"="+value)
	}
	return output
}

func runProcess(t *testing.T, binary string, environment []string, argv ...string) cliResult {
	t.Helper()
	command := exec.Command(binary, argv...)
	command.Env = environment
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	exitCode := 0
	if err != nil {
		var exitError *exec.ExitError
		if !errors.As(err, &exitError) {
			t.Fatalf("launch %s: %v", filepath.Base(binary), err)
		}
		exitCode = exitError.ExitCode()
	}
	return cliResult{ExitCode: exitCode, Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
}

func decodeObject(t *testing.T, data []byte) map[string]any {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value map[string]any
	if err := decoder.Decode(&value); err != nil {
		t.Fatalf("decode JSON evidence: %v\n%s", err, data)
	}
	return value
}

func decodeSummaryObject(t *testing.T, data []byte) map[string]any {
	t.Helper()
	if len(data) == 0 || len(data) > 65_536 {
		t.Fatalf("summary bytes=%d", len(data))
	}
	value := decodeObject(t, data)
	if err := schemas.Validate("summary", value); err != nil {
		t.Fatalf("summary schema: %v\n%s", err, data)
	}
	return value
}

func nestedObject(t *testing.T, value map[string]any, keys ...string) map[string]any {
	t.Helper()
	current := value
	for _, key := range keys {
		next, ok := current[key].(map[string]any)
		if !ok {
			t.Fatalf("missing object %v in %#v", keys, value)
		}
		current = next
	}
	return current
}

func stringValue(t *testing.T, value map[string]any, key string) string {
	t.Helper()
	output, ok := value[key].(string)
	if !ok {
		t.Fatalf("%s is not a string in %#v", key, value)
	}
	return output
}

func arrayValue(t *testing.T, value map[string]any, key string) []any {
	t.Helper()
	output, ok := value[key].([]any)
	if !ok {
		t.Fatalf("%s is not an array in %#v", key, value)
	}
	return output
}

func assertExit(t *testing.T, result cliResult, expected int) {
	t.Helper()
	if result.ExitCode != expected {
		t.Fatalf("exit=%d want=%d\nstdout=%s\nstderr=%s", result.ExitCode, expected, result.Stdout, result.Stderr)
	}
	if len(result.Stderr) != 0 {
		t.Fatalf("public CLI wrote stderr: %s", result.Stderr)
	}
}

func errorCodes(t *testing.T, evidence map[string]any) []string {
	t.Helper()
	raw := arrayValue(t, evidence, "errors")
	output := make([]string, 0, len(raw))
	for _, entry := range raw {
		object, ok := entry.(map[string]any)
		if !ok {
			t.Fatalf("invalid error entry %#v", entry)
		}
		output = append(output, stringValue(t, object, "code"))
	}
	return output
}

func containsString(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func supportsObjectFormat(format string) bool {
	root, err := os.MkdirTemp(suiteRoot, "object-format-probe-")
	if err != nil {
		return false
	}
	defer os.RemoveAll(root)
	_, err = gitCommand(root, "init", "-q", "--object-format="+format)
	return err == nil
}

func assertNoPrivateEvidence(t *testing.T, repository *fixtureRepository, result cliResult) {
	t.Helper()
	combined := append(append([]byte{}, result.Stdout...), result.Stderr...)
	for _, forbidden := range []string{
		repository.Root,
		repository.ToolRoot,
		suiteRoot,
		"/fixture/",
		"/opt/security-guard/",
		"/private/tmp/",
		"/tmp/",
		"/var/folders/",
		"SUPER_SECRET_MARKER",
		"SECRET_TOKEN_CANARY",
	} {
		if bytes.Contains(combined, []byte(forbidden)) {
			t.Fatalf("public evidence leaked forbidden value class %q", forbidden)
		}
	}
}

func TestLaunchedProductionBinaryIsCGODisabledAndNotRaceEvidence(t *testing.T) {
	info, err := buildinfo.ReadFile(productionGuard)
	if err != nil {
		t.Fatal(err)
	}
	settings := map[string]string{}
	for _, setting := range info.Settings {
		settings[setting.Key] = setting.Value
	}
	if settings["CGO_ENABLED"] != "0" {
		t.Fatalf("production boundary binary CGO=%q", settings["CGO_ENABLED"])
	}
	// Race coverage for guard internals comes from `go test -race ./...`.
	// This subprocess is deliberately the reproducible CGO-free production
	// binary and is not represented as race-instrumented evidence.
}
