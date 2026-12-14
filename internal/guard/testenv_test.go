package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	fakeZizmorBinary    string
	fakeGitleaksBinary  string
	securityGuardBinary string
	fixtureConfigCache  sync.Map
	fixtureGitPaths     sync.Map
)

type fixtureGitMetadataPaths struct {
	gitDir    string
	commonDir string
}

func TestMain(m *testing.M) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		panic(err)
	}
	temporary, err := os.MkdirTemp("", "security-guard-testbin-")
	if err != nil {
		panic(err)
	}
	fakeZizmorBinary = filepath.Join(temporary, "zizmor")
	command := exec.Command("go", "build", "-trimpath", "-ldflags=-buildid=", "-o", fakeZizmorBinary, "./internal/testbin/fakezizmor")
	command.Dir = root
	command.Env = append(os.Environ(), "CGO_ENABLED=0", "GOWORK=off", "GOPROXY=off")
	if output, err := command.CombinedOutput(); err != nil {
		panic(fmt.Sprintf("build fake zizmor: %v: %s", err, output))
	}
	fakeGitleaksBinary = filepath.Join(temporary, "gitleaks")
	command = exec.Command("go", "build", "-trimpath", "-ldflags=-buildid=", "-o", fakeGitleaksBinary, "./internal/testbin/fakegitleaks")
	command.Dir = root
	command.Env = append(os.Environ(), "CGO_ENABLED=0", "GOWORK=off", "GOPROXY=off")
	if output, err := command.CombinedOutput(); err != nil {
		panic(fmt.Sprintf("build fake gitleaks: %v: %s", err, output))
	}
	securityGuardBinary = filepath.Join(temporary, "security-guard")
	command = exec.Command("go", "build", "-trimpath", "-ldflags=-buildid=", "-o", securityGuardBinary, "./cmd/security-guard")
	command.Dir = root
	command.Env = append(os.Environ(), "CGO_ENABLED=0", "GOWORK=off", "GOPROXY=off")
	if output, err := command.CombinedOutput(); err != nil {
		panic(fmt.Sprintf("build security-guard: %v: %s", err, output))
	}
	exitCode := m.Run()
	if err := os.RemoveAll(temporary); err != nil && exitCode == 0 {
		exitCode = 2
	}
	os.Exit(exitCode)
}

type testFixture struct {
	Root             string
	ToolRoot         string
	GitPath          string
	GitSHA256        string
	Runtime          *Runtime
	ToolPath         string
	GitleaksToolPath string
	Config           Config
}

func newFixture(t *testing.T, limits AdapterLimits) *testFixture {
	t.Helper()
	root := t.TempDir()
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	toolRoot := t.TempDir()
	gitPath := "/usr/bin/git"
	gitBytes, err := os.ReadFile(gitPath)
	if err != nil {
		t.Fatalf("read git: %v", err)
	}
	fakeBytes, err := os.ReadFile(fakeZizmorBinary)
	if err != nil {
		t.Fatalf("read fake: %v", err)
	}
	toolRelative := filepath.ToSlash(filepath.Join("zizmor", ZizmorVersion, runtime.GOOS+"-"+runtime.GOARCH, "zizmor"))
	toolPath := filepath.Join(toolRoot, filepath.FromSlash(toolRelative))
	if err := os.MkdirAll(filepath.Dir(toolPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(toolPath, fakeBytes, 0o500); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(toolPath, 0o500); err != nil {
		t.Fatal(err)
	}
	config := Config{
		Kind: "security-guard/config", Version: 1, Profile: "test", Network: "deny",
		LockFile:               ".security-guard/tools.lock.json",
		AdapterDefinitionPaths: []string{".security-guard/zizmor.adapter.json"},
		WaiverFiles:            []string{},
		WaiverPolicy: WaiverPolicy{
			MaxValidityDays: MaxWaiverValidityDays,
			AuthorizedApprovers: []WaiverApprover{{
				Identity: "test-security-reviewer", Authority: "test-protected-review",
			}},
			HighSeverityExceptions: []HighSeverityWaiverPolicy{},
		},
		Repository: RepositoryPolicyIdentity{
			Provider: "github", NumericID: "123", NodeID: "R_test",
			CanonicalSlug: "example/repository", ObjectFormat: "sha1",
		},
		SubjectLimits: SubjectLimits{
			MaxManifestEntries: 1000, MaxWorkflowFiles: 100,
			MaxWorkflowBytes: 1024 * 1024, MaxAggregateWorkflowBytes: 8 * 1024 * 1024,
		},
		Adapters: []ConfigAdapter{{
			ID: "zizmor", Required: true, Category: "workflow-analysis",
			Policy: "absolute-zero", DefinitionPath: ".security-guard/zizmor.adapter.json",
			Limits: limits,
		}},
	}
	lock := ToolLock{
		Kind: "security-guard/tool-lock", Version: 1,
		Tools: []Tool{{
			ID: "zizmor", Provider: "test", Version: ZizmorVersion,
			Platforms: []PlatformLock{{
				OS: runtime.GOOS, Arch: runtime.GOARCH,
				ArtifactURL:    "https://example.invalid/zizmor",
				ArtifactSHA256: SHA256(fakeBytes), ArchiveMember: "zizmor",
				ExecutablePath: toolRelative, ExecutableSHA256: SHA256(fakeBytes),
				VersionProbe: VersionProbe{Argv: []string{"--version"}, ExpectedStdout: "zizmor 1.32.0\n"},
			}},
		}},
	}
	definition := AdapterDefinition{
		Kind: "security-guard/adapter-definition", Version: 1, ID: "zizmor",
		ProtocolVersion: 1,
		Native: NativeAdapter{
			ToolID: "zizmor", Version: ZizmorVersion, OutputFormat: "json-v1",
			CleanExitCode: 0, FindingExitCode: 14,
		},
	}
	runGit(t, root, "init", "-q")
	writeJSONFile(t, filepath.Join(root, ConfigPath), config)
	writeJSONFile(t, filepath.Join(root, config.LockFile), lock)
	writeJSONFile(t, filepath.Join(root, config.AdapterDefinitionPaths[0]), definition)
	writeFile(t, filepath.Join(root, "README.md"), "fixture\n")
	runGit(t, root, "add", ".")
	runGit(t, root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "base")
	runtimeContext, err := BootstrapRuntime(RuntimeConfig{
		GitPath: gitPath, ExpectedGitSHA256: SHA256(gitBytes),
		ToolRoot: toolRoot, TestMode: true,
		Now: func() time.Time { return time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	t.Cleanup(runtimeContext.Cleanup)
	return &testFixture{
		Root: root, ToolRoot: toolRoot, GitPath: gitPath,
		GitSHA256: SHA256(gitBytes), Runtime: runtimeContext,
		ToolPath: toolPath, Config: config,
	}
}

func enableGitleaks(t *testing.T, fixture *testFixture, limits AdapterLimits) {
	t.Helper()
	fakeBytes, err := os.ReadFile(fakeGitleaksBinary)
	if err != nil {
		t.Fatal(err)
	}
	toolRelative := filepath.ToSlash(filepath.Join(
		"gitleaks", GitleaksVersion, runtime.GOOS+"-"+runtime.GOARCH, "gitleaks",
	))
	toolPath := filepath.Join(fixture.ToolRoot, filepath.FromSlash(toolRelative))
	if err := os.MkdirAll(filepath.Dir(toolPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(toolPath, fakeBytes, 0o500); err != nil {
		t.Fatal(err)
	}
	configPath := ".security-guard/gitleaks.toml"
	historyPath := ".security-guard/gitleaks-history.json"
	definitionPath := ".security-guard/gitleaks.adapter.json"
	gitleaksConfig := []byte(`[extend]
useDefault = true
`)
	historyPolicy := []byte(`{"$schema":"./gitleaks-historical-exceptions.schema.json","version":1,"exceptions":[]}`)
	definition := AdapterDefinition{
		Kind: "security-guard/adapter-definition", Version: 1,
		ID: "gitleaks", ProtocolVersion: 1,
		Native: NativeAdapter{
			ToolID: "gitleaks", Version: GitleaksVersion, OutputFormat: "json",
			CleanExitCode: 0, FindingExitCode: 1,
		},
		PolicyFiles: []AdapterPolicyFile{
			{Path: configPath, SHA256: SHA256(gitleaksConfig), Role: "config"},
			{Path: historyPath, SHA256: SHA256(historyPolicy), Role: "historical-exceptions"},
		},
		AuthorizedOwners: []string{"fixture-owner"},
	}
	fixture.Config.AdapterDefinitionPaths = append(
		fixture.Config.AdapterDefinitionPaths, definitionPath,
	)
	fixture.Config.SubjectLimits.MaxSourceFiles = 10_000
	fixture.Config.SubjectLimits.MaxSourceBytes = 16 * 1024 * 1024
	fixture.Config.SubjectLimits.MaxAggregateSourceBytes = 128 * 1024 * 1024
	fixture.Config.Adapters = append(fixture.Config.Adapters, ConfigAdapter{
		ID: "gitleaks", Required: true, Category: "secret-scanning",
		Policy: "absolute-zero", DefinitionPath: definitionPath,
		Scopes: []string{"current-source", "pr-range", "full-history"},
		Limits: limits,
	})
	lockBytes, err := os.ReadFile(filepath.Join(fixture.Root, fixture.Config.LockFile))
	if err != nil {
		t.Fatal(err)
	}
	lock, err := DecodeStrict[ToolLock](lockBytes)
	if err != nil {
		t.Fatal(err)
	}
	lock.Tools = append(lock.Tools, Tool{
		ID: "gitleaks", Provider: "test", Version: GitleaksVersion,
		Platforms: []PlatformLock{{
			OS: runtime.GOOS, Arch: runtime.GOARCH,
			ArtifactURL:    "https://example.invalid/gitleaks",
			ArtifactSHA256: SHA256(fakeBytes), ArchiveMember: "gitleaks",
			ExecutablePath: toolRelative, ExecutableSHA256: SHA256(fakeBytes),
			VersionProbe: VersionProbe{Argv: []string{"version"}, ExpectedStdout: GitleaksVersion + "\n"},
		}},
	})
	writeJSONFile(t, filepath.Join(fixture.Root, ConfigPath), fixture.Config)
	writeJSONFile(t, filepath.Join(fixture.Root, fixture.Config.LockFile), lock)
	writeJSONFile(t, filepath.Join(fixture.Root, definitionPath), definition)
	writeFile(t, filepath.Join(fixture.Root, configPath), string(gitleaksConfig))
	writeFile(t, filepath.Join(fixture.Root, historyPath), string(historyPolicy))
	runGit(t, fixture.Root, "add", ".security-guard")
	runGit(
		t, fixture.Root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
		"commit", "-qm", "enable gitleaks fixture",
	)
	fixture.GitleaksToolPath = toolPath
}

func defaultTestLimits() AdapterLimits {
	return AdapterLimits{
		TimeoutMS: 2000, TerminationGraceMS: 50, MaxOutputBytes: 1024 * 1024,
		MaxFindings: 100, MaxArgBytes: 1024 * 1024, MaxTempBytes: 8 * 1024 * 1024,
		MaxTempEntries: 10_000,
	}
}

func writeJSONFile(t *testing.T, name string, value any) {
	t.Helper()
	bytes, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, name, string(bytes)+"\n")
}

func writeFile(t *testing.T, name, value string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
}

func runGit(t *testing.T, root string, args ...string) string {
	t.Helper()
	output, err := runFixtureGitCommand(root, t.TempDir(), true, args...)
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, output)
	}
	return output
}

func runFixtureGitRaw(t *testing.T, root string, args ...string) string {
	t.Helper()
	output, err := runFixtureGitCommand(root, t.TempDir(), false, args...)
	if err != nil {
		t.Fatalf("raw fixture git %v: %v: %s", args, err, output)
	}
	return output
}

func runFixtureGitCommand(root, home string, inspectConfig bool, args ...string) (string, error) {
	if inspectConfig && fixtureGitRepositoryExists(root, home) {
		if err := assertNoFixtureExecutableConfig(root, home); err != nil {
			return "", err
		}
	}
	commandArgs, err := trustedGitArguments(append([]string{"-C", root}, args...))
	if err != nil {
		return "", err
	}
	command := exec.Command("/usr/bin/git", commandArgs...)
	command.Env = []string{
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_ATTR_NOSYSTEM=1", "GIT_NO_LAZY_FETCH=1",
		"GIT_NO_REPLACE_OBJECTS=1", "GIT_OPTIONAL_LOCKS=0",
		"GIT_TERMINAL_PROMPT=0", "HOME=" + home,
		"LANG=C.UTF-8", "LC_ALL=C.UTF-8", "TZ=UTC",
	}
	output, err := command.CombinedOutput()
	if err != nil {
		return string(output), err
	}
	if inspectConfig && fixtureGitRepositoryExists(root, home) {
		if err := assertNoFixtureExecutableConfig(root, home); err != nil {
			return string(output), err
		}
	}
	return string(output), nil
}

func fixtureGitRepositoryExists(root, home string) bool {
	_, err := runFixtureGitCommand(root, home, false, "rev-parse", "--git-dir")
	return err == nil
}

func assertNoFixtureExecutableConfig(root, home string) error {
	digest, err := fixtureGitConfigDigest(root, home)
	if err != nil {
		return err
	}
	cacheKey := root + ":" + digest
	if _, checked := fixtureConfigCache.Load(cacheKey); checked {
		return nil
	}
	scopes := []string{"--local"}
	worktreeConfig, err := runFixtureGitCommand(
		root, home, false,
		"config", "--local", "--type=bool", "--get", "extensions.worktreeConfig",
	)
	if err == nil {
		switch strings.TrimSpace(worktreeConfig) {
		case "true":
			exists, err := fixtureWorktreeConfigExists(root, home)
			if err != nil {
				return err
			}
			if exists {
				scopes = append(scopes, "--worktree")
			}
		case "false":
		default:
			return fmt.Errorf("fixture Git worktree config activation is invalid")
		}
	} else {
		var exitError *exec.ExitError
		if !errors.As(err, &exitError) || exitError.ExitCode() != 1 {
			return fmt.Errorf("fixture Git config is unreadable")
		}
	}
	for _, scope := range scopes {
		output, err := runFixtureGitCommand(
			root, home, false,
			"config", scope, "--no-includes", "--null", "--name-only", "--list",
		)
		if err != nil {
			return fmt.Errorf("fixture Git config is unreadable")
		}
		executable, err := GitConfigKeyListHasExecutionCapability([]byte(output))
		if err != nil {
			return fmt.Errorf("fixture Git config is malformed")
		}
		if executable {
			return fmt.Errorf("fixture Git executable config is present")
		}
	}
	fixtureConfigCache.Store(cacheKey, true)
	return nil
}

func fixtureGitConfigDigest(root, home string) (string, error) {
	paths, err := fixtureMetadataPaths(root, home)
	if err != nil {
		return "", err
	}
	var captured strings.Builder
	for _, path := range fixtureUniqueStrings([]string{
		filepath.Join(paths.commonDir, "config"),
		filepath.Join(paths.commonDir, "config.worktree"),
		filepath.Join(paths.gitDir, "config.worktree"),
	}) {
		label := "common-config"
		if filepath.Base(path) == "config.worktree" {
			label = "worktree-config:" + path
		}
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			_, _ = fmt.Fprintf(&captured, "%s:missing\n", label)
			continue
		}
		if err != nil || !info.Mode().IsRegular() ||
			info.Mode()&os.ModeSymlink != 0 ||
			info.Size() < 0 || info.Size() > 4*1024*1024 {
			return "", fmt.Errorf("fixture Git config metadata is unsafe")
		}
		content, err := os.ReadFile(path)
		after, afterErr := os.Lstat(path)
		if err != nil || afterErr != nil || !os.SameFile(info, after) ||
			int64(len(content)) != info.Size() {
			return "", fmt.Errorf("fixture Git config changed while reading")
		}
		_, _ = fmt.Fprintf(&captured, "%s:%s\n", label, SHA256(content))
	}
	return SHA256([]byte(captured.String())), nil
}

func fixtureMetadataPaths(root, home string) (fixtureGitMetadataPaths, error) {
	if cached, ok := fixtureGitPaths.Load(root); ok {
		return cached.(fixtureGitMetadataPaths), nil
	}
	gitDir, err := runFixtureGitCommand(
		root, home, false, "rev-parse", "--absolute-git-dir",
	)
	if err != nil {
		return fixtureGitMetadataPaths{}, err
	}
	commonDir, err := runFixtureGitCommand(
		root, home, false, "rev-parse", "--path-format=absolute", "--git-common-dir",
	)
	if err != nil {
		return fixtureGitMetadataPaths{}, err
	}
	paths := fixtureGitMetadataPaths{
		gitDir: strings.TrimSpace(gitDir), commonDir: strings.TrimSpace(commonDir),
	}
	if !filepath.IsAbs(paths.gitDir) || !filepath.IsAbs(paths.commonDir) {
		return fixtureGitMetadataPaths{}, fmt.Errorf("fixture Git metadata path is unsafe")
	}
	fixtureGitPaths.Store(root, paths)
	return paths, nil
}

func fixtureUniqueStrings(values []string) []string {
	output := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			output = append(output, value)
		}
	}
	return output
}

func fixtureWorktreeConfigExists(root, home string) (bool, error) {
	paths, err := fixtureMetadataPaths(root, home)
	if err != nil {
		return false, err
	}
	for _, path := range fixtureUniqueStrings([]string{
		filepath.Join(paths.commonDir, "config.worktree"),
		filepath.Join(paths.gitDir, "config.worktree"),
	}) {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() ||
			info.Mode()&os.ModeSymlink != 0 ||
			info.Size() < 0 || info.Size() > 4*1024*1024 {
			return false, fmt.Errorf("fixture Git worktree config metadata is unsafe")
		}
		return true, nil
	}
	return false, nil
}

func stageWorkflow(t *testing.T, fixture *testFixture, name, contents string) {
	t.Helper()
	writeFile(t, filepath.Join(fixture.Root, filepath.FromSlash(name)), contents)
	runGit(t, fixture.Root, "add", "--", name)
}
