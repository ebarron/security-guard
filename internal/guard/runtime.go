package guard

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"io"
	"os"
	"path/filepath"
	"runtime"
	runtimeDebug "runtime/debug"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/ebarron/security-guard/schemas"
)

type RuntimeConfig struct {
	GitPath           string
	ExpectedGitSHA256 string
	Authoritative     bool
	ToolRoot          string
	Now               func() time.Time
	TestMode          bool
	summaryWorkspace  *summaryWorkspace
	summaryIdentity   *summaryIdentityRecorder
}

type CapturedExecutable struct {
	Path       string
	SHA256     string
	ByteLength int64
	cleanup    func()
}

func (captured CapturedExecutable) Cleanup() {
	if captured.cleanup != nil {
		captured.cleanup()
	}
}

type Runtime struct {
	Config   RuntimeConfig
	Git      CapturedExecutable
	Identity RuntimeIdentity
}

func (runtime *Runtime) Cleanup() { runtime.Git.Cleanup() }

func DefaultRuntimeConfig() (RuntimeConfig, error) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return RuntimeConfig{}, fail("trust", "git-bootstrap-unsupported")
	}
	toolRoot := "/opt/security-guard/tools"
	if runtime.GOOS == "darwin" {
		toolRoot = "/Library/Application Support/security-guard/tools"
	}
	return RuntimeConfig{
		GitPath:  "/usr/bin/git",
		ToolRoot: toolRoot,
		Now:      time.Now,
	}, nil
}

func BootstrapRuntime(config RuntimeConfig) (*Runtime, error) {
	if err := schemas.VerifyPublished(); err != nil {
		return nil, fail("trust", "runtime-bundle-unavailable")
	}
	if !config.TestMode {
		if err := rejectDangerousEnvironment(); err != nil {
			return nil, err
		}
		if config.summaryWorkspace != nil {
			if err := rejectSummaryEnvironment(); err != nil {
				return nil, err
			}
		}
	}
	if !filepath.IsAbs(config.GitPath) {
		return nil, fail("trust", "absolute-path-required")
	}
	if config.Authoritative && !requireHex(config.ExpectedGitSHA256, 64) {
		return nil, fail("trust", "git-digest-required")
	}
	requireRoot := !config.TestMode && config.ExpectedGitSHA256 == "" && config.GitPath == "/usr/bin/git"
	git, err := inspectExecutable(config.GitPath, config.ExpectedGitSHA256, requireRoot, false)
	if err != nil {
		return nil, err
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.summaryWorkspace != nil {
		config.summaryIdentity = &summaryIdentityRecorder{}
	}
	probe, err := runTrustedGitProcess(context.Background(), git.Path, []string{"--version"}, "/", ProcessLimits{
		TerminationGrace: 100 * time.Millisecond,
		MaxOutputBytes:   64 * 1024,
		MaxTempBytes:     1024 * 1024,
		MaxTempEntries:   1000,
		MaxArgBytes:      64 * 1024,
	})
	if err != nil || probe.Status != 0 {
		return nil, fail("trust", "git-bootstrap-insecure")
	}
	version := strings.TrimSpace(string(probe.Stdout))
	if !strings.HasPrefix(version, "git version ") || strings.ContainsAny(version, "\r\n\x00") ||
		config.summaryWorkspace != nil && !summaryGitVersion.MatchString(version) {
		return nil, fail("trust", "git-bootstrap-insecure")
	}
	rechecked, err := inspectExecutable(config.GitPath, config.ExpectedGitSHA256, requireRoot, false)
	if err != nil || rechecked.SHA256 != git.SHA256 {
		return nil, fail("trust", "git-bootstrap-insecure")
	}
	executable, err := os.Executable()
	if err != nil {
		return nil, fail("trust", "runtime-bundle-unavailable")
	}
	executableBytes, err := os.ReadFile(executable)
	if err != nil {
		return nil, fail("trust", "runtime-bundle-unavailable")
	}
	identity, err := buildIdentity(executable, executableBytes)
	if err != nil {
		return nil, err
	}
	pathIdentity := "explicit-path-sha256:" + SHA256([]byte(config.GitPath))
	trust := "explicit-digest"
	if requireRoot {
		pathIdentity = "platform-git:/usr/bin/git"
		trust = "platform-root-owned-measured"
	}
	if config.TestMode {
		trust = "test-injected"
	}
	identity.Git = GitIdentity{
		PathIdentity:     pathIdentity,
		ExecutableSHA256: git.SHA256,
		Version:          version,
		ObjectFormat:     "unresolved",
		Trust:            trust,
	}
	return &Runtime{Config: config, Git: git, Identity: identity}, nil
}

func buildIdentity(executable string, executableBytes []byte) (RuntimeIdentity, error) {
	_ = executable
	info, err := buildinfo.Read(bytes.NewReader(executableBytes))
	if err != nil {
		return RuntimeIdentity{}, fail("trust", "runtime-bundle-unavailable")
	}
	identity := RuntimeIdentity{
		GoVersion:        info.GoVersion,
		ExecutableSHA256: SHA256(executableBytes),
		MainModule:       moduleIdentity(&info.Main),
		Dependencies:     []ModuleIdentity{},
		BuildSettings:    []BuildSetting{},
		ReleaseBuilt:     releaseBuildIdentity(info),
	}
	for _, dependency := range info.Deps {
		identity.Dependencies = append(identity.Dependencies, moduleIdentity(dependency))
	}
	sort.Slice(identity.Dependencies, func(i, j int) bool {
		if identity.Dependencies[i].Path == identity.Dependencies[j].Path {
			return identity.Dependencies[i].Version < identity.Dependencies[j].Version
		}
		return identity.Dependencies[i].Path < identity.Dependencies[j].Path
	})
	allowedSettings := map[string]bool{
		"CGO_ENABLED": true, "GOARCH": true, "GOOS": true,
		"vcs": true, "vcs.modified": true, "vcs.revision": true, "vcs.time": true,
	}
	allBuildSettings := make([]BuildSetting, 0, len(info.Settings))
	for _, setting := range info.Settings {
		allBuildSettings = append(allBuildSettings, BuildSetting{Key: setting.Key, Value: setting.Value})
		if allowedSettings[setting.Key] {
			identity.BuildSettings = append(identity.BuildSettings, BuildSetting{
				Key: setting.Key, Value: setting.Value,
			})
		}
	}
	sort.Slice(identity.BuildSettings, func(i, j int) bool {
		return identity.BuildSettings[i].Key < identity.BuildSettings[j].Key
	})
	sort.Slice(allBuildSettings, func(i, j int) bool {
		if allBuildSettings[i].Key == allBuildSettings[j].Key {
			return allBuildSettings[i].Value < allBuildSettings[j].Value
		}
		return allBuildSettings[i].Key < allBuildSettings[j].Key
	})
	buildInfoDigest, err := DigestJSON(map[string]any{
		"goVersion": identity.GoVersion, "mainModule": identity.MainModule,
		"dependencies": identity.Dependencies, "buildSettings": allBuildSettings,
	})
	if err != nil {
		return RuntimeIdentity{}, err
	}
	identity.BuildInfoSHA256 = buildInfoDigest
	return identity, nil
}

func moduleIdentity(module *runtimeDebug.Module) ModuleIdentity {
	identity := ModuleIdentity{Path: module.Path, Version: module.Version, Sum: module.Sum}
	if module.Replace != nil {
		replacement := ModuleIdentity{
			Path: module.Replace.Path, Version: module.Replace.Version, Sum: module.Replace.Sum,
		}
		if replacement.Version == "" && replacement.Sum == "" {
			replacement.Path = "local-path-sha256:" + SHA256([]byte(replacement.Path))
		}
		identity.Replacement = &replacement
	}
	return identity
}

func releaseBuildIdentity(info *runtimeDebug.BuildInfo) bool {
	if info.Main.Version == "" || info.Main.Version == "(devel)" ||
		!strings.HasPrefix(info.Main.Version, "v") || !strings.HasPrefix(info.Main.Sum, "h1:") ||
		info.Main.Replace != nil {
		return false
	}
	for _, dependency := range info.Deps {
		if dependency.Replace != nil && dependency.Replace.Version == "" {
			return false
		}
	}
	for _, setting := range info.Settings {
		if setting.Key == "vcs.modified" && setting.Value == "true" {
			return false
		}
	}
	return true
}

func rejectDangerousEnvironment() error {
	exact := map[string]bool{
		"ENV": true, "BASH_ENV": true, "CDPATH": true, "GIT_EXEC_PATH": true,
		"GIT_TEMPLATE_DIR": true, "HOME": false, "IFS": true, "LD_PRELOAD": true,
		"NODE_OPTIONS": true, "PATH": false, "PYTHONPATH": true, "RUBYOPT": true,
		"SECURITY_GUARD_GIT": true, "SECURITY_GUARD_TOOL_ROOT": true,
	}
	for _, item := range os.Environ() {
		name, _, _ := strings.Cut(item, "=")
		if exact[name] || strings.HasPrefix(name, "DYLD_") || strings.HasPrefix(name, "GIT_") {
			return fail("trust", "forbidden-runtime-environment")
		}
	}
	return nil
}

func rejectSummaryEnvironment() error {
	for _, name := range []string{"XDG_CACHE_HOME", "XDG_CONFIG_HOME"} {
		if _, exists := os.LookupEnv(name); exists {
			return fail("trust", "forbidden-runtime-environment")
		}
	}
	return nil
}

func inspectExecutable(source, expected string, requireRoot, makeCopy bool) (CapturedExecutable, error) {
	return inspectExecutableAt(source, expected, requireRoot, makeCopy, nil)
}

func inspectExecutableAt(source, expected string, requireRoot, makeCopy bool, runRoot *RunRoot) (CapturedExecutable, error) {
	var empty CapturedExecutable
	if !filepath.IsAbs(source) {
		return empty, fail("trust", "absolute-path-required")
	}
	metadata, err := os.Lstat(source)
	if err != nil {
		return empty, fail("tool", "tool-missing")
	}
	if !metadata.Mode().IsRegular() || metadata.Mode()&os.ModeSymlink != 0 ||
		metadata.Mode().Perm()&0o111 == 0 || metadata.Mode().Perm()&0o022 != 0 {
		return empty, fail("trust", "tool-not-executable")
	}
	if metadata.Size() <= 0 || metadata.Size() > maxBootstrapRunBytes {
		return empty, fail("trust", "tool-not-executable")
	}
	if runRoot != nil {
		if err := runRoot.ReserveKnown(metadata.Size()); err != nil {
			return empty, err
		}
	}
	stat, ok := metadata.Sys().(*syscall.Stat_t)
	if !ok || (requireRoot && stat.Uid != 0) {
		return empty, fail("trust", "git-bootstrap-insecure")
	}
	if requireRoot {
		parent, err := os.Stat(filepath.Dir(source))
		if err != nil {
			return empty, fail("trust", "git-bootstrap-insecure")
		}
		parentStat, ok := parent.Sys().(*syscall.Stat_t)
		if !ok || parentStat.Uid != 0 || parent.Mode().Perm()&0o022 != 0 {
			return empty, fail("trust", "git-bootstrap-insecure")
		}
	}
	fd, err := syscall.Open(source, syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return empty, fail("trust", "tool-not-executable")
	}
	file := os.NewFile(uintptr(fd), filepath.Base(source))
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return empty, fail("trust", "tool-not-executable")
	}
	openedStat, ok := opened.Sys().(*syscall.Stat_t)
	if !ok || openedStat.Dev != stat.Dev || openedStat.Ino != stat.Ino {
		return empty, fail("trust", "tool-not-executable")
	}
	bytes, err := io.ReadAll(io.LimitReader(file, metadata.Size()+1))
	if err != nil || int64(len(bytes)) != metadata.Size() {
		return empty, fail("tool", "tool-missing")
	}
	digest := SHA256(bytes)
	if expected != "" && digest != expected {
		return empty, fail("tool", "tool-checksum-mismatch")
	}
	if !makeCopy {
		return CapturedExecutable{Path: source, SHA256: digest, ByteLength: int64(len(bytes))}, nil
	}
	parent := privateTempRoot
	prefix := "security-guard-executable-"
	if runRoot != nil {
		parent = runRoot.Path
		prefix = "executable-"
	}
	privateRoot, err := os.MkdirTemp(parent, prefix)
	if err != nil {
		return empty, fail("tool", "tool-copy-mismatch")
	}
	cleanup := func() { _ = os.RemoveAll(privateRoot) }
	destination := filepath.Join(privateRoot, filepath.Base(source))
	if err := os.WriteFile(destination, bytes, 0o500); err != nil {
		cleanup()
		return empty, fail("tool", "tool-copy-mismatch")
	}
	copyBytes, err := os.ReadFile(destination)
	if err != nil || SHA256(copyBytes) != digest {
		cleanup()
		return empty, fail("tool", "tool-copy-mismatch")
	}
	return CapturedExecutable{
		Path: destination, SHA256: digest, ByteLength: int64(len(bytes)), cleanup: cleanup,
	}, nil
}
