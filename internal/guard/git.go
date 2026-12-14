package guard

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

type GitRepository struct {
	Root           string
	Executable     string
	ExecutableHash string
	ExpectedHash   string
	TestMode       bool
	RunRoot        *RunRoot
	workspace      *summaryWorkspace
	metadata       *gitMetadataBoundary
	objectFormat   string
	consumed       map[string]consumedGitObject
	treeClosures   map[string]*verifiedTreeClosure
	commitClosures map[string]bool
}

type gitMetadataBoundary struct {
	worktree       string
	gitDir         string
	commonDir      string
	controlPath    string
	controlHash    string
	control        fileIdentity
	gitDirIdentity fileIdentity
	commonIdentity fileIdentity
	configs        []gitConfigBoundary
	configChecked  bool
}

type gitConfigBoundary struct {
	path     string
	exists   bool
	digest   string
	identity fileIdentity
}

type GitBlob struct {
	Path     string
	ObjectID string
	Mode     string
	Type     string
	Bytes    []byte
}

type consumedGitObject struct {
	ObjectID    string
	ObjectType  string
	MaxBytes    int
	Environment []string
}

type verifiedTreeEntry struct {
	Path     string
	Mode     string
	Type     string
	ObjectID string
}

type verifiedTreeClosure struct {
	TreeID  string
	Entries map[string]verifiedTreeEntry
}

const (
	maxVerifiedCommitBytes = 16 * 1024 * 1024
	maxVerifiedTreeBytes   = 64 * 1024 * 1024
	maxVerifiedTreeEntries = 1_000_000
	maxVerifiedCommits     = 100_000
)

type IndexSnapshot struct {
	Tree            string
	BeforeHash      string
	AfterHash       string
	environment     []string
	root            string
	originalIndex   string
	indexIdentity   fileIdentity
	originalObjects string
	objectIdentity  fileIdentity
	StatusRaw       []byte
	StatusDigest    string
	StatusCaptured  bool
	excludedContent []worktreePathIdentity
}

type fileIdentity struct {
	Device  uint64
	Inode   uint64
	Size    int64
	Mode    os.FileMode
	ModNano int64
}

type worktreePathIdentity struct {
	Path     string
	Exists   bool
	Metadata fileIdentity
	SHA256   string
}

func (snapshot *IndexSnapshot) Cleanup() {
	if snapshot != nil && snapshot.root != "" {
		_ = os.RemoveAll(snapshot.root)
	}
}

func (repository *GitRepository) invoke(args []string, extraEnv []string, maxOutput int) (ProcessResult, error) {
	if err := repository.assertNoReplacementMetadata(); err != nil {
		return ProcessResult{}, err
	}
	result, err := repository.invokeRaw(args, extraEnv, maxOutput)
	if err != nil {
		return ProcessResult{}, err
	}
	if err := repository.assertNoReplacementMetadata(); err != nil {
		return ProcessResult{}, err
	}
	return result, nil
}

func (repository *GitRepository) invokeRaw(args []string, extraEnv []string, maxOutput int) (ProcessResult, error) {
	var empty ProcessResult
	checked, err := inspectExecutable(repository.Executable, repository.ExpectedHash, false, false)
	if err != nil || checked.SHA256 != repository.ExecutableHash {
		return empty, fail("trust", "git-bootstrap-insecure")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if maxOutput == 0 {
		maxOutput = 64 * 1024 * 1024
	}
	result, err := runTrustedGitProcess(ctx, repository.Executable, args, repository.Root, ProcessLimits{
		TerminationGrace:    100 * time.Millisecond,
		MaxOutputBytes:      maxOutput,
		MaxTempBytes:        1024 * 1024,
		MaxTempEntries:      1000,
		MaxArgBytes:         1024 * 1024,
		ExtraEnv:            extraEnv,
		TempParent:          runRootPath(repository.RunRoot),
		AggregateRoot:       runRootPath(repository.RunRoot),
		MaxAggregateBytes:   runRootLimit(repository.RunRoot),
		MaxAggregateEntries: runRootEntryLimit(repository.RunRoot),
	})
	if err != nil {
		return empty, err
	}
	if repository.RunRoot != nil {
		if err := repository.RunRoot.CheckObserved(); err != nil {
			return empty, err
		}
	}
	checked, err = inspectExecutable(repository.Executable, repository.ExpectedHash, false, false)
	if err != nil || checked.SHA256 != repository.ExecutableHash {
		return empty, fail("trust", "git-bootstrap-insecure")
	}
	return result, nil
}

func runTrustedGitProcess(
	ctx context.Context,
	executable string,
	args []string,
	cwd string,
	limits ProcessLimits,
) (ProcessResult, error) {
	extraEnv, err := trustedGitEnvironment(limits.ExtraEnv)
	if err != nil {
		return ProcessResult{}, err
	}
	limits.ExtraEnv = extraEnv
	trustedArgs, err := trustedGitArguments(args)
	if err != nil {
		return ProcessResult{}, err
	}
	return RunProcess(ctx, executable, trustedArgs, cwd, limits)
}

func trustedGitArguments(args []string) ([]string, error) {
	for index := 0; index < len(args); index++ {
		argument := args[index]
		if argument == "--config-env" || strings.HasPrefix(argument, "--config-env=") {
			return nil, fail("trust", "forbidden-git-config-argument")
		}
		var assignment string
		switch {
		case argument == "-c":
			index++
			if index >= len(args) {
				return nil, fail("trust", "forbidden-git-config-argument")
			}
			assignment = args[index]
		case strings.HasPrefix(argument, "-c") && len(argument) > 2:
			assignment = argument[2:]
		}
		if assignment != "" {
			key, _, ok := strings.Cut(assignment, "=")
			if !ok || ExecutionCapableGitConfigKey(key) {
				return nil, fail("trust", "forbidden-git-config-argument")
			}
		}
	}
	trustedArgs := make([]string, 0, len(args)+8)
	trustedArgs = append(
		trustedArgs,
		"--no-replace-objects",
		"--no-pager",
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
	)
	return append(trustedArgs, args...), nil
}

func trustedGitEnvironment(extra []string) ([]string, error) {
	output := []string{
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_OPTIONAL_LOCKS=0",
	}
	seen := map[string]bool{
		"GIT_ATTR_NOSYSTEM":      true,
		"GIT_NO_LAZY_FETCH":      true,
		"GIT_NO_REPLACE_OBJECTS": true,
		"GIT_OPTIONAL_LOCKS":     true,
	}
	allowed := map[string]bool{
		"GIT_INDEX_FILE": true, "GIT_OBJECT_DIRECTORY": true,
		"GIT_ALTERNATE_OBJECT_DIRECTORIES": true,
	}
	for _, entry := range extra {
		name, value, ok := strings.Cut(entry, "=")
		if !ok || !allowed[name] || seen[name] || !filepath.IsAbs(value) ||
			strings.ContainsAny(value, "\x00\r\n") {
			return nil, fail("trust", "forbidden-git-environment")
		}
		seen[name] = true
		output = append(output, name+"="+value)
	}
	return output, nil
}

func (repository *GitRepository) successful(args []string, env []string, code string, maxOutput int) (ProcessResult, error) {
	result, err := repository.invoke(args, env, maxOutput)
	if err != nil {
		return ProcessResult{}, err
	}
	if result.Status != 0 {
		return ProcessResult{}, fail("history", code)
	}
	return result, nil
}

func (repository *GitRepository) assertNoReplacementMetadata() error {
	if repository.workspace != nil {
		if err := repository.workspace.verify(repository.Root); err != nil {
			return err
		}
	}
	if repository.metadata == nil {
		boundary, err := repository.captureGitMetadataBoundary()
		if err != nil {
			return err
		}
		repository.metadata = boundary
	}
	if err := repository.metadata.verify(); err != nil {
		return err
	}
	if repository.workspace != nil {
		if err := repository.workspace.verifyGitLayout(repository.metadata.gitDir, repository.metadata.commonDir); err != nil {
			return err
		}
	}
	present, err := replacementMetadataPresent(repository.metadata.gitDir, repository.metadata.commonDir)
	if err != nil {
		return err
	}
	if present {
		return fail("trust", "git-replacement-metadata")
	}
	if err := repository.assertNoExecutableLocalConfig(); err != nil {
		return err
	}
	reftable, err := secureGitChildExists(repository.metadata.commonDir, "reftable")
	if err != nil {
		return err
	}
	if reftable {
		refs, err := repository.invokeRaw(
			[]string{"for-each-ref", "--format=%(refname)", "refs/replace"},
			nil,
			1024*1024,
		)
		if err != nil || refs.Status != 0 || len(bytes.TrimSpace(refs.Stdout)) != 0 {
			return fail("trust", "git-replacement-metadata")
		}
	}
	if err := repository.metadata.verify(); err != nil {
		return err
	}
	present, err = replacementMetadataPresent(repository.metadata.gitDir, repository.metadata.commonDir)
	if err != nil {
		return err
	}
	if present {
		return fail("trust", "git-replacement-metadata")
	}
	if err := repository.assertNoExecutableLocalConfig(); err != nil {
		return err
	}
	return nil
}

func (repository *GitRepository) assertNoExecutableLocalConfig() error {
	if repository.metadata.configChecked {
		return nil
	}
	scopes := []string{"--local"}
	worktreeConfig, err := repository.invokeRaw(
		[]string{"config", "--local", "--type=bool", "--get", "extensions.worktreeConfig"},
		nil,
		1024,
	)
	if err != nil {
		return err
	}
	switch worktreeConfig.Status {
	case 0:
		switch strings.TrimSpace(string(worktreeConfig.Stdout)) {
		case "true":
			if repository.metadata.hasWorktreeConfig() {
				scopes = append(scopes, "--worktree")
			}
		case "false":
		default:
			return fail("trust", "git-metadata-boundary-invalid")
		}
	case 1:
	default:
		return fail("trust", "git-metadata-boundary-invalid")
	}
	for _, scope := range scopes {
		result, err := repository.invokeRaw(
			[]string{"config", scope, "--no-includes", "--null", "--name-only", "--list"},
			nil,
			4*1024*1024,
		)
		if err != nil {
			return err
		}
		if result.Status != 0 {
			return fail("trust", "git-metadata-boundary-invalid")
		}
		executable, err := GitConfigKeyListHasExecutionCapability(result.Stdout)
		if err != nil {
			return fail("trust", "git-metadata-boundary-invalid")
		}
		if executable {
			return fail("trust", "git-executable-config")
		}
	}
	repository.metadata.configChecked = true
	return nil
}

func (boundary *gitMetadataBoundary) hasWorktreeConfig() bool {
	for _, config := range boundary.configs {
		if filepath.Base(config.path) == "config.worktree" && config.exists {
			return true
		}
	}
	return false
}

func (repository *GitRepository) captureGitMetadataBoundary() (*gitMetadataBoundary, error) {
	root, err := filepath.EvalSymlinks(repository.Root)
	if err != nil || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, fail("trust", "git-metadata-boundary-invalid")
	}
	worktree, err := repository.rawGitPath([]string{"rev-parse", "--show-toplevel"})
	if err != nil {
		return nil, err
	}
	if worktree != root {
		return nil, fail("trust", "git-metadata-boundary-invalid")
	}
	gitDir, err := repository.rawGitPath([]string{"rev-parse", "--absolute-git-dir"})
	if err != nil {
		return nil, err
	}
	commonDir, err := repository.rawGitPath(
		[]string{"rev-parse", "--path-format=absolute", "--git-common-dir"},
	)
	if err != nil {
		return nil, err
	}
	gitIdentity, err := secureGitDirectory(gitDir)
	if err != nil {
		return nil, err
	}
	commonIdentity, err := secureGitDirectory(commonDir)
	if err != nil {
		return nil, err
	}
	controlPath := filepath.Join(root, ".git")
	controlHash, controlIdentity, err := captureGitControl(controlPath)
	if err != nil {
		return nil, err
	}
	if repository.workspace != nil {
		if err := repository.workspace.verify(root); err != nil {
			return nil, err
		}
	}
	configs, err := captureGitConfigs(gitDir, commonDir)
	if err != nil {
		return nil, err
	}
	return &gitMetadataBoundary{
		worktree: root, gitDir: gitDir, commonDir: commonDir,
		controlPath: controlPath, controlHash: controlHash, control: controlIdentity,
		gitDirIdentity: gitIdentity, commonIdentity: commonIdentity,
		configs: configs,
	}, nil
}

func (repository *GitRepository) rawGitPath(args []string) (string, error) {
	result, err := repository.invokeRaw(args, nil, 8192)
	if err != nil {
		return "", err
	}
	if result.Status != 0 {
		return "", fail("trust", "git-metadata-boundary-invalid")
	}
	value := strings.TrimSpace(string(result.Stdout))
	if !filepath.IsAbs(value) || filepath.Clean(value) != value ||
		strings.ContainsAny(value, "\x00\r\n") {
		return "", fail("trust", "git-metadata-boundary-invalid")
	}
	return value, nil
}

func (boundary *gitMetadataBoundary) verify() error {
	gitIdentity, err := secureGitDirectory(boundary.gitDir)
	if err != nil || !sameGitDirectory(gitIdentity, boundary.gitDirIdentity) {
		return fail("trust", "git-metadata-boundary-changed")
	}
	commonIdentity, err := secureGitDirectory(boundary.commonDir)
	if err != nil || !sameGitDirectory(commonIdentity, boundary.commonIdentity) {
		return fail("trust", "git-metadata-boundary-changed")
	}
	controlHash, controlIdentity, err := captureGitControl(boundary.controlPath)
	controlStable := controlIdentity == boundary.control
	if boundary.control.Mode.IsDir() {
		controlStable = sameGitDirectory(controlIdentity, boundary.control)
	}
	if err != nil || !controlStable || controlHash != boundary.controlHash {
		return fail("trust", "git-metadata-boundary-changed")
	}
	for _, config := range boundary.configs {
		current, err := captureOptionalGitConfig(config.path)
		if err != nil || current != config {
			return fail("trust", "git-metadata-boundary-changed")
		}
	}
	return nil
}

func captureGitConfigs(gitDir, commonDir string) ([]gitConfigBoundary, error) {
	paths := []string{filepath.Join(commonDir, "config")}
	for _, path := range []string{
		filepath.Join(commonDir, "config.worktree"),
		filepath.Join(gitDir, "config.worktree"),
	} {
		duplicate := false
		for _, existing := range paths {
			duplicate = duplicate || existing == path
		}
		if !duplicate {
			paths = append(paths, path)
		}
	}
	configs := make([]gitConfigBoundary, 0, len(paths))
	for _, path := range paths {
		config, err := captureOptionalGitConfig(path)
		if err != nil {
			return nil, err
		}
		configs = append(configs, config)
	}
	return configs, nil
}

func captureOptionalGitConfig(path string) (gitConfigBoundary, error) {
	parent := filepath.Dir(path)
	if _, err := secureGitDirectory(parent); err != nil {
		return gitConfigBoundary{}, err
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return gitConfigBoundary{path: path}, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return gitConfigBoundary{}, fail("trust", "git-metadata-boundary-invalid")
	}
	content, digest, identity, err := readRegularNoFollow(path, 4*1024*1024)
	if err != nil || len(content) == 0 {
		return gitConfigBoundary{}, fail("trust", "git-metadata-boundary-invalid")
	}
	return gitConfigBoundary{
		path: path, exists: true, digest: digest, identity: identity,
	}, nil
}

func sameGitDirectory(left, right fileIdentity) bool {
	return left.Device == right.Device && left.Inode == right.Inode &&
		left.Mode == right.Mode && left.Mode.IsDir() && right.Mode.IsDir()
}

func secureGitDirectory(name string) (fileIdentity, error) {
	if !filepath.IsAbs(name) || filepath.Clean(name) != name {
		return fileIdentity{}, fail("trust", "git-metadata-boundary-invalid")
	}
	resolved, err := filepath.EvalSymlinks(name)
	if err != nil || resolved != name {
		return fileIdentity{}, fail("trust", "git-metadata-boundary-invalid")
	}
	metadata, err := os.Lstat(name)
	if err != nil || !metadata.IsDir() || metadata.Mode()&os.ModeSymlink != 0 {
		return fileIdentity{}, fail("trust", "git-metadata-boundary-invalid")
	}
	identity, err := identityFromInfo(metadata)
	if err != nil {
		return fileIdentity{}, fail("trust", "git-metadata-boundary-invalid")
	}
	return identity, nil
}

func captureGitControl(name string) (string, fileIdentity, error) {
	metadata, err := os.Lstat(name)
	if err != nil || metadata.Mode()&os.ModeSymlink != 0 {
		return "", fileIdentity{}, fail("trust", "git-metadata-boundary-invalid")
	}
	if metadata.IsDir() {
		identity, err := identityFromInfo(metadata)
		if err != nil {
			return "", fileIdentity{}, fail("trust", "git-metadata-boundary-invalid")
		}
		return "", identity, nil
	}
	if !metadata.Mode().IsRegular() {
		return "", fileIdentity{}, fail("trust", "git-metadata-boundary-invalid")
	}
	content, digest, identity, err := readRegularNoFollow(name, 8192)
	if err != nil || !bytes.HasPrefix(content, []byte("gitdir: ")) {
		return "", fileIdentity{}, fail("trust", "git-metadata-boundary-invalid")
	}
	return digest, identity, nil
}

func replacementMetadataPresent(gitDir, commonDir string) (bool, error) {
	bases := []string{commonDir}
	if gitDir != commonDir {
		bases = append(bases, gitDir)
	}
	for _, base := range bases {
		for _, relative := range []string{
			"info/grafts",
			"objects/info/alternates",
			"objects/info/http-alternates",
		} {
			name := filepath.Join(base, filepath.FromSlash(relative))
			if !pathWithin(base, name) {
				return false, fail("trust", "git-metadata-boundary-invalid")
			}
			exists, err := secureGitChildExists(base, relative)
			if err != nil {
				return false, err
			}
			if exists {
				return true, nil
			}
		}
		replaceExists, err := secureGitChildExists(base, "refs/replace")
		if err != nil {
			return false, err
		}
		if replaceExists {
			replaceDir := filepath.Join(base, "refs", "replace")
			entries, err := os.ReadDir(replaceDir)
			if err != nil {
				return false, fail("trust", "git-metadata-boundary-invalid")
			}
			if len(entries) != 0 {
				return true, nil
			}
		}
		packed, err := packedReplacementPresent(base)
		if err != nil {
			return false, err
		}
		if packed {
			return true, nil
		}
		for _, relative := range []string{
			"config", "config.worktree", "commondir", "gitdir", "reftable",
		} {
			if _, err := secureGitChildExists(base, relative); err != nil {
				return false, err
			}
		}
	}
	return false, nil
}

func packedReplacementPresent(base string) (bool, error) {
	exists, err := secureGitChildExists(base, "packed-refs")
	if err != nil || !exists {
		return false, err
	}
	name := filepath.Join(base, "packed-refs")
	content, _, _, err := readRegularNoFollow(name, 64*1024*1024)
	if err != nil {
		return false, fail("trust", "git-metadata-boundary-invalid")
	}
	for _, line := range bytes.Split(content, []byte{'\n'}) {
		if len(line) == 0 || line[0] == '#' || line[0] == '^' {
			continue
		}
		fields := bytes.Fields(line)
		if len(fields) != 2 {
			return false, fail("trust", "git-metadata-boundary-invalid")
		}
		if bytes.HasPrefix(fields[1], []byte("refs/replace/")) {
			return true, nil
		}
	}
	return false, nil
}

func secureGitChildExists(base, relative string) (bool, error) {
	if !filepath.IsAbs(base) || filepath.Clean(relative) != relative ||
		filepath.IsAbs(relative) || relative == "." ||
		strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return false, fail("trust", "git-metadata-boundary-invalid")
	}
	current := base
	parts := strings.Split(filepath.FromSlash(relative), string(filepath.Separator))
	for index, part := range parts {
		if part == "" || part == "." || part == ".." {
			return false, fail("trust", "git-metadata-boundary-invalid")
		}
		current = filepath.Join(current, part)
		if !pathWithin(base, current) {
			return false, fail("trust", "git-metadata-boundary-invalid")
		}
		metadata, err := os.Lstat(current)
		if os.IsNotExist(err) {
			return false, nil
		}
		if err != nil || metadata.Mode()&os.ModeSymlink != 0 {
			return false, fail("trust", "git-metadata-boundary-invalid")
		}
		if index != len(parts)-1 && !metadata.IsDir() {
			return false, fail("trust", "git-metadata-boundary-invalid")
		}
	}
	return true, nil
}

func pathWithin(base, name string) bool {
	relative, err := filepath.Rel(base, name)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) &&
		!filepath.IsAbs(relative)
}

func (repository *GitRepository) ObjectFormat() (string, error) {
	if repository.objectFormat != "" {
		return repository.objectFormat, nil
	}
	result, err := repository.successful([]string{"rev-parse", "--show-object-format"}, nil, "git-object-format-mismatch", 1024)
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(result.Stdout))
	if value != "sha1" && value != "sha256" {
		return "", fail("trust", "git-object-format-mismatch")
	}
	repository.objectFormat = value
	return value, nil
}

func (repository *GitRepository) Head() (string, error) {
	result, err := repository.successful([]string{"rev-parse", "--verify", "HEAD"}, nil, "head-unavailable", 1024)
	if err != nil {
		return "", err
	}
	value, err := repository.exactObjectID(strings.TrimSpace(string(result.Stdout)))
	if err != nil {
		return "", err
	}
	tree, _, err := repository.verifiedCommit(value)
	if err != nil {
		return "", err
	}
	if _, err := repository.verifyTreeClosure(tree, nil); err != nil {
		return "", err
	}
	return value, nil
}

func (repository *GitRepository) ExactCommit(value string) (string, error) {
	if _, err := repository.exactObjectID(value); err != nil {
		return "", fail("history", "invalid-commit-id")
	}
	result, err := repository.successful([]string{"rev-parse", "--verify", value}, nil, "missing-history", 1024)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(string(result.Stdout)) != value {
		return "", fail("history", "commit-mismatch")
	}
	tree, _, err := repository.verifiedCommit(value)
	if err != nil {
		return "", err
	}
	if _, err := repository.verifyTreeClosure(tree, nil); err != nil {
		return "", err
	}
	return value, nil
}

func (repository *GitRepository) exactObjectID(value string) (string, error) {
	format, err := repository.ObjectFormat()
	if err != nil {
		return "", err
	}
	length := 40
	if format == "sha256" {
		length = 64
	}
	if !requireHex(value, length) || allZero(value) {
		return "", fail("history", "invalid-object-id")
	}
	return value, nil
}

func gitObjectID(format, objectType string, content []byte) (string, error) {
	header := []byte(fmt.Sprintf("%s %d%c", objectType, len(content), 0))
	switch format {
	case "sha1":
		digest := sha1.New() // Git SHA-1 object identity, not a security digest.
		_, _ = digest.Write(header)
		_, _ = digest.Write(content)
		return hex.EncodeToString(digest.Sum(nil)), nil
	case "sha256":
		digest := sha256.New()
		_, _ = digest.Write(header)
		_, _ = digest.Write(content)
		return hex.EncodeToString(digest.Sum(nil)), nil
	default:
		return "", fail("trust", "git-object-format-mismatch")
	}
}

func (repository *GitRepository) readVerifiedObject(
	objectID, objectType string,
	maxBytes int,
	environment []string,
) ([]byte, error) {
	if _, err := repository.exactObjectID(objectID); err != nil {
		return nil, err
	}
	result, err := repository.successful(
		[]string{"cat-file", objectType, objectID},
		environment,
		"git-object-unavailable",
		maxBytes+1,
	)
	if err != nil {
		return nil, err
	}
	if len(result.Stdout) > maxBytes {
		return nil, fail("trust", "git-object-size-limit")
	}
	actual, err := gitObjectID(repository.objectFormat, objectType, result.Stdout)
	if err != nil {
		return nil, err
	}
	if actual != objectID {
		return nil, fail("trust", "git-object-integrity")
	}
	if repository.consumed == nil {
		repository.consumed = map[string]consumedGitObject{}
	}
	key := objectType + ":" + objectID + ":" + strings.Join(environment, "\x00")
	if _, ok := repository.consumed[key]; !ok {
		repository.consumed[key] = consumedGitObject{
			ObjectID: objectID, ObjectType: objectType, MaxBytes: maxBytes,
			Environment: append([]string(nil), environment...),
		}
	}
	return result.Stdout, nil
}

func (repository *GitRepository) VerifyConsumedObjects() error {
	keys := make([]string, 0, len(repository.consumed))
	for key := range repository.consumed {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	consumed := repository.consumed
	repository.consumed = nil
	defer func() { repository.consumed = consumed }()
	for _, key := range keys {
		object := consumed[key]
		if _, err := repository.readVerifiedObject(
			object.ObjectID, object.ObjectType, object.MaxBytes, object.Environment,
		); err != nil {
			return err
		}
	}
	return nil
}

func (repository *GitRepository) verifiedCommit(objectID string) (string, []string, error) {
	content, err := repository.readVerifiedObject(
		objectID, "commit", maxVerifiedCommitBytes, nil,
	)
	if err != nil {
		return "", nil, err
	}
	headerEnd := bytes.Index(content, []byte("\n\n"))
	if headerEnd < 0 {
		return "", nil, fail("trust", "git-object-malformed")
	}
	lines := bytes.Split(content[:headerEnd], []byte{'\n'})
	if len(lines) == 0 || !bytes.HasPrefix(lines[0], []byte("tree ")) {
		return "", nil, fail("trust", "git-object-malformed")
	}
	tree, err := repository.exactObjectID(string(bytes.TrimPrefix(lines[0], []byte("tree "))))
	if err != nil {
		return "", nil, fail("trust", "git-object-malformed")
	}
	parents := []string{}
	for _, line := range lines[1:] {
		if len(line) == 0 || line[0] == ' ' {
			continue
		}
		if bytes.HasPrefix(line, []byte("parent ")) {
			parent, err := repository.exactObjectID(string(bytes.TrimPrefix(line, []byte("parent "))))
			if err != nil {
				return "", nil, fail("trust", "git-object-malformed")
			}
			parents = append(parents, parent)
		}
	}
	return tree, parents, nil
}

func (repository *GitRepository) MergeBase(base, candidate string) (string, error) {
	if err := repository.verifyCommitClosure(base, candidate); err != nil {
		return "", err
	}
	result, err := repository.successful([]string{"merge-base", "--all", base, candidate}, nil, "merge-base-unavailable", 4096)
	if err != nil {
		return "", err
	}
	values := strings.Fields(string(result.Stdout))
	if len(values) == 0 {
		return "", fail("history", "merge-base-unavailable")
	}
	if len(values) != 1 {
		return "", fail("history", "merge-base-ambiguous")
	}
	mergeBase, err := repository.exactObjectID(values[0])
	if err != nil {
		return "", err
	}
	if _, _, err := repository.verifiedCommit(mergeBase); err != nil {
		return "", err
	}
	return mergeBase, nil
}

func (repository *GitRepository) IsAncestor(base, candidate string) (bool, error) {
	if err := repository.verifyCommitClosure(base, candidate); err != nil {
		return false, err
	}
	result, err := repository.invoke([]string{"merge-base", "--is-ancestor", base, candidate}, nil, 1024)
	if err != nil {
		return false, err
	}
	switch result.Status {
	case 0:
		return true, nil
	case 1:
		return false, nil
	default:
		return false, fail("history", "ancestry-unavailable")
	}
}

func (repository *GitRepository) verifyCommitClosure(starts ...string) error {
	ordered := append([]string(nil), starts...)
	sort.Strings(ordered)
	key := strings.Join(ordered, ":")
	if repository.commitClosures != nil && repository.commitClosures[key] {
		return nil
	}
	args := []string{"rev-list", "--parents"}
	for _, start := range ordered {
		if _, err := repository.exactObjectID(start); err != nil {
			return err
		}
		args = append(args, start)
	}
	args = append(args, "--")
	result, err := repository.successful(args, nil, "git-object-unavailable", 64*1024*1024)
	if err != nil {
		return err
	}
	lines := bytes.FieldsFunc(result.Stdout, func(value rune) bool { return value == '\n' || value == '\r' })
	if len(lines) == 0 || len(lines) > maxVerifiedCommits {
		return fail("trust", "git-object-closure-limit")
	}
	seen := map[string]bool{}
	parentsByCommit := map[string][]string{}
	for _, rawLine := range lines {
		fields := bytes.Fields(rawLine)
		if len(fields) == 0 {
			return fail("trust", "git-object-malformed")
		}
		commit, err := repository.exactObjectID(string(fields[0]))
		if err != nil || seen[commit] {
			return fail("trust", "git-object-malformed")
		}
		seen[commit] = true
		reportedParents := make([]string, 0, len(fields)-1)
		for _, rawParent := range fields[1:] {
			parent, err := repository.exactObjectID(string(rawParent))
			if err != nil {
				return fail("trust", "git-object-malformed")
			}
			reportedParents = append(reportedParents, parent)
		}
		_, verifiedParents, err := repository.verifiedCommit(commit)
		if err != nil || !equalOrderedStrings(reportedParents, verifiedParents) {
			if err != nil {
				return err
			}
			return fail("trust", "git-object-integrity")
		}
		parentsByCommit[commit] = verifiedParents
	}
	for _, start := range ordered {
		if !seen[start] {
			return fail("trust", "git-object-integrity")
		}
	}
	for _, parents := range parentsByCommit {
		for _, parent := range parents {
			if !seen[parent] {
				return fail("trust", "git-object-integrity")
			}
		}
	}
	if repository.commitClosures == nil {
		repository.commitClosures = map[string]bool{}
	}
	repository.commitClosures[key] = true
	return nil
}

func equalOrderedStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func (repository *GitRepository) Tree(commit string) (string, error) {
	tree, _, err := repository.verifiedCommit(commit)
	if err != nil {
		return "", err
	}
	if _, err := repository.verifyTreeClosure(tree, nil); err != nil {
		return "", err
	}
	return tree, nil
}

func (repository *GitRepository) verifyTreeClosure(
	treeID string,
	environment []string,
) (*verifiedTreeClosure, error) {
	if _, err := repository.exactObjectID(treeID); err != nil {
		return nil, err
	}
	cacheKey := treeID + ":" + strings.Join(environment, "\x00")
	if repository.treeClosures != nil {
		if closure := repository.treeClosures[cacheKey]; closure != nil {
			return closure, nil
		}
	}
	if _, err := repository.readVerifiedObject(treeID, "tree", maxVerifiedTreeBytes, environment); err != nil {
		return nil, err
	}
	result, err := repository.successful(
		[]string{"ls-tree", "-r", "-t", "-z", "--full-tree", treeID},
		environment,
		"candidate-tree-unavailable",
		maxVerifiedTreeBytes,
	)
	if err != nil {
		return nil, err
	}
	records, err := splitNull(result.Stdout)
	if err != nil || len(records) > maxVerifiedTreeEntries {
		return nil, fail("trust", "git-object-closure-limit")
	}
	closure := &verifiedTreeClosure{TreeID: treeID, Entries: map[string]verifiedTreeEntry{}}
	for _, record := range records {
		header, rawPath, ok := bytes.Cut(record, []byte{'\t'})
		if !ok || len(rawPath) == 0 || !utf8.Valid(rawPath) {
			return nil, fail("trust", "git-object-malformed")
		}
		fields := strings.Fields(string(header))
		if len(fields) != 3 || !validTreeListingMode(fields[0], fields[1]) {
			return nil, fail("trust", "git-object-malformed")
		}
		objectID, err := repository.exactObjectID(fields[2])
		if err != nil {
			return nil, fail("trust", "git-object-malformed")
		}
		name, err := SafeRepositoryPath(string(rawPath))
		if err != nil {
			return nil, err
		}
		if _, duplicate := closure.Entries[name]; duplicate {
			return nil, fail("trust", "git-object-malformed")
		}
		entry := verifiedTreeEntry{
			Path: name, Mode: fields[0], Type: fields[1], ObjectID: objectID,
		}
		closure.Entries[name] = entry
		if entry.Type == "tree" {
			if _, err := repository.readVerifiedObject(
				entry.ObjectID, "tree", maxVerifiedTreeBytes, environment,
			); err != nil {
				return nil, err
			}
		}
	}
	if repository.treeClosures == nil {
		repository.treeClosures = map[string]*verifiedTreeClosure{}
	}
	repository.treeClosures[cacheKey] = closure
	return closure, nil
}

func validTreeListingMode(mode, objectType string) bool {
	switch objectType {
	case "tree":
		return mode == "040000"
	case "blob":
		return mode == "100644" || mode == "100755" || mode == "120000"
	case "commit":
		return mode == "160000"
	default:
		return false
	}
}

func (repository *GitRepository) SnapshotIndex() (*IndexSnapshot, error) {
	indexResult, err := repository.successful([]string{"rev-parse", "--path-format=absolute", "--git-path", "index"}, nil, "index-copy-failed", 8192)
	if err != nil {
		return nil, err
	}
	indexPath := strings.TrimSpace(string(indexResult.Stdout))
	objectResult, err := repository.successful([]string{"rev-parse", "--path-format=absolute", "--git-path", "objects"}, nil, "index-copy-failed", 8192)
	if err != nil {
		return nil, err
	}
	objectPath := strings.TrimSpace(string(objectResult.Stdout))
	if !filepath.IsAbs(indexPath) || !filepath.IsAbs(objectPath) {
		return nil, fail("history", "index-copy-failed")
	}
	if _, err := secureGitDirectory(objectPath); err != nil {
		return nil, fail("trust", "git-metadata-boundary-invalid")
	}
	splitIndex, err := repository.successful(
		[]string{"rev-parse", "--shared-index-path"}, nil, "index-copy-failed", 8192,
	)
	if err != nil || strings.TrimSpace(string(splitIndex.Stdout)) != "" {
		return nil, fail("history", "index-copy-failed")
	}
	if _, err := os.Lstat(filepath.Join(objectPath, "info", "alternates")); err == nil || !os.IsNotExist(err) {
		return nil, fail("history", "index-copy-failed")
	}
	indexBytes, beforeHash, indexIdentity, err := readRegularNoFollow(indexPath, maxIndexBytes)
	if err != nil {
		return nil, fail("history", "index-copy-failed")
	}
	if repository.RunRoot != nil {
		if err := repository.RunRoot.ReserveKnown(int64(len(indexBytes))); err != nil {
			return nil, err
		}
	}
	privateParent := privateTempRoot
	prefix := "security-guard-index-"
	if repository.RunRoot != nil {
		privateParent = repository.RunRoot.Path
		prefix = "index-"
	}
	privateRoot, err := os.MkdirTemp(privateParent, prefix)
	if err != nil {
		return nil, fail("history", "index-copy-failed")
	}
	objectIdentity, err := statIdentity(objectPath)
	if err != nil {
		_ = os.RemoveAll(privateRoot)
		return nil, fail("history", "index-copy-failed")
	}
	snapshot := &IndexSnapshot{
		root: privateRoot, BeforeHash: beforeHash, originalIndex: indexPath,
		indexIdentity: indexIdentity, originalObjects: objectPath, objectIdentity: objectIdentity,
	}
	cleanupOnError := func(err error) (*IndexSnapshot, error) {
		snapshot.Cleanup()
		return nil, err
	}
	privateIndex := filepath.Join(privateRoot, "index")
	privateObjects := filepath.Join(privateRoot, "objects")
	if err := os.WriteFile(privateIndex, indexBytes, 0o600); err != nil {
		return cleanupOnError(fail("history", "index-copy-failed"))
	}
	if err := os.Mkdir(privateObjects, 0o700); err != nil {
		return cleanupOnError(fail("history", "index-copy-failed"))
	}
	snapshot.environment = []string{
		"GIT_ALTERNATE_OBJECT_DIRECTORIES=" + objectPath,
		"GIT_INDEX_FILE=" + privateIndex,
		"GIT_OBJECT_DIRECTORY=" + privateObjects,
	}
	unmerged, err := repository.successful([]string{"ls-files", "--unmerged", "-z"}, snapshot.environment, "index-unmerged", 64*1024*1024)
	if err != nil {
		return cleanupOnError(err)
	}
	if len(unmerged.Stdout) != 0 {
		return cleanupOnError(fail("history", "index-unmerged"))
	}
	tree, err := repository.successful([]string{"write-tree"}, snapshot.environment, "index-write-failed", 1024)
	if err != nil {
		return cleanupOnError(err)
	}
	snapshot.Tree = strings.TrimSpace(string(tree.Stdout))
	if !validObjectID(snapshot.Tree) {
		return cleanupOnError(fail("history", "invalid-tree-id"))
	}
	if err := snapshot.VerifyOriginalIndex(); err != nil {
		return cleanupOnError(err)
	}
	return snapshot, nil
}

func (snapshot *IndexSnapshot) VerifyOriginalIndex() error {
	if snapshot == nil || snapshot.originalIndex == "" {
		return fail("history", "concurrent-index-change")
	}
	_, afterHash, identity, err := readRegularNoFollow(snapshot.originalIndex, maxIndexBytes)
	if err != nil {
		return fail("history", "concurrent-index-change")
	}
	snapshot.AfterHash = afterHash
	if snapshot.BeforeHash != snapshot.AfterHash || identity != snapshot.indexIdentity {
		return fail("history", "concurrent-index-change")
	}
	objects, err := statIdentity(snapshot.originalObjects)
	if err != nil || objects != snapshot.objectIdentity {
		return fail("history", "concurrent-worktree-change")
	}
	return nil
}

func readRegularNoFollow(name string, maxBytes int64) ([]byte, string, fileIdentity, error) {
	metadata, err := os.Lstat(name)
	if err != nil || !metadata.Mode().IsRegular() || metadata.Mode()&os.ModeSymlink != 0 {
		return nil, "", fileIdentity{}, fail("history", "index-copy-failed")
	}
	if metadata.Size() < 0 || metadata.Size() > maxBytes {
		return nil, "", fileIdentity{}, fail("history", "index-size-limit")
	}
	fd, err := syscall.Open(name, syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, "", fileIdentity{}, err
	}
	file := os.NewFile(uintptr(fd), filepath.Base(name))
	defer file.Close()
	openedBefore, err := file.Stat()
	if err != nil {
		return nil, "", fileIdentity{}, err
	}
	before, err := identityFromInfo(openedBefore)
	if err != nil || before.Size != metadata.Size() || before.ModNano != metadata.ModTime().UnixNano() {
		return nil, "", fileIdentity{}, fail("history", "index-copy-failed")
	}
	bytes := make([]byte, metadata.Size())
	if _, err := file.ReadAt(bytes, 0); err != nil && metadata.Size() != 0 {
		return nil, "", fileIdentity{}, err
	}
	openedAfter, err := file.Stat()
	if err != nil {
		return nil, "", fileIdentity{}, err
	}
	after, err := identityFromInfo(openedAfter)
	if err != nil || before != after {
		return nil, "", fileIdentity{}, fail("history", "concurrent-index-change")
	}
	pathAfter, err := os.Lstat(name)
	if err != nil {
		return nil, "", fileIdentity{}, err
	}
	pathIdentity, err := identityFromInfo(pathAfter)
	if err != nil || pathIdentity != before {
		return nil, "", fileIdentity{}, fail("history", "concurrent-index-change")
	}
	return bytes, SHA256(bytes), before, nil
}

func statIdentity(name string) (fileIdentity, error) {
	info, err := os.Lstat(name)
	if err != nil {
		return fileIdentity{}, err
	}
	return identityFromInfo(info)
}

func identityFromInfo(info os.FileInfo) (fileIdentity, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileIdentity{}, fail("history", "git-output-invalid")
	}
	return fileIdentity{
		Device: uint64(stat.Dev), Inode: uint64(stat.Ino), Size: info.Size(),
		Mode: info.Mode(), ModNano: info.ModTime().UnixNano(),
	}, nil
}

func (repository *GitRepository) RawManifest(from, to string, snapshot *IndexSnapshot) ([]ChangeEntry, error) {
	var env []string
	if snapshot != nil {
		env = snapshot.environment
	}
	fromTree, _, err := repository.verifiedCommit(from)
	if err != nil {
		return nil, err
	}
	if _, err := repository.verifyTreeClosure(fromTree, nil); err != nil {
		return nil, err
	}
	if snapshot != nil {
		if _, err := repository.verifyTreeClosure(to, env); err != nil {
			return nil, err
		}
	} else {
		toTree, _, err := repository.verifiedCommit(to)
		if err != nil {
			return nil, err
		}
		if _, err := repository.verifyTreeClosure(toTree, nil); err != nil {
			return nil, err
		}
	}
	result, err := repository.successful([]string{
		"diff-tree", "--raw", "-z", "--no-ext-diff", "--no-textconv", "--no-renames", "--no-abbrev",
		"--no-commit-id", "-r", from, to, "--",
	}, env, "git-output-invalid", 64*1024*1024)
	if err != nil {
		return nil, err
	}
	objectFormat, err := repository.ObjectFormat()
	if err != nil {
		return nil, err
	}
	manifest, err := parseRawManifest(result.Stdout, objectFormat)
	if err != nil {
		return nil, err
	}
	for _, entry := range manifest {
		for _, objectID := range []string{entry.OldObjectID, entry.NewObjectID} {
			if allZero(objectID) {
				continue
			}
			if _, err := repository.exactObjectID(objectID); err != nil {
				return nil, fail("history", "git-output-invalid")
			}
		}
	}
	return manifest, nil
}

func (repository *GitRepository) UnstagedPaths(snapshot *IndexSnapshot) ([]string, error) {
	var env []string
	if snapshot != nil {
		env = snapshot.environment
	}
	result, err := repository.successful([]string{
		"diff", "--name-only", "-z", "--no-ext-diff", "--no-textconv", "--no-renames", "--",
	}, env, "working-diff-unavailable", 64*1024*1024)
	if err != nil {
		return nil, err
	}
	return parseNullPaths(result.Stdout)
}

func (repository *GitRepository) UntrackedPaths(snapshot *IndexSnapshot) ([]string, error) {
	var env []string
	if snapshot != nil {
		env = snapshot.environment
	}
	result, err := repository.successful([]string{"ls-files", "--others", "--exclude-standard", "-z"}, env, "git-output-invalid", 64*1024*1024)
	if err != nil {
		return nil, err
	}
	return parseNullPaths(result.Stdout)
}

func (repository *GitRepository) CaptureStatusSnapshot(snapshot *IndexSnapshot) ([]ExcludedPath, error) {
	if snapshot == nil {
		return []ExcludedPath{}, nil
	}
	result, err := repository.successful([]string{
		"status", "--porcelain=v2", "-z", "--untracked-files=all", "--no-renames",
	}, snapshot.environment, "working-diff-unavailable", 64*1024*1024)
	if err != nil {
		return nil, err
	}
	excluded, err := parsePorcelainV2(result.Stdout)
	if err != nil {
		return nil, err
	}
	content, err := captureExcludedContent(repository.Root, excluded)
	if err != nil {
		return nil, err
	}
	rechecked, err := repository.successful([]string{
		"status", "--porcelain=v2", "-z", "--untracked-files=all", "--no-renames",
	}, snapshot.environment, "working-diff-unavailable", 64*1024*1024)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(result.Stdout, rechecked.Stdout) {
		return nil, fail("history", "concurrent-worktree-change")
	}
	snapshot.StatusRaw = append([]byte(nil), result.Stdout...)
	snapshot.StatusDigest = SHA256(result.Stdout)
	snapshot.StatusCaptured = true
	snapshot.excludedContent = content
	return excluded, nil
}

func (repository *GitRepository) VerifyStatusSnapshot(snapshot *IndexSnapshot) error {
	if snapshot == nil || !snapshot.StatusCaptured {
		return nil
	}
	result, err := repository.successful([]string{
		"status", "--porcelain=v2", "-z", "--untracked-files=all", "--no-renames",
	}, snapshot.environment, "working-diff-unavailable", 64*1024*1024)
	if err != nil {
		return err
	}
	if !bytes.Equal(snapshot.StatusRaw, result.Stdout) {
		return fail("history", "concurrent-worktree-change")
	}
	excluded, err := parsePorcelainV2(result.Stdout)
	if err != nil {
		return err
	}
	content, err := captureExcludedContent(repository.Root, excluded)
	if err != nil || !equalWorktreePathIdentities(snapshot.excludedContent, content) {
		return fail("history", "concurrent-worktree-change")
	}
	rechecked, err := repository.successful([]string{
		"status", "--porcelain=v2", "-z", "--untracked-files=all", "--no-renames",
	}, snapshot.environment, "working-diff-unavailable", 64*1024*1024)
	if err != nil {
		return err
	}
	if !bytes.Equal(snapshot.StatusRaw, rechecked.Stdout) {
		return fail("history", "concurrent-worktree-change")
	}
	return nil
}

func (repository *GitRepository) VerifySnapshotStable(snapshot *IndexSnapshot) error {
	if err := repository.VerifyStatusSnapshot(snapshot); err != nil {
		return err
	}
	if err := snapshot.VerifyOriginalIndex(); err != nil {
		return err
	}
	if err := repository.VerifyStatusSnapshot(snapshot); err != nil {
		return err
	}
	return snapshot.VerifyOriginalIndex()
}

func captureExcludedContent(root string, excluded []ExcludedPath) ([]worktreePathIdentity, error) {
	output := make([]worktreePathIdentity, 0, len(excluded))
	remaining := maxIndexBytes
	for _, entry := range excluded {
		identity, err := captureWorktreePath(root, entry.Path, &remaining)
		if err != nil {
			return nil, err
		}
		output = append(output, identity)
	}
	return output, nil
}

func captureWorktreePath(root, name string, remaining *int64) (worktreePathIdentity, error) {
	safe, err := SafeRepositoryPath(name)
	if err != nil {
		return worktreePathIdentity{}, err
	}
	segments := strings.Split(safe, "/")
	current := root
	for _, segment := range segments[:len(segments)-1] {
		current = filepath.Join(current, segment)
		info, err := os.Lstat(current)
		if os.IsNotExist(err) {
			return worktreePathIdentity{Path: safe}, nil
		}
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return worktreePathIdentity{}, fail("history", "working-diff-unavailable")
		}
	}
	target := filepath.Join(root, filepath.FromSlash(safe))
	info, err := os.Lstat(target)
	if os.IsNotExist(err) {
		return worktreePathIdentity{Path: safe}, nil
	}
	if err != nil {
		return worktreePathIdentity{}, fail("history", "working-diff-unavailable")
	}
	metadata, err := identityFromInfo(info)
	if err != nil {
		return worktreePathIdentity{}, fail("history", "working-diff-unavailable")
	}
	var content []byte
	switch {
	case info.Mode().IsRegular():
		if info.Size() < 0 || info.Size() > *remaining {
			return worktreePathIdentity{}, fail("history", "working-diff-unavailable")
		}
		fd, err := syscall.Open(target, syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return worktreePathIdentity{}, fail("history", "working-diff-unavailable")
		}
		file := os.NewFile(uintptr(fd), filepath.Base(target))
		content = make([]byte, info.Size())
		_, readErr := file.ReadAt(content, 0)
		opened, statErr := file.Stat()
		closeErr := file.Close()
		if readErr != nil && info.Size() != 0 || statErr != nil || closeErr != nil {
			return worktreePathIdentity{}, fail("history", "working-diff-unavailable")
		}
		openedIdentity, err := identityFromInfo(opened)
		pathInfo, pathErr := os.Lstat(target)
		if err != nil || pathErr != nil || openedIdentity != metadata {
			return worktreePathIdentity{}, fail("history", "concurrent-worktree-change")
		}
		pathIdentity, err := identityFromInfo(pathInfo)
		if err != nil || pathIdentity != metadata {
			return worktreePathIdentity{}, fail("history", "concurrent-worktree-change")
		}
	case info.Mode()&os.ModeSymlink != 0:
		link, err := os.Readlink(target)
		if err != nil || int64(len(link)) > *remaining {
			return worktreePathIdentity{}, fail("history", "working-diff-unavailable")
		}
		content = []byte(link)
		pathInfo, err := os.Lstat(target)
		if err != nil {
			return worktreePathIdentity{}, fail("history", "concurrent-worktree-change")
		}
		pathIdentity, err := identityFromInfo(pathInfo)
		if err != nil || pathIdentity != metadata {
			return worktreePathIdentity{}, fail("history", "concurrent-worktree-change")
		}
	default:
		return worktreePathIdentity{}, fail("history", "working-diff-unavailable")
	}
	*remaining -= int64(len(content))
	return worktreePathIdentity{
		Path: safe, Exists: true, Metadata: metadata, SHA256: SHA256(content),
	}, nil
}

func equalWorktreePathIdentities(left, right []worktreePathIdentity) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func parsePorcelainV2(data []byte) ([]ExcludedPath, error) {
	records, err := splitNull(data)
	if err != nil {
		return nil, err
	}
	output := []ExcludedPath{}
	seen := map[string]bool{}
	for _, raw := range records {
		if len(raw) < 3 {
			return nil, fail("history", "git-output-invalid")
		}
		record := string(raw)
		var pathValue, reason string
		switch record[0] {
		case '1':
			fields := strings.SplitN(record, " ", 9)
			if len(fields) != 9 || len(fields[1]) != 2 {
				return nil, fail("history", "git-output-invalid")
			}
			if fields[1][1] == '.' {
				continue
			}
			pathValue = fields[8]
			reason = "unstaged"
		case '?':
			pathValue = record[2:]
			reason = "untracked"
		case '!':
			continue
		case 'u':
			return nil, fail("history", "index-unmerged")
		default:
			return nil, fail("history", "git-output-invalid")
		}
		safe, err := SafeRepositoryPath(pathValue)
		if err != nil {
			return nil, err
		}
		if seen[safe] {
			return nil, fail("evidence", "duplicate-path")
		}
		seen[safe] = true
		output = append(output, ExcludedPath{Path: safe, Reason: reason})
	}
	sort.Slice(output, func(i, j int) bool {
		if output[i].Path == output[j].Path {
			return output[i].Reason < output[j].Reason
		}
		return output[i].Path < output[j].Path
	})
	return output, nil
}

func (repository *GitRepository) BlobAt(commit, name string) (GitBlob, error) {
	blob, exists, err := repository.BlobAtOptional(commit, name)
	if err != nil {
		return GitBlob{}, err
	}
	if !exists {
		return GitBlob{}, fail("trust", "trusted-file-unavailable")
	}
	return blob, nil
}

func (repository *GitRepository) BlobAtOptional(commit, name string) (GitBlob, bool, error) {
	safe, err := SafeRepositoryPath(name)
	if err != nil {
		return GitBlob{}, false, err
	}
	tree, _, err := repository.verifiedCommit(commit)
	if err != nil {
		return GitBlob{}, false, err
	}
	closure, err := repository.verifyTreeClosure(tree, nil)
	if err != nil {
		return GitBlob{}, false, err
	}
	entry, exists := closure.Entries[safe]
	if !exists {
		return GitBlob{}, false, nil
	}
	if (entry.Mode != "100644" && entry.Mode != "100755") || entry.Type != "blob" {
		return GitBlob{}, false, fail("trust", "trusted-file-unavailable")
	}
	content, err := repository.readVerifiedObject(
		entry.ObjectID, "blob", 64*1024*1024, nil,
	)
	if err != nil {
		return GitBlob{}, false, err
	}
	return GitBlob{
		Path: safe, ObjectID: entry.ObjectID, Mode: entry.Mode, Type: entry.Type, Bytes: content,
	}, true, nil
}

func (repository *GitRepository) RequireCleanStatus() (string, error) {
	result, err := repository.successful(
		[]string{"status", "--porcelain=v2", "-z", "--untracked-files=all", "--no-renames"},
		nil,
		"working-tree-status-unavailable",
		64*1024*1024,
	)
	if err != nil {
		return "", err
	}
	if len(result.Stdout) != 0 {
		return "", fail("identity", "working-tree-not-clean")
	}
	return SHA256(result.Stdout), nil
}

func (repository *GitRepository) WorkflowBlobsAt(
	commit string,
	maxCount, maxFileBytes, maxAggregateBytes int,
) ([]GitBlob, error) {
	tree, _, err := repository.verifiedCommit(commit)
	if err != nil {
		return nil, err
	}
	closure, err := repository.verifyTreeClosure(tree, nil)
	if err != nil {
		return nil, err
	}
	paths := make([]string, 0, len(closure.Entries))
	for path := range closure.Entries {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	blobs := []GitBlob{}
	aggregate := 0
	for _, path := range paths {
		entry := closure.Entries[path]
		if entry.Type == "tree" || !isWorkflowPath(path) {
			continue
		}
		if entry.Type != "blob" || (entry.Mode != "100644" && entry.Mode != "100755") {
			return nil, fail("scope", "unsupported-workflow-object")
		}
		if len(blobs) >= maxCount {
			return nil, fail("execution", "workflow-count-limit")
		}
		blob, err := repository.BlobByObjectID(entry.ObjectID, path, maxFileBytes, nil)
		if err != nil {
			return nil, err
		}
		blob.Mode = entry.Mode
		blob.Type = entry.Type
		aggregate += len(blob.Bytes)
		if aggregate > maxAggregateBytes {
			return nil, fail("execution", "aggregate-workflow-limit")
		}
		blobs = append(blobs, blob)
	}
	return blobs, nil
}

func (repository *GitRepository) SourceBlobsAt(
	commit string,
	maxCount, maxFileBytes, maxAggregateBytes int,
) ([]GitBlob, []ExcludedPath, error) {
	tree, _, err := repository.verifiedCommit(commit)
	if err != nil {
		return nil, nil, err
	}
	return repository.sourceBlobsAtTree(tree, nil, maxCount, maxFileBytes, maxAggregateBytes)
}

func (repository *GitRepository) SourceBlobsAtTree(
	tree string,
	snapshot *IndexSnapshot,
	maxCount, maxFileBytes, maxAggregateBytes int,
) ([]GitBlob, []ExcludedPath, error) {
	var environment []string
	if snapshot != nil {
		environment = snapshot.environment
	}
	return repository.sourceBlobsAtTree(tree, environment, maxCount, maxFileBytes, maxAggregateBytes)
}

func (repository *GitRepository) sourceBlobsAtTree(
	tree string,
	environment []string,
	maxCount, maxFileBytes, maxAggregateBytes int,
) ([]GitBlob, []ExcludedPath, error) {
	closure, err := repository.verifyTreeClosure(tree, environment)
	if err != nil {
		return nil, nil, err
	}
	paths := make([]string, 0, len(closure.Entries))
	for name := range closure.Entries {
		paths = append(paths, name)
	}
	sort.Strings(paths)
	blobs := make([]GitBlob, 0)
	excluded := make([]ExcludedPath, 0)
	aggregate := 0
	for _, name := range paths {
		entry := closure.Entries[name]
		if entry.Type == "tree" {
			continue
		}
		switch {
		case entry.Type == "blob" && (entry.Mode == "100644" || entry.Mode == "100755"):
			if len(blobs) >= maxCount {
				return nil, nil, fail("scope", "source-count-limit")
			}
			size, err := repository.blobSize(entry.ObjectID, environment)
			if err != nil {
				return nil, nil, err
			}
			if size > maxFileBytes {
				return nil, nil, fail("scope", "source-file-limit")
			}
			aggregate += size
			if aggregate > maxAggregateBytes {
				return nil, nil, fail("scope", "aggregate-source-limit")
			}
			content, err := repository.readVerifiedObject(entry.ObjectID, "blob", maxFileBytes, environment)
			if err != nil {
				return nil, nil, err
			}
			blobs = append(blobs, GitBlob{
				Path: name, ObjectID: entry.ObjectID, Mode: entry.Mode,
				Type: entry.Type, Bytes: content,
			})
		case entry.Type == "blob" && entry.Mode == "120000":
			excluded = append(excluded, ExcludedPath{Path: name, Reason: "symlink"})
		case entry.Type == "commit" && entry.Mode == "160000":
			excluded = append(excluded, ExcludedPath{Path: name, Reason: "gitlink"})
		default:
			return nil, nil, fail("scope", "unsupported-source-object")
		}
	}
	return blobs, excluded, nil
}

func (repository *GitRepository) RequireFullHistory() error {
	result, err := repository.successful(
		[]string{"rev-parse", "--is-shallow-repository"},
		nil, "missing-history", 1024,
	)
	if err != nil || string(bytes.TrimSpace(result.Stdout)) != "false" {
		return fail("history", "missing-history")
	}
	return nil
}

func (repository *GitRepository) BlobSize(objectID string, snapshot *IndexSnapshot) (int, error) {
	var env []string
	if snapshot != nil {
		env = snapshot.environment
	}
	return repository.blobSize(objectID, env)
}

func (repository *GitRepository) blobSize(objectID string, env []string) (int, error) {
	if _, err := repository.exactObjectID(objectID); err != nil {
		return 0, fail("history", "staged-entry-unavailable")
	}
	result, err := repository.successful([]string{"cat-file", "-s", objectID}, env, "trusted-blob-unavailable", 1024)
	if err != nil {
		return 0, err
	}
	size, err := strconv.Atoi(strings.TrimSpace(string(result.Stdout)))
	if err != nil || size < 0 {
		return 0, fail("history", "git-output-invalid")
	}
	return size, nil
}

func (repository *GitRepository) BlobByObjectID(objectID, name string, maxBytes int, snapshot *IndexSnapshot) (GitBlob, error) {
	size, err := repository.BlobSize(objectID, snapshot)
	if err != nil {
		return GitBlob{}, err
	}
	if size > maxBytes {
		return GitBlob{}, fail("scope", "workflow-file-limit")
	}
	var env []string
	if snapshot != nil {
		env = snapshot.environment
	}
	content, err := repository.readVerifiedObject(objectID, "blob", maxBytes, env)
	if err != nil {
		return GitBlob{}, err
	}
	safe, err := SafeRepositoryPath(name)
	if err != nil {
		return GitBlob{}, err
	}
	return GitBlob{Path: safe, ObjectID: objectID, Bytes: content}, nil
}

func parseRawManifest(data []byte, objectFormat string) ([]ChangeEntry, error) {
	if objectFormat != "sha1" && objectFormat != "sha256" {
		return nil, fail("trust", "git-object-format-mismatch")
	}
	records, err := splitNull(data)
	if err != nil {
		return nil, err
	}
	if len(records)%2 != 0 {
		return nil, fail("history", "git-output-invalid")
	}
	output := make([]ChangeEntry, 0, len(records)/2)
	seen := map[string]bool{}
	for index := 0; index < len(records); index += 2 {
		header := string(records[index])
		fields := strings.Fields(header)
		if len(fields) != 5 || !strings.HasPrefix(fields[0], ":") ||
			len(fields[0]) != 7 || len(fields[1]) != 6 ||
			!validManifestObjectIDForFormat(fields[2], objectFormat) ||
			!validManifestObjectIDForFormat(fields[3], objectFormat) ||
			(fields[4] != "A" && fields[4] != "D" && fields[4] != "M" && fields[4] != "T") {
			return nil, fail("history", "git-output-invalid")
		}
		pathValue, err := safePathBytes(records[index+1])
		if err != nil {
			return nil, err
		}
		if seen[pathValue] {
			return nil, fail("evidence", "duplicate-path")
		}
		seen[pathValue] = true
		output = append(output, ChangeEntry{
			Status: fields[4], Path: pathValue, OldMode: strings.TrimPrefix(fields[0], ":"),
			NewMode: fields[1], OldObjectID: fields[2], NewObjectID: fields[3],
		})
	}
	sort.Slice(output, func(i, j int) bool { return output[i].Path < output[j].Path })
	return output, nil
}

func parseNullPaths(data []byte) ([]string, error) {
	records, err := splitNull(data)
	if err != nil {
		return nil, err
	}
	output := make([]string, 0, len(records))
	for _, record := range records {
		value, err := safePathBytes(record)
		if err != nil {
			return nil, err
		}
		output = append(output, value)
	}
	return StableUnique(output)
}

func splitNull(data []byte) ([][]byte, error) {
	if len(data) == 0 {
		return [][]byte{}, nil
	}
	if data[len(data)-1] != 0 {
		return nil, fail("history", "git-output-invalid")
	}
	output := [][]byte{}
	start := 0
	for index, value := range data {
		if value == 0 {
			output = append(output, append([]byte(nil), data[start:index]...))
			start = index + 1
		}
	}
	return output, nil
}

func safePathBytes(value []byte) (string, error) {
	if !utf8.Valid(value) {
		return "", fail("parser", "invalid-utf8")
	}
	return SafeRepositoryPath(string(value))
}

func validObjectID(value string) bool {
	return (len(value) == 40 || len(value) == 64) && requireHex(value, len(value))
}

func validObjectIDForFormat(value, format string) bool {
	switch format {
	case "sha1":
		return requireHex(value, 40) && !allZero(value)
	case "sha256":
		return requireHex(value, 64) && !allZero(value)
	default:
		return false
	}
}

func validManifestObjectIDForFormat(value, format string) bool {
	switch format {
	case "sha1":
		return requireHex(value, 40)
	case "sha256":
		return requireHex(value, 64)
	default:
		return false
	}
}

func allZero(value string) bool { return strings.Trim(value, "0") == "" }
