package guard

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"
)

type TrustedPolicy struct {
	Config             Config
	Lock               ToolLock
	Waivers            []DurableWaiver
	SourceCommit       string
	PolicyDigest       string
	PolicyBundleDigest string
	LockDigest         string
	Files              []PolicyFile
	ProtectedPaths     []string
	AdapterDefinitions map[string]AdapterDefinition
	AdapterPolicyFiles map[string]map[string]GitBlob
}

type VerifiedTool struct {
	ID               string
	Executable       string
	ExecutableSHA256 string
	ExecutableBytes  int64
	Version          string
	Lock             PlatformLock
	captured         CapturedExecutable
}

func (tool *VerifiedTool) Cleanup() {
	if tool != nil {
		tool.captured.Cleanup()
	}
}

func LoadTrustedPolicy(repository *GitRepository, sourceCommit string) (*TrustedPolicy, error) {
	configBlob, err := repository.BlobAt(sourceCommit, ConfigPath)
	if err != nil {
		return nil, err
	}
	config, err := DecodeSchemaStrict[Config]("config", configBlob.Bytes)
	if err != nil {
		return nil, err
	}
	if err := validateConfig(config); err != nil {
		return nil, err
	}
	lockPath, err := SafeRepositoryPath(config.LockFile)
	if err != nil {
		return nil, err
	}
	lockBlob, err := repository.BlobAt(sourceCommit, lockPath)
	if err != nil {
		return nil, err
	}
	lock, err := DecodeSchemaStrict[ToolLock]("tool-lock", lockBlob.Bytes)
	if err != nil {
		return nil, err
	}
	if err := validateToolLock(lock); err != nil {
		return nil, err
	}
	if len(lock.Tools) != len(config.Adapters) {
		return nil, fail("config", "tool-lock-mismatch")
	}
	for index := range config.Adapters {
		if lock.Tools[index].ID != config.Adapters[index].ID {
			return nil, fail("config", "tool-lock-mismatch")
		}
	}
	if len(config.AdapterDefinitionPaths) != len(config.Adapters) {
		return nil, fail("config", "policy-path-mismatch")
	}
	adapterDefinitions := make(map[string]AdapterDefinition, len(config.Adapters))
	adapterPolicyFiles := make(map[string]map[string]GitBlob, len(config.Adapters))
	definitionDigests := make([]map[string]string, 0, len(config.Adapters))
	policyFileDigests := make([]map[string]string, 0)
	blobs := []GitBlob{configBlob, lockBlob}
	blobPaths := map[string]bool{configBlob.Path: true, lockBlob.Path: true}
	for index, adapter := range config.Adapters {
		if config.AdapterDefinitionPaths[index] != adapter.DefinitionPath {
			return nil, fail("config", "policy-path-mismatch")
		}
		definitionPath, err := SafeRepositoryPath(adapter.DefinitionPath)
		if err != nil {
			return nil, err
		}
		definitionBlob, err := repository.BlobAt(sourceCommit, definitionPath)
		if err != nil {
			return nil, err
		}
		definition, err := DecodeSchemaStrict[AdapterDefinition]("adapter-definition", definitionBlob.Bytes)
		if err != nil {
			return nil, err
		}
		if err := validateAdapterDefinition(definition); err != nil ||
			definition.ID != adapter.ID {
			return nil, fail("config", "adapter-definition-mismatch")
		}
		if adapterDefinitions[adapter.ID].ID != "" || blobPaths[definitionBlob.Path] {
			return nil, fail("config", "policy-path-mismatch")
		}
		adapterDefinitions[adapter.ID] = definition
		definitionDigests = append(definitionDigests, map[string]string{
			"path": definitionBlob.Path, "sha256": SHA256(definitionBlob.Bytes),
		})
		blobs = append(blobs, definitionBlob)
		blobPaths[definitionBlob.Path] = true
		roleFiles := map[string]GitBlob{}
		for _, binding := range definition.PolicyFiles {
			policyBlob, err := repository.BlobAt(sourceCommit, binding.Path)
			if err != nil {
				return nil, err
			}
			if SHA256(policyBlob.Bytes) != binding.SHA256 || roleFiles[binding.Role].Path != "" {
				return nil, fail("trust", "adapter-policy-mismatch")
			}
			roleFiles[binding.Role] = policyBlob
			policyFileDigests = append(policyFileDigests, map[string]string{
				"adapter": adapter.ID, "path": policyBlob.Path,
				"role": binding.Role, "sha256": binding.SHA256,
			})
			if !blobPaths[policyBlob.Path] {
				blobs = append(blobs, policyBlob)
				blobPaths[policyBlob.Path] = true
			}
		}
		adapterPolicyFiles[adapter.ID] = roleFiles
	}
	policyValue := map[string]any{
		"config": config, "lock": lock, "schemas": SchemaIDs,
		"adapterDefinitions": definitionDigests,
	}
	if len(policyFileDigests) != 0 {
		policyValue["adapterPolicyFiles"] = policyFileDigests
	}
	policyDigest, err := DigestJSON(policyValue)
	if err != nil {
		return nil, err
	}
	waivers := make([]DurableWaiver, 0, len(config.WaiverFiles))
	for _, waiverPath := range config.WaiverFiles {
		waiverBlob, err := repository.BlobAt(sourceCommit, waiverPath)
		if err != nil {
			return nil, err
		}
		waiver, err := DecodeSchemaStrict[DurableWaiver]("waiver", waiverBlob.Bytes)
		if err != nil {
			return nil, err
		}
		if err := validateDurableWaiver(
			waiver, policyDigest, config.Repository, config.WaiverPolicy,
		); err != nil {
			return nil, err
		}
		blobs = append(blobs, waiverBlob)
		waivers = append(waivers, waiver)
	}
	if err := validateWaiverSet(waivers); err != nil {
		return nil, err
	}
	sort.Slice(waivers, func(i, j int) bool { return waivers[i].ID < waivers[j].ID })
	sort.Slice(blobs, func(i, j int) bool { return blobs[i].Path < blobs[j].Path })
	files := make([]PolicyFile, 0, len(blobs))
	for _, blob := range blobs {
		files = append(files, PolicyFile{
			Path: blob.Path, ObjectID: blob.ObjectID, SHA256: SHA256(blob.Bytes),
		})
	}
	protectedPaths := []string{ConfigPath, lockPath}
	protectedPaths = append(protectedPaths, config.AdapterDefinitionPaths...)
	for _, adapter := range config.Adapters {
		for _, binding := range adapterDefinitions[adapter.ID].PolicyFiles {
			protectedPaths = append(protectedPaths, binding.Path)
		}
	}
	protectedPaths = append(protectedPaths, config.WaiverFiles...)
	protected, err := StableUnique(protectedPaths)
	if err != nil {
		return nil, err
	}
	policyBundleDigest, err := DigestJSON(files)
	if err != nil {
		return nil, err
	}
	lockDigest, err := DigestJSON(lock)
	if err != nil {
		return nil, err
	}
	return &TrustedPolicy{
		Config: config, Lock: lock, Waivers: waivers, SourceCommit: sourceCommit,
		PolicyDigest: policyDigest, PolicyBundleDigest: policyBundleDigest,
		LockDigest:         lockDigest,
		Files:              files,
		ProtectedPaths:     protected,
		AdapterDefinitions: adapterDefinitions,
		AdapterPolicyFiles: adapterPolicyFiles,
	}, nil
}

func validateConfig(config Config) error {
	if config.Kind != "security-guard/config" || config.Version != 1 ||
		config.Profile == "" || config.Network != "deny" ||
		len(config.Adapters) < 1 || len(config.Adapters) > 8 ||
		len(config.AdapterDefinitionPaths) != len(config.Adapters) ||
		(config.FullAdvisorySuiteSHA256 != "" && allZero(config.FullAdvisorySuiteSHA256)) {
		return fail("config", "schema-validation-failed")
	}
	if _, err := SafeRepositoryPath(config.LockFile); err != nil {
		return err
	}
	definitionPaths := map[string]bool{}
	adapterIDs := map[string]bool{}
	for index, definitionPath := range config.AdapterDefinitionPaths {
		if _, err := SafeRepositoryPath(definitionPath); err != nil {
			return err
		}
		if definitionPaths[definitionPath] ||
			definitionPath != config.Adapters[index].DefinitionPath {
			return fail("config", "schema-validation-failed")
		}
		definitionPaths[definitionPath] = true
	}
	waiverPaths, err := StableUnique(append([]string{}, config.WaiverFiles...))
	if err != nil || !equalStrings(waiverPaths, config.WaiverFiles) {
		return fail("config", "schema-validation-failed")
	}
	for _, waiverPath := range waiverPaths {
		if _, err := SafeRepositoryPath(waiverPath); err != nil ||
			wildcardBinding(waiverPath) ||
			!strings.HasPrefix(waiverPath, WaiverDirectory) ||
			!strings.HasSuffix(waiverPath, ".json") {
			return fail("config", "schema-validation-failed")
		}
	}
	if err := validateWaiverPolicy(config.WaiverPolicy); err != nil {
		return err
	}
	for index, adapter := range config.Adapters {
		if adapterIDs[adapter.ID] || !adapter.Required ||
			adapter.Policy != "absolute-zero" ||
			adapter.DefinitionPath != config.AdapterDefinitionPaths[index] ||
			(index > 0 && compareAdapterOrder(config.Adapters[index-1].ID, adapter.ID) >= 0) {
			return fail("config", "schema-validation-failed")
		}
		adapterIDs[adapter.ID] = true
		switch adapter.ID {
		case "zizmor":
			if adapter.Category != "workflow-analysis" || len(adapter.Scopes) != 0 {
				return fail("config", "schema-validation-failed")
			}
		case "gitleaks":
			if adapter.Category != "secret-scanning" ||
				!equalStrings(adapter.Scopes, []string{"current-source", "pr-range", "full-history"}) {
				return fail("config", "schema-validation-failed")
			}
		default:
			return fail("config", "schema-validation-failed")
		}
		if err := validateAdapterLimits(adapter.Limits); err != nil {
			return err
		}
	}
	for _, exception := range config.WaiverPolicy.HighSeverityExceptions {
		if !adapterIDs[exception.AdapterID] {
			return fail("config", "schema-validation-failed")
		}
	}
	subject := config.SubjectLimits
	if subject.MaxManifestEntries < 1 || subject.MaxManifestEntries > 1_000_000 ||
		subject.MaxWorkflowFiles < 1 || subject.MaxWorkflowFiles > 100_000 ||
		subject.MaxWorkflowBytes < 1 || subject.MaxAggregateWorkflowBytes < subject.MaxWorkflowBytes {
		return fail("config", "schema-validation-failed")
	}
	if adapterIDs["gitleaks"] {
		if subject.MaxSourceFiles < 1 || subject.MaxSourceFiles > 1_000_000 ||
			subject.MaxSourceBytes < 1 ||
			subject.MaxAggregateSourceBytes < subject.MaxSourceBytes {
			return fail("config", "schema-validation-failed")
		}
	} else if subject.MaxSourceFiles != 0 || subject.MaxSourceBytes != 0 ||
		subject.MaxAggregateSourceBytes != 0 {
		if subject.MaxSourceFiles < 1 || subject.MaxSourceBytes < 1 ||
			subject.MaxAggregateSourceBytes < subject.MaxSourceBytes {
			return fail("config", "schema-validation-failed")
		}
	}
	repository := config.Repository
	if repository.Provider != "github" ||
		(repository.ObjectFormat != "sha1" && repository.ObjectFormat != "sha256") ||
		repository.NumericID == "" || repository.NodeID == "" ||
		!validSlug(repository.CanonicalSlug) {
		return fail("config", "schema-validation-failed")
	}
	return nil
}

func validateAdapterLimits(limits AdapterLimits) error {
	if limits.TimeoutMS < 10 || limits.TimeoutMS > 3_600_000 ||
		limits.TerminationGraceMS < 1 || limits.TerminationGraceMS > 60_000 ||
		limits.MaxOutputBytes < 2 || limits.MaxOutputBytes > 256*1024*1024 ||
		limits.MaxFindings < 1 || limits.MaxFindings > 100_000 ||
		limits.MaxArgBytes < 64 || limits.MaxArgBytes > 16*1024*1024 ||
		limits.MaxTempBytes < 1024 || limits.MaxTempBytes > 1024*1024*1024 ||
		limits.MaxTempEntries < 1 || limits.MaxTempEntries > 1_000_000 {
		return fail("config", "schema-validation-failed")
	}
	return nil
}

func adapterOrder(id string) int {
	switch id {
	case "zizmor":
		return 0
	case "gitleaks":
		return 1
	default:
		return 100
	}
}

func compareAdapterOrder(left, right string) int {
	leftOrder, rightOrder := adapterOrder(left), adapterOrder(right)
	if leftOrder < rightOrder {
		return -1
	}
	if leftOrder > rightOrder {
		return 1
	}
	return strings.Compare(left, right)
}

func validateWaiverPolicy(policy WaiverPolicy) error {
	if policy.MaxValidityDays != MaxWaiverValidityDays {
		return fail("config", "schema-validation-failed")
	}
	approvers := map[WaiverApprover]bool{}
	for _, approver := range policy.AuthorizedApprovers {
		if approvers[approver] ||
			!safeWaiverText(approver.Identity, 3, 256) ||
			!safeWaiverText(approver.Authority, 3, 256) {
			return fail("config", "schema-validation-failed")
		}
		approvers[approver] = true
	}
	ids := map[string]bool{}
	for _, exception := range policy.HighSeverityExceptions {
		if ids[exception.ID] ||
			!safeWaiverText(exception.ID, 3, 128) ||
			!safeWaiverIdentifier(exception.AdapterID) ||
			!safeWaiverIdentifier(exception.AdapterVersion) ||
			!safeWaiverIdentifier(exception.RuleID) ||
			!safeWaiverIdentifier(exception.Category) ||
			!safeEvidenceKind(exception.SemanticSubject.Kind) ||
			!requireHex(exception.SemanticSubject.Digest, 64) ||
			!safeEvidenceKind(exception.RuleEvidenceKind) ||
			exception.Classification != "non-exploitable" ||
			forbiddenWaiverClass(
				exception.AdapterID, exception.Category, exception.RuleID,
			) ||
			len(exception.CompensatingControls) == 0 ||
			len(exception.CompensatingControls) > 32 {
			return fail("config", "schema-validation-failed")
		}
		ids[exception.ID] = true
		for _, control := range exception.CompensatingControls {
			if !safeWaiverText(control, 10, 500) {
				return fail("config", "schema-validation-failed")
			}
		}
		controls, err := stableUniqueStrings(exception.CompensatingControls)
		if err != nil || !equalStrings(controls, exception.CompensatingControls) {
			return fail("config", "schema-validation-failed")
		}
	}
	return nil
}

func safeEvidenceKind(value string) bool {
	parts := strings.Split(value, "/")
	if len(parts) < 2 || len(parts) > 4 {
		return false
	}
	for _, part := range parts {
		if len(part) == 0 || len(part) > 64 {
			return false
		}
		for index, character := range part {
			if (character >= 'a' && character <= 'z') ||
				(character >= '0' && character <= '9') ||
				(index > 0 && (character == '.' || character == '_' || character == '-')) {
				continue
			}
			return false
		}
	}
	return true
}

func isProtectedPolicyPath(name string, exact []string) bool {
	for _, path := range exact {
		if name == path {
			return true
		}
	}
	if strings.HasPrefix(name, WaiverDirectory) ||
		strings.HasPrefix(name, ".security-guard/schemas/") ||
		strings.HasPrefix(name, ".security-guard/adapters/") {
		return true
	}
	return strings.HasPrefix(name, ".security-guard/") &&
		(strings.HasSuffix(name, ".adapter.json") ||
			strings.HasSuffix(name, ".schema.json") ||
			strings.HasSuffix(name, ".lock.json"))
}

func validateToolLock(lock ToolLock) error {
	if lock.Kind != "security-guard/tool-lock" || lock.Version != 1 ||
		len(lock.Tools) < 1 || len(lock.Tools) > 8 {
		return fail("config", "schema-validation-failed")
	}
	ids := map[string]bool{}
	for index, tool := range lock.Tools {
		if ids[tool.ID] || tool.Provider == "" || len(tool.Platforms) == 0 ||
			(index > 0 && compareAdapterOrder(lock.Tools[index-1].ID, tool.ID) >= 0) {
			return fail("config", "schema-validation-failed")
		}
		ids[tool.ID] = true
		var expectedVersion, expectedStdout, probeArg string
		switch tool.ID {
		case "zizmor":
			expectedVersion, probeArg = ZizmorVersion, "--version"
			expectedStdout = "zizmor " + ZizmorVersion + "\n"
		case "gitleaks":
			expectedVersion, probeArg = GitleaksVersion, "version"
			expectedStdout = GitleaksVersion + "\n"
		default:
			return fail("config", "schema-validation-failed")
		}
		if tool.Version != expectedVersion {
			return fail("config", "schema-validation-failed")
		}
		tuples := map[string]bool{}
		for _, platform := range tool.Platforms {
			tuple := platform.OS + "/" + platform.Arch
			if tuples[tuple] {
				return fail("config", "schema-validation-failed")
			}
			tuples[tuple] = true
			if (platform.OS != "darwin" && platform.OS != "linux") ||
				(platform.Arch != "arm64" && platform.Arch != "amd64") ||
				!strings.HasPrefix(platform.ArtifactURL, "https://") ||
				!requireHex(platform.ArtifactSHA256, 64) ||
				!requireHex(platform.ExecutableSHA256, 64) ||
				len(platform.VersionProbe.Argv) != 1 ||
				platform.VersionProbe.Argv[0] != probeArg ||
				platform.VersionProbe.ExpectedStdout != expectedStdout {
				return fail("config", "schema-validation-failed")
			}
			if _, err := SafeRepositoryPath(platform.ArchiveMember); err != nil {
				return err
			}
			if _, err := SafeRepositoryPath(platform.ExecutablePath); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateAdapterDefinition(definition AdapterDefinition) error {
	if definition.Kind != "security-guard/adapter-definition" ||
		definition.Version != 1 || definition.ProtocolVersion != 1 ||
		definition.Native.ToolID != definition.ID ||
		definition.Native.CleanExitCode != 0 {
		return fail("config", "adapter-definition-mismatch")
	}
	switch definition.ID {
	case "zizmor":
		if definition.Native.Version != ZizmorVersion ||
			definition.Native.OutputFormat != "json-v1" ||
			definition.Native.FindingExitCode != 14 ||
			len(definition.PolicyFiles) != 0 ||
			len(definition.AuthorizedOwners) != 0 {
			return fail("config", "adapter-definition-mismatch")
		}
	case "gitleaks":
		if definition.Native.Version != GitleaksVersion ||
			definition.Native.OutputFormat != "json" ||
			definition.Native.FindingExitCode != 1 ||
			len(definition.PolicyFiles) != 2 ||
			len(definition.AuthorizedOwners) == 0 ||
			len(definition.AuthorizedOwners) > 32 ||
			definition.PolicyFiles[0].Role != "config" ||
			definition.PolicyFiles[1].Role != "historical-exceptions" {
			return fail("config", "adapter-definition-mismatch")
		}
		owners, ownerErr := stableUniqueStrings(definition.AuthorizedOwners)
		if ownerErr != nil || !equalStrings(owners, definition.AuthorizedOwners) {
			return fail("config", "adapter-definition-mismatch")
		}
		for _, owner := range definition.AuthorizedOwners {
			if !safeWaiverIdentifier(owner) {
				return fail("config", "adapter-definition-mismatch")
			}
		}
		roles := map[string]bool{}
		paths := map[string]bool{}
		for _, binding := range definition.PolicyFiles {
			if roles[binding.Role] || paths[binding.Path] ||
				(binding.Role != "config" && binding.Role != "historical-exceptions") ||
				!requireHex(binding.SHA256, 64) {
				return fail("config", "adapter-definition-mismatch")
			}
			if _, err := SafeRepositoryPath(binding.Path); err != nil {
				return err
			}
			roles[binding.Role], paths[binding.Path] = true, true
		}
		if !roles["config"] || !roles["historical-exceptions"] {
			return fail("config", "adapter-definition-mismatch")
		}
	default:
		return fail("config", "adapter-definition-mismatch")
	}
	return nil
}

func VerifyLockedTool(policy *TrustedPolicy, adapterID string, runtimeConfig RuntimeConfig, runRoots ...*RunRoot) (*VerifiedTool, error) {
	var tool *Tool
	for index := range policy.Lock.Tools {
		if policy.Lock.Tools[index].ID == adapterID {
			tool = &policy.Lock.Tools[index]
			break
		}
	}
	if tool == nil {
		return nil, fail("tool", "tool-not-locked")
	}
	var hostOS, hostArch string
	if runtimeConfig.TestMode {
		hostOS, hostArch = runtime.GOOS, runtime.GOARCH
	} else {
		hostOS, hostArch = runtime.GOOS, runtime.GOARCH
	}
	if hostArch == "x86_64" {
		hostArch = "amd64"
	}
	if hostOS != "darwin" && hostOS != "linux" {
		return nil, fail("tool", "unsupported-platform")
	}
	var selected *PlatformLock
	for index := range tool.Platforms {
		if tool.Platforms[index].OS == hostOS && tool.Platforms[index].Arch == hostArch {
			selected = &tool.Platforms[index]
			break
		}
	}
	if selected == nil {
		return nil, fail("tool", "platform-not-locked")
	}
	root, err := validateCacheRoot(runtimeConfig.ToolRoot, !runtimeConfig.TestMode)
	if err != nil {
		return nil, err
	}
	source, err := validateCachePath(root, selected.ExecutablePath, !runtimeConfig.TestMode)
	if err != nil {
		return nil, err
	}
	var runRoot *RunRoot
	if len(runRoots) != 0 {
		runRoot = runRoots[0]
	}
	captured, err := inspectExecutableAt(source, selected.ExecutableSHA256, !runtimeConfig.TestMode, true, runRoot)
	if err != nil {
		return nil, err
	}
	verified := &VerifiedTool{
		ID:         adapterID,
		Executable: captured.Path, ExecutableSHA256: captured.SHA256,
		ExecutableBytes: captured.ByteLength, Version: tool.Version,
		Lock: *selected, captured: captured,
	}
	runtimeConfig.summaryIdentity.record(SummaryExecutableIdentity{
		ID: adapterID, Version: "unresolved",
		ExecutableSHA256: captured.SHA256, TrustSource: "unresolved",
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result, err := RunProcess(ctx, captured.Path, selected.VersionProbe.Argv, root, ProcessLimits{
		TerminationGrace:    100 * time.Millisecond,
		MaxOutputBytes:      64 * 1024,
		MaxTempBytes:        1024 * 1024,
		MaxTempEntries:      1000,
		MaxArgBytes:         64 * 1024,
		TempParent:          runRootPath(runRoot),
		AggregateRoot:       runRootPath(runRoot),
		MaxAggregateBytes:   runRootLimit(runRoot),
		MaxAggregateEntries: runRootEntryLimit(runRoot),
	})
	if err != nil || result.Status != 0 {
		verified.Cleanup()
		return nil, fail("tool", "version-probe-failed")
	}
	if string(result.Stdout) != selected.VersionProbe.ExpectedStdout {
		verified.Cleanup()
		return nil, fail("tool", "tool-version-mismatch")
	}
	runtimeConfig.summaryIdentity.record(SummaryExecutableIdentity{
		ID: adapterID, Version: tool.Version,
		ExecutableSHA256: captured.SHA256, TrustSource: "trusted-offline-lock",
	})
	return verified, nil
}

func VerifyLockedZizmor(policy *TrustedPolicy, runtimeConfig RuntimeConfig, runRoots ...*RunRoot) (*VerifiedTool, error) {
	return VerifyLockedTool(policy, "zizmor", runtimeConfig, runRoots...)
}

func validateCacheRoot(requested string, requireRoot bool) (string, error) {
	if !filepath.IsAbs(requested) {
		return "", fail("tool", "tool-root-missing")
	}
	root, err := filepath.EvalSymlinks(requested)
	if err != nil {
		return "", fail("tool", "tool-root-missing")
	}
	metadata, err := os.Lstat(root)
	if err != nil || !metadata.IsDir() || metadata.Mode()&os.ModeSymlink != 0 ||
		metadata.Mode().Perm()&0o022 != 0 {
		return "", fail("tool", "tool-cache-insecure")
	}
	stat, ok := metadata.Sys().(*syscall.Stat_t)
	if !ok || (requireRoot && stat.Uid != 0) {
		return "", fail("tool", "tool-cache-insecure")
	}
	return root, nil
}

func validateCachePath(root, relative string, requireRoot bool) (string, error) {
	safe, err := SafeRepositoryPath(relative)
	if err != nil {
		return "", err
	}
	current := root
	segments := strings.Split(safe, "/")
	for index, segment := range segments {
		current = filepath.Join(current, segment)
		if index == len(segments)-1 {
			break
		}
		metadata, err := os.Lstat(current)
		if err != nil || !metadata.IsDir() || metadata.Mode()&os.ModeSymlink != 0 ||
			metadata.Mode().Perm()&0o022 != 0 {
			return "", fail("tool", "tool-cache-insecure")
		}
		stat, ok := metadata.Sys().(*syscall.Stat_t)
		if !ok || (requireRoot && stat.Uid != 0) {
			return "", fail("tool", "tool-cache-insecure")
		}
	}
	relativeCheck, err := filepath.Rel(root, current)
	if err != nil || relativeCheck == ".." || strings.HasPrefix(relativeCheck, ".."+string(filepath.Separator)) {
		return "", fail("tool", "tool-path-escape")
	}
	return current, nil
}

func validSlug(value string) bool {
	parts := strings.Split(value, "/")
	if len(parts) != 2 {
		return false
	}
	for _, part := range parts {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".") {
			return false
		}
		for _, character := range part {
			if !(character >= 'a' && character <= 'z') &&
				!(character >= 'A' && character <= 'Z') &&
				!(character >= '0' && character <= '9') &&
				character != '-' && character != '_' && character != '.' {
				return false
			}
		}
	}
	return true
}
