package guard

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type ScanRequest struct {
	Mode      string
	Scope     string
	Root      string
	Base      string
	Candidate string
	EventPath string

	controlEvidence **controlEvidenceProjection
}

type scanIdentity struct {
	Base            string
	CandidateCommit *string
	MergeBase       string
	BaseIsAncestor  bool
	CandidateTree   string
	CandidateKind   string
	Manifest        []ChangeEntry
	Snapshot        *IndexSnapshot
	StatusDigest    *string
}

var scanStatusCapturedHook func()
var scanFullIdentityCapturedHook func()
var scanObjectsConsumedHook func()

func Scan(request ScanRequest, runtimeContext *Runtime) (envelope *RunEnvelope, returnedErr error) {
	auditRequested := request.controlEvidence != nil && request.Mode == "full-ref" && request.Scope != "full-history"
	var auditWorkspace *summaryWorkspace
	var auditWorkspaceErr error
	if auditRequested {
		// Measure before Git discovery, but keep the legacy boundary unless
		// trusted policy actually selects the path-free audit.
		auditWorkspace, auditWorkspaceErr = captureSummaryWorkspace(request.Root)
	}
	root, err := filepath.EvalSymlinks(request.Root)
	if err != nil || !filepath.IsAbs(root) {
		return nil, fail("config", "repository-root-missing")
	}
	runRoot, err := NewRunRoot()
	if err != nil {
		return nil, err
	}
	defer runRoot.Cleanup()
	summaryOnly := request.Mode != "ci" && runtimeContext.Config.summaryWorkspace != nil
	repository := &GitRepository{
		Root: root, Executable: runtimeContext.Git.Path,
		ExecutableHash: runtimeContext.Git.SHA256,
		ExpectedHash:   runtimeContext.Config.ExpectedGitSHA256,
		TestMode:       runtimeContext.Config.TestMode,
		RunRoot:        runRoot,
		workspace:      runtimeContext.Config.summaryWorkspace,
	}
	objectFormat, err := repository.ObjectFormat()
	if err != nil {
		return nil, err
	}
	runtimeIdentity := runtimeContext.Identity
	runtimeIdentity.Git.ObjectFormat = objectFormat
	identity, err := resolveScanIdentity(repository, request)
	if err != nil {
		return nil, err
	}
	if identity.Snapshot != nil {
		defer identity.Snapshot.Cleanup()
		defer func() {
			if verifyErr := repository.VerifySnapshotStable(identity.Snapshot); verifyErr != nil {
				envelope, returnedErr = nil, verifyErr
			}
		}()
	}
	defer func() {
		if verifyErr := repository.VerifyConsumedObjects(); verifyErr != nil {
			envelope, returnedErr = nil, verifyErr
		}
	}()
	if request.Mode == "full-ref" {
		if scanFullIdentityCapturedHook != nil {
			scanFullIdentityCapturedHook()
		}
		defer func() {
			currentHead, verifyErr := repository.Head()
			if verifyErr == nil && currentHead != identity.Base {
				verifyErr = fail("identity", "concurrent-head-change")
			}
			if verifyErr == nil {
				_, verifyErr = repository.RequireCleanStatus()
			}
			if verifyErr == nil {
				currentHead, verifyErr = repository.Head()
				if verifyErr == nil && currentHead != identity.Base {
					verifyErr = fail("identity", "concurrent-head-change")
				}
			}
			if verifyErr != nil {
				envelope, returnedErr = nil, verifyErr
			}
		}()
	}
	excludedScope := []ExcludedPath{}
	if identity.Snapshot != nil {
		excludedScope, err = repository.CaptureStatusSnapshot(identity.Snapshot)
		if err != nil {
			return nil, err
		}
		if err := identity.Snapshot.VerifyOriginalIndex(); err != nil {
			return nil, err
		}
		if scanStatusCapturedHook != nil {
			scanStatusCapturedHook()
		}
	}
	policy, err := LoadTrustedPolicy(repository, identity.Base)
	if err != nil {
		return nil, err
	}
	if policy.Config.Repository.ObjectFormat != objectFormat {
		return nil, fail("trust", "git-object-format-mismatch")
	}
	var audit *controlEvidenceProjection
	if auditRequested && policy.Config.FullAdvisorySuiteSHA256 != "" {
		projection := unavailableControls("subject-not-verified")
		audit = &projection
		*request.controlEvidence = audit
		if auditWorkspaceErr != nil {
			return nil, auditWorkspaceErr
		}
		if !runtimeContext.Config.TestMode {
			if err := rejectSummaryEnvironment(); err != nil {
				return nil, err
			}
		}
		if !summaryGitVersion.MatchString(runtimeIdentity.Git.Version) {
			return nil, fail("trust", "git-bootstrap-insecure")
		}
		repository.workspace = auditWorkspace
		if err := repository.assertNoReplacementMetadata(); err != nil {
			return nil, err
		}
		summaryOnly = true
		if runtimeContext.Config.summaryIdentity == nil {
			runtimeContext.Config.summaryIdentity = &summaryIdentityRecorder{}
		}
	}
	if request.Scope != "" && !configuredAdapter(policy.Config.Adapters, "gitleaks") {
		return nil, fail("config", "unsupported-option")
	}
	if len(identity.Manifest) > policy.Config.SubjectLimits.MaxManifestEntries {
		return nil, fail("scope", "manifest-entry-limit")
	}
	if len(excludedScope) > policy.Config.SubjectLimits.MaxManifestEntries {
		return nil, fail("scope", "manifest-entry-limit")
	}
	var aggregateTempBytes int64
	aggregateTempEntries := 0
	for _, adapter := range policy.Config.Adapters {
		if int64(adapter.Limits.MaxTempBytes) > maxBootstrapRunBytes-aggregateTempBytes {
			return nil, fail("execution", "process-temp-limit")
		}
		aggregateTempBytes += int64(adapter.Limits.MaxTempBytes)
		aggregateTempEntries += adapter.Limits.MaxTempEntries
	}
	if err := runRoot.SetLimits(aggregateTempBytes, aggregateTempEntries); err != nil {
		return nil, err
	}
	evaluationTime := runtimeContext.Config.Now().UTC().Format(time.RFC3339Nano)
	if parsed, err := time.Parse(time.RFC3339Nano, evaluationTime); err != nil ||
		parsed.UTC().Format(time.RFC3339Nano) != evaluationTime {
		return nil, fail("config", "invalid-evaluation-time")
	}

	repositoryIdentity := policy.Config.Repository
	repositoryEvidence := "policy-declared-local"
	var eventDigest *string
	if request.Mode == "ci" {
		event, digest, err := LoadEventEvidence(request.EventPath, root, runtimeContext.Config.TestMode)
		if err != nil {
			return nil, err
		}
		if event.Base != request.Base || event.Candidate != request.Candidate {
			return nil, fail("trust", "candidate-event-mismatch")
		}
		eventIdentity, err := DigestJSON(event.Repository)
		if err != nil {
			return nil, err
		}
		policyIdentity, err := DigestJSON(policy.Config.Repository)
		if err != nil {
			return nil, err
		}
		if eventIdentity != policyIdentity {
			return nil, fail("trust", "config-event-mismatch")
		}
		repositoryIdentity = event.Repository
		repositoryEvidence = "unverified-event"
		eventDigest = &digest
	}

	policyFindings, err := policyModificationFindings(identity.Manifest, policy.ProtectedPaths)
	if err != nil {
		return nil, err
	}
	workflowBytes := 0
	workflowBlobs := []GitBlob{}
	if configuredAdapter(policy.Config.Adapters, "zizmor") {
		if request.Mode == "full-ref" {
			workflowBlobs, err = repository.WorkflowBlobsAt(
				*identity.CandidateCommit,
				policy.Config.SubjectLimits.MaxWorkflowFiles,
				policy.Config.SubjectLimits.MaxWorkflowBytes,
				policy.Config.SubjectLimits.MaxAggregateWorkflowBytes,
			)
			if err != nil {
				return nil, err
			}
			for _, blob := range workflowBlobs {
				workflowBytes += len(blob.Bytes)
			}
		} else {
			workflowEntries := []ChangeEntry{}
			for _, entry := range identity.Manifest {
				if entry.Status != "D" && isWorkflowPath(entry.Path) {
					if entry.NewMode != "100644" && entry.NewMode != "100755" {
						return nil, fail("scope", "unsupported-workflow-type")
					}
					workflowEntries = append(workflowEntries, entry)
				}
			}
			if len(workflowEntries) > policy.Config.SubjectLimits.MaxWorkflowFiles {
				return nil, fail("scope", "workflow-count-limit")
			}
			workflowBlobs = make([]GitBlob, 0, len(workflowEntries))
			for _, entry := range workflowEntries {
				size, err := repository.BlobSize(entry.NewObjectID, identity.Snapshot)
				if err != nil {
					return nil, err
				}
				if size > policy.Config.SubjectLimits.MaxWorkflowBytes {
					return nil, fail("scope", "workflow-file-limit")
				}
				workflowBytes += size
				if workflowBytes > policy.Config.SubjectLimits.MaxAggregateWorkflowBytes {
					return nil, fail("scope", "aggregate-workflow-limit")
				}
				blob, err := repository.BlobByObjectID(
					entry.NewObjectID, entry.Path, policy.Config.SubjectLimits.MaxWorkflowBytes, identity.Snapshot,
				)
				if err != nil {
					return nil, err
				}
				blob.Mode = entry.NewMode
				blob.Type = "blob"
				workflowBlobs = append(workflowBlobs, blob)
			}
		}
	}

	gitleaksScope := ""
	if configuredAdapter(policy.Config.Adapters, "gitleaks") {
		switch request.Mode {
		case "fast-staged":
			gitleaksScope = "current-source"
		case "ci":
			gitleaksScope = "pr-range"
		case "full-ref":
			gitleaksScope = request.Scope
			if gitleaksScope == "" {
				gitleaksScope = "current-source"
			}
			if gitleaksScope != "current-source" && gitleaksScope != "full-history" {
				return nil, fail("scope", "partial-scope")
			}
		}
	}
	sourceBlobs := []GitBlob{}
	sourceExclusions := []ExcludedPath{}
	sourceBytes := 0
	if gitleaksScope == "current-source" {
		limits := policy.Config.SubjectLimits
		if identity.Snapshot != nil {
			sourceBlobs, sourceExclusions, err = repository.SourceBlobsAtTree(
				identity.CandidateTree, identity.Snapshot,
				limits.MaxSourceFiles, limits.MaxSourceBytes, limits.MaxAggregateSourceBytes,
			)
		} else if identity.CandidateCommit != nil {
			sourceBlobs, sourceExclusions, err = repository.SourceBlobsAt(
				*identity.CandidateCommit,
				limits.MaxSourceFiles, limits.MaxSourceBytes, limits.MaxAggregateSourceBytes,
			)
		} else {
			err = fail("scope", "partial-scope")
		}
		if err != nil {
			return nil, err
		}
		for _, blob := range sourceBlobs {
			sourceBytes += len(blob.Bytes)
		}
		excludedScope = append(excludedScope, sourceExclusions...)
		sort.Slice(excludedScope, func(i, j int) bool {
			if excludedScope[i].Path == excludedScope[j].Path {
				return excludedScope[i].Reason < excludedScope[j].Reason
			}
			return excludedScope[i].Path < excludedScope[j].Path
		})
	}
	if gitleaksScope == "pr-range" || gitleaksScope == "full-history" {
		if err := repository.RequireFullHistory(); err != nil {
			return nil, err
		}
	}
	if gitleaksScope == "full-history" &&
		(identity.CandidateCommit == nil || *identity.CandidateCommit != identity.Base) {
		return nil, fail("scope", "gitleaks-scope-mismatch")
	}

	materializedBlobs := workflowBlobs
	if gitleaksScope == "current-source" {
		materializedBlobs = sourceBlobs
	}
	candidateBlobs := map[string]GitBlob{}
	for _, blob := range materializedBlobs {
		candidateBlobs[blob.Path] = blob
	}
	waiverSubjects, err := resolveWaiverSubjects(
		repository, identity, policy.Waivers, candidateBlobs,
	)
	if err != nil {
		return nil, err
	}
	requestedScope := make([]string, 0, len(materializedBlobs))
	for _, blob := range materializedBlobs {
		requestedScope = append(requestedScope, blob.Path)
	}
	requestedScope, err = StableUnique(requestedScope)
	if err != nil {
		return nil, err
	}
	manifestDigest, err := DigestJSON(identity.Manifest)
	if err != nil {
		return nil, err
	}
	contentDigest, err := DigestJSON(map[string]any{"tree": identity.CandidateTree, "manifestDigest": manifestDigest})
	if err != nil {
		return nil, err
	}
	subjectRoot, err := materializeSubject(materializedBlobs, runRoot)
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(subjectRoot)
	evaluationInstant, _ := time.Parse(time.RFC3339Nano, evaluationTime)
	requestIdentity := map[string]any{
		"mode": request.Mode, "base": identity.Base,
		"candidate": identity.CandidateCommit, "mergeBase": identity.MergeBase,
		"candidateTree": identity.CandidateTree, "contentDigest": contentDigest,
		"policyDigest":       policy.PolicyDigest,
		"policyBundleDigest": policy.PolicyBundleDigest,
		"evaluationTime":     evaluationTime, "network": "deny",
	}
	executions := make([]adapterExecution, 0, len(policy.Config.Adapters))
	errorsList := []GuardErrorRecord{}
	environmentNames := []string{}
	for _, adapter := range policy.Config.Adapters {
		execution := adapterExecution{
			Config: adapter, Definition: policy.AdapterDefinitions[adapter.ID],
			ObservedScope: []string{},
		}
		switch adapter.ID {
		case "zizmor":
			execution.ScopeKind = "current-source"
			for _, blob := range workflowBlobs {
				execution.RequestedScope = append(execution.RequestedScope, blob.Path)
			}
			execution.RequestedScope, err = StableUnique(execution.RequestedScope)
			if err == nil {
				execution.RequestDigest, err = zizmorRequestDigest(
					requestIdentity, execution.RequestedScope,
				)
			}
			if err == nil {
				execution.ArgvDigest, err = zizmorArgvDigest()
			}
		case "gitleaks":
			execution.ScopeKind = gitleaksScope
			execution.RequestedScope = gitleaksRequestedScope(
				gitleaksScope, sourceBlobs, identity,
			)
			execution.RequestedScope, err = StableUnique(execution.RequestedScope)
			if err == nil {
				execution.RequestDigest, err = gitleaksRequestDigest(
					requestIdentity, execution.ScopeKind, execution.RequestedScope,
					policy.SourceCommit,
				)
			}
			if err == nil {
				execution.ArgvDigest, err = gitleaksArgvDigest(
					execution.ScopeKind, execution.Definition, adapter.Limits,
				)
			}
		default:
			err = fail("config", "adapter-definition-mismatch")
		}
		if err != nil {
			return nil, err
		}
		tool, adapterErr := VerifyLockedTool(policy, adapter.ID, runtimeContext.Config, runRoot)
		if adapterErr == nil {
			execution.Tool = tool
			defer tool.Cleanup()
			inputBytes := workflowBytes
			if adapter.ID == "gitleaks" {
				inputBytes = 0
				if gitleaksScope == "current-source" {
					inputBytes = sourceBytes
				}
				for _, blob := range policy.AdapterPolicyFiles["gitleaks"] {
					inputBytes += len(blob.Bytes)
				}
			}
			if int64(inputBytes)+tool.ExecutableBytes > int64(adapter.Limits.MaxTempBytes) {
				adapterErr = fail("execution", "process-temp-limit")
			}
		}
		if adapterErr == nil {
			switch adapter.ID {
			case "zizmor":
				var run *ZizmorRun
				run, adapterErr = RunZizmor(
					tool, execution.Definition, subjectRoot, execution.RequestedScope,
					adapter.Limits, requestIdentity, runRoot,
				)
				if run != nil {
					execution.Response = &run.Response
					execution.ArgvDigest = run.ArgvDigest
				}
			case "gitleaks":
				resolver := gitleaksContextResolver(
					repository, identity, gitleaksScope, candidateBlobs,
				)
				historyRange := ""
				if gitleaksScope == "pr-range" {
					historyRange = identity.MergeBase + ".." + *identity.CandidateCommit
				} else if gitleaksScope == "full-history" {
					historyRange = identity.Base
				}
				var run *GitleaksRun
				run, adapterErr = RunGitleaks(
					tool, execution.Definition,
					GitleaksOptions{
						SubjectRoot: subjectRoot, RepositoryRoot: root,
						ScopeKind: gitleaksScope, HistoryRange: historyRange,
						RequestedScope: execution.RequestedScope,
						PolicyRef:      policy.SourceCommit,
						PolicyFiles:    policy.AdapterPolicyFiles["gitleaks"],
						EvaluationTime: evaluationInstant, ContextResolver: resolver,
						HistoricalSourceResolver: func(commit, path string) ([]byte, error) {
							blob, err := repository.BlobAt(commit, path)
							if err != nil {
								return nil, err
							}
							return blob.Bytes, nil
						},
						GitExecutable: runtimeContext.Git.Path,
						summaryOnly:   summaryOnly,
					},
					adapter.Limits, requestIdentity, runRoot,
				)
				if run != nil {
					execution.Response = &run.Response
					execution.ArgvDigest = run.ArgvDigest
					environmentNames = append(environmentNames, run.EnvironmentNames...)
				}
				if adapterErr == nil && gitleaksScope != "current-source" {
					adapterErr = repository.assertNoReplacementMetadata()
				}
			}
		}
		if adapterErr != nil {
			record := adapterErrorRecord(adapter.ID, adapterErr, len(policy.Config.Adapters) > 1)
			execution.Error = &record
			errorsList = append(errorsList, record)
		}
		executions = append(executions, execution)
	}
	if request.Mode == "ci" {
		errorsList = append(errorsList, ErrorRecord(fail("trust", "authoritative-prerequisites-unavailable")))
	}
	if identity.Snapshot != nil {
		if err := repository.VerifyStatusSnapshot(identity.Snapshot); err != nil {
			return nil, err
		}
		if err := identity.Snapshot.VerifyOriginalIndex(); err != nil {
			return nil, err
		}
	}
	if err := runRoot.CheckObserved(); err != nil {
		return nil, err
	}
	if scanObjectsConsumedHook != nil {
		scanObjectsConsumedHook()
	}
	result, err := buildRunEnvelope(runBuild{
		Request: request, Identity: identity, Policy: policy,
		RepositoryIdentity: repositoryIdentity, RepositoryEvidence: repositoryEvidence,
		EvaluationTime: evaluationTime, RuntimeIdentity: runtimeIdentity,
		ContentDigest: contentDigest, ManifestDigest: manifestDigest,
		RequestedScope: requestedScope, ExcludedScope: excludedScope,
		EventDigest: eventDigest, PolicyFindings: policyFindings,
		WaiverSubjects:    waiverSubjects,
		AdapterExecutions: executions, EnvironmentNames: environmentNames,
		Errors:      errorsList,
		SummaryOnly: summaryOnly,
	})
	if audit != nil && err == nil && ExitCode(result) != 2 {
		*audit = readControlEvidence(repository.metadata.gitDir, *identity.CandidateCommit,
			policy.Config.FullAdvisorySuiteSHA256, evaluationInstant)
	}
	return result, err
}

func resolveScanIdentity(repository *GitRepository, request ScanRequest) (scanIdentity, error) {
	if request.Mode == "fast-staged" {
		head, err := repository.Head()
		if err != nil {
			return scanIdentity{}, err
		}
		snapshot, err := repository.SnapshotIndex()
		if err != nil {
			return scanIdentity{}, err
		}
		manifest, err := repository.RawManifest(head, snapshot.Tree, snapshot)
		if err != nil {
			snapshot.Cleanup()
			return scanIdentity{}, err
		}
		return scanIdentity{
			Base: head, MergeBase: head, BaseIsAncestor: true,
			CandidateTree: snapshot.Tree, CandidateKind: "index-tree",
			Manifest: manifest, Snapshot: snapshot,
		}, nil
	}
	if request.Mode == "full-ref" {
		head, err := repository.Head()
		if err != nil {
			return scanIdentity{}, err
		}
		statusDigest, err := repository.RequireCleanStatus()
		if err != nil {
			return scanIdentity{}, err
		}
		stableHead, err := repository.Head()
		if err != nil {
			return scanIdentity{}, err
		}
		if stableHead != head {
			return scanIdentity{}, fail("identity", "concurrent-head-change")
		}
		candidate, err := repository.ExactCommit(request.Candidate)
		if err != nil {
			return scanIdentity{}, err
		}
		mergeBase, err := repository.MergeBase(head, candidate)
		if err != nil {
			return scanIdentity{}, err
		}
		ancestor, err := repository.IsAncestor(head, candidate)
		if err != nil {
			return scanIdentity{}, err
		}
		tree, err := repository.Tree(candidate)
		if err != nil {
			return scanIdentity{}, err
		}
		manifest, err := repository.RawManifest(head, candidate, nil)
		if err != nil {
			return scanIdentity{}, err
		}
		return scanIdentity{
			Base: head, CandidateCommit: &candidate, MergeBase: mergeBase,
			BaseIsAncestor: ancestor, CandidateTree: tree, CandidateKind: "commit",
			Manifest: manifest, StatusDigest: &statusDigest,
		}, nil
	}
	if request.Mode != "ci" {
		return scanIdentity{}, fail("config", "unsupported-scan-mode")
	}
	base, err := repository.ExactCommit(request.Base)
	if err != nil {
		return scanIdentity{}, err
	}
	candidate, err := repository.ExactCommit(request.Candidate)
	if err != nil {
		return scanIdentity{}, err
	}
	mergeBase, err := repository.MergeBase(base, candidate)
	if err != nil {
		return scanIdentity{}, err
	}
	ancestor, err := repository.IsAncestor(base, candidate)
	if err != nil {
		return scanIdentity{}, err
	}
	tree, err := repository.Tree(candidate)
	if err != nil {
		return scanIdentity{}, err
	}
	manifest, err := repository.RawManifest(mergeBase, candidate, nil)
	if err != nil {
		return scanIdentity{}, err
	}
	return scanIdentity{
		Base: base, CandidateCommit: &candidate, MergeBase: mergeBase,
		BaseIsAncestor: ancestor, CandidateTree: tree, CandidateKind: "commit",
		Manifest: manifest,
	}, nil
}

func configuredAdapter(adapters []ConfigAdapter, id string) bool {
	for _, adapter := range adapters {
		if adapter.ID == id {
			return true
		}
	}
	return false
}

func gitleaksRequestedScope(scopeKind string, blobs []GitBlob, identity scanIdentity) []string {
	switch scopeKind {
	case "current-source":
		output := make([]string, 0, len(blobs))
		for _, blob := range blobs {
			output = append(output, blob.Path)
		}
		return output
	case "pr-range":
		if identity.CandidateCommit != nil {
			return []string{
				"history/pr-range/" + identity.MergeBase + "/" + *identity.CandidateCommit,
			}
		}
	case "full-history":
		return []string{"history/full/" + identity.Base}
	}
	return []string{}
}

func gitleaksContextResolver(
	repository *GitRepository,
	identity scanIdentity,
	scopeKind string,
	candidateBlobs map[string]GitBlob,
) GitleaksContextResolver {
	return func(path, commit string, startLine, endLine int) (string, error) {
		if scopeKind == "current-source" {
			blob, ok := candidateBlobs[path]
			if !ok || commit != "" {
				return "", fail("scope", "gitleaks-scope-mismatch")
			}
			return RedactedContextDigest(blob.Bytes, startLine, endLine)
		}
		exact, err := repository.ExactCommit(commit)
		if err != nil || exact != commit {
			return "", fail("scope", "gitleaks-scope-mismatch")
		}
		if scopeKind == "pr-range" {
			if identity.CandidateCommit == nil || commit == identity.MergeBase {
				return "", fail("scope", "gitleaks-scope-mismatch")
			}
			afterBase, err := repository.IsAncestor(identity.MergeBase, commit)
			if err != nil || !afterBase {
				return "", fail("scope", "gitleaks-scope-mismatch")
			}
			beforeCandidate, err := repository.IsAncestor(commit, *identity.CandidateCommit)
			if err != nil || !beforeCandidate {
				return "", fail("scope", "gitleaks-scope-mismatch")
			}
		} else if scopeKind == "full-history" {
			beforeBase, err := repository.IsAncestor(commit, identity.Base)
			if err != nil || !beforeBase {
				return "", fail("scope", "gitleaks-scope-mismatch")
			}
		}
		blob, err := repository.BlobAt(commit, path)
		if err != nil {
			return "", err
		}
		return RedactedContextDigest(blob.Bytes, startLine, endLine)
	}
}

func adapterErrorRecord(adapterID string, err error, isolate bool) GuardErrorRecord {
	record := ErrorRecord(err)
	if isolate {
		record.ID = "error:" + record.Kind + ":" + adapterID + ":" + record.Code
	}
	return record
}

type runBuild struct {
	Request            ScanRequest
	Identity           scanIdentity
	Policy             *TrustedPolicy
	RepositoryIdentity RepositoryPolicyIdentity
	RepositoryEvidence string
	EvaluationTime     string
	RuntimeIdentity    RuntimeIdentity
	ContentDigest      string
	ManifestDigest     string
	RequestedScope     []string
	ExcludedScope      []ExcludedPath
	EventDigest        *string
	PolicyFindings     []Finding
	WaiverSubjects     map[string]WaiverSubjectState
	AdapterExecutions  []adapterExecution
	EnvironmentNames   []string
	Errors             []GuardErrorRecord
	SummaryOnly        bool
}

type adapterExecution struct {
	Config         ConfigAdapter
	Definition     AdapterDefinition
	Tool           *VerifiedTool
	Response       *AdapterResponse
	ScopeKind      string
	RequestedScope []string
	ObservedScope  []string
	RequestDigest  string
	ArgvDigest     string
	Error          *GuardErrorRecord
}

func buildRunEnvelope(options runBuild) (*RunEnvelope, error) {
	findings := append([]Finding{}, options.PolicyFindings...)
	for _, execution := range options.AdapterExecutions {
		if execution.Response != nil {
			findings = append(findings, execution.Response.Findings...)
		}
	}
	evaluationTime, err := time.Parse(time.RFC3339Nano, options.EvaluationTime)
	if err != nil {
		return nil, fail("config", "invalid-evaluation-time")
	}
	findings, appliedWaivers, err := ApplyDurableWaivers(findings, WaiverEvaluation{
		Repository:             options.RepositoryIdentity,
		PolicyDigest:           options.Policy.PolicyDigest,
		EvaluationTime:         evaluationTime,
		Waivers:                options.Policy.Waivers,
		HighSeverityExceptions: options.Policy.Config.WaiverPolicy.HighSeverityExceptions,
		Subjects:               options.WaiverSubjects,
	})
	if err != nil {
		return nil, err
	}
	sortFindings(findings)
	for index := 1; index < len(findings); index++ {
		if findings[index-1].Fingerprint == findings[index].Fingerprint {
			return nil, fail("evidence", "duplicate-fingerprint")
		}
	}
	sort.Slice(options.Errors, func(i, j int) bool { return options.Errors[i].ID < options.Errors[j].ID })
	blockingFindings := 0
	for _, finding := range findings {
		if finding.Disposition != "waived" {
			blockingFindings++
		}
	}
	outcome := "accepted"
	authority := "local-advisory"
	if blockingFindings != 0 {
		outcome = "rejected"
	} else if len(appliedWaivers) != 0 {
		outcome = "accepted-with-waivers"
	}
	if len(options.Errors) != 0 {
		outcome = "error"
	}
	if options.Request.Mode == "ci" {
		authority = "unavailable"
	}
	blocking := make([]string, 0, blockingFindings+len(options.Errors))
	for _, finding := range findings {
		if finding.Disposition != "waived" {
			blocking = append(blocking, finding.Fingerprint)
		}
	}
	for _, record := range options.Errors {
		blocking = append(blocking, record.ID)
	}
	sort.Strings(blocking)
	adapterRecords := make([]AdapterRecord, 0, len(options.AdapterExecutions))
	singleZizmorCompatibility := isSingleZizmorExecution(
		options.AdapterExecutions,
	)
	notInvokedArgvDigest := ""
	if singleZizmorCompatibility {
		notInvokedArgvDigest, err = adapterNotInvokedArgvDigest("zizmor")
		if err != nil {
			return nil, err
		}
	}
	for _, execution := range options.AdapterExecutions {
		record := AdapterRecord{
			ID: execution.Config.ID, ProtocolVersion: execution.Definition.ProtocolVersion,
			ExecutableSHA256: "unresolved", ToolVersion: execution.Definition.Native.Version,
			RequestDigest: execution.RequestDigest, ArgvDigest: execution.ArgvDigest,
			TimeoutMS: execution.Config.Limits.TimeoutMS,
			Network:   "deny", ScopeKind: execution.ScopeKind,
			RequestedScope: append([]string{}, execution.RequestedScope...),
			ObservedScope:  append([]string{}, execution.ObservedScope...),
			Status:         "error", DiagnosticCodes: []string{},
			TempObservation: "best-effort-advisory",
		}
		if singleZizmorCompatibility {
			record.RequestDigest = ""
			record.ScopeKind = ""
			record.RequestedScope = append([]string{}, options.RequestedScope...)
			if execution.Response == nil {
				record.ArgvDigest = notInvokedArgvDigest
			}
		}
		if execution.Tool != nil {
			record.ExecutableSHA256 = execution.Tool.ExecutableSHA256
		}
		if execution.Response != nil {
			if execution.Response.RequestDigest != execution.RequestDigest ||
				execution.Response.ScopeKind != execution.ScopeKind &&
					!(execution.Config.ID == "zizmor" && execution.Response.ScopeKind == "") ||
				!equalStrings(execution.Response.RequestedScope, execution.RequestedScope) {
				return nil, fail("evidence", "adapter-response-mismatch")
			}
			record.ArgvDigest = execution.ArgvDigest
			if !singleZizmorCompatibility && execution.Response.ScopeKind != "" {
				record.ScopeKind = execution.Response.ScopeKind
			}
			record.RequestedScope = append([]string{}, execution.Response.RequestedScope...)
			record.ObservedScope = append([]string{}, execution.Response.ObservedScope...)
			record.Status = execution.Response.Status
			for _, diagnostic := range execution.Response.Diagnostics {
				record.DiagnosticCodes = append(record.DiagnosticCodes, diagnostic.Code)
			}
		}
		if execution.Error != nil {
			record.Status = "error"
			record.DiagnosticCodes = append(record.DiagnosticCodes, execution.Error.Code)
		}
		if singleZizmorCompatibility && len(options.Errors) != 0 {
			record.Status = "error"
			record.DiagnosticCodes = []string{}
			for _, global := range options.Errors {
				record.DiagnosticCodes = append(record.DiagnosticCodes, global.Code)
			}
		}
		sort.Strings(record.DiagnosticCodes)
		adapterRecords = append(adapterRecords, record)
	}
	envelope := &RunEnvelope{
		Kind: "security-guard/run", Version: 1,
		Adapters: adapterRecords, Findings: findings,
		Comparison: Comparison{
			Policy: "absolute-zero", Active: blockingFindings,
			Waived: len(appliedWaivers), Legacy: 0, Waivers: appliedWaivers,
		},
		ExternalControls: externalControls(), Errors: options.Errors,
		Decision: Decision{
			Outcome: outcome, Authority: authority,
			Counts: DecisionCounts{
				Findings: len(findings), Blocking: blockingFindings,
				Waived: len(appliedWaivers), Errors: len(options.Errors),
			},
			BlockingReferences: blocking,
		},
		Artifacts: []any{},
	}
	envelope.Identity.Repository.RepositoryPolicyIdentity = options.RepositoryIdentity
	envelope.Identity.Repository.Evidence = options.RepositoryEvidence
	envelope.Identity.Mode = options.Request.Mode
	envelope.Identity.Profile = options.Policy.Config.Profile
	envelope.Identity.Network = "deny"
	envelope.Identity.EvaluationTime = options.EvaluationTime
	envelope.Identity.Candidate.Kind = options.Identity.CandidateKind
	envelope.Identity.Candidate.Commit = options.Identity.CandidateCommit
	envelope.Identity.Candidate.ContentDigest = options.ContentDigest
	envelope.Identity.Candidate.Tree = options.Identity.CandidateTree
	envelope.Identity.Base = options.Identity.Base
	envelope.Identity.MergeBase = options.Identity.MergeBase
	envelope.Identity.BaseIsAncestor = options.Identity.BaseIsAncestor
	envelope.Identity.VirtualMerge = nil
	envelope.Identity.Runtime = options.RuntimeIdentity
	envelope.Identity.Schemas = SchemaIDs
	envelope.Identity.Policy.SourceCommit = options.Policy.SourceCommit
	envelope.Identity.Policy.PolicyDigest = options.Policy.PolicyDigest
	envelope.Identity.Policy.PolicyBundleDigest = options.Policy.PolicyBundleDigest
	envelope.Identity.Policy.Files = options.Policy.Files
	envelope.Inputs.ChangeManifest = options.Identity.Manifest
	envelope.Inputs.ManifestDigest = options.ManifestDigest
	envelope.Inputs.RequestedScope = options.RequestedScope
	envelope.Inputs.ExcludedScope = options.ExcludedScope
	excludedDigest, err := DigestJSON(options.ExcludedScope)
	if err != nil {
		return nil, err
	}
	envelope.Inputs.ExcludedScopeDigest = excludedDigest
	envelope.Inputs.LockDigest = options.Policy.LockDigest
	environmentNames, err := StableUnique(options.EnvironmentNames)
	if err != nil {
		return nil, err
	}
	envelope.Inputs.EnvironmentNames = environmentNames
	envelope.Inputs.ExternalEventDigest = options.EventDigest
	if options.Identity.Snapshot != nil {
		before, after := options.Identity.Snapshot.BeforeHash, options.Identity.Snapshot.AfterHash
		envelope.Inputs.IndexSHA256Before = &before
		envelope.Inputs.IndexSHA256After = &after
		statusDigest := options.Identity.Snapshot.StatusDigest
		envelope.Inputs.StatusSnapshotDigest = &statusDigest
	} else if options.Identity.StatusDigest != nil {
		statusDigest := *options.Identity.StatusDigest
		envelope.Inputs.StatusSnapshotDigest = &statusDigest
	}
	if err := finalizeRun(envelope, options.SummaryOnly); err != nil {
		return nil, err
	}
	return envelope, nil
}

func isSingleZizmorExecution(executions []adapterExecution) bool {
	if len(executions) != 1 {
		return false
	}
	for _, execution := range executions {
		return execution.Config.ID == "zizmor"
	}
	return false
}

func adapterNotInvokedArgvDigest(adapterID string) (string, error) {
	return DigestJSON(map[string]string{
		"adapter": adapterID,
		"state":   "not-invoked",
	})
}

func materializeSubject(blobs []GitBlob, runRoot *RunRoot) (string, error) {
	var total int64
	for _, blob := range blobs {
		total += int64(len(blob.Bytes))
	}
	if err := runRoot.ReserveKnown(total); err != nil {
		return "", err
	}
	root, err := runRoot.Subdir("subject")
	if err != nil {
		return "", err
	}
	for _, blob := range blobs {
		safe, err := SafeRepositoryPath(blob.Path)
		if err != nil {
			return "", err
		}
		destination := filepath.Join(root, filepath.FromSlash(safe))
		if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
			return "", fail("execution", "process-temp-limit")
		}
		file, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
		if err != nil {
			return "", fail("execution", "process-temp-limit")
		}
		_, writeErr := file.Write(blob.Bytes)
		closeErr := file.Close()
		if writeErr != nil || closeErr != nil {
			return "", fail("execution", "process-temp-limit")
		}
	}
	return root, nil
}

func resolveExcludedScope(repository *GitRepository, mode string, snapshot *IndexSnapshot, maxEntries int) ([]ExcludedPath, error) {
	if mode != "fast-staged" {
		return []ExcludedPath{}, nil
	}
	unstaged, err := repository.UnstagedPaths(snapshot)
	if err != nil {
		return nil, err
	}
	untracked, err := repository.UntrackedPaths(snapshot)
	if err != nil {
		return nil, err
	}
	output := make([]ExcludedPath, 0, len(unstaged)+len(untracked))
	seen := map[string]bool{}
	for _, name := range unstaged {
		seen[name] = true
		output = append(output, ExcludedPath{Path: name, Reason: "unstaged"})
	}
	for _, name := range untracked {
		if seen[name] {
			continue
		}
		seen[name] = true
		output = append(output, ExcludedPath{Path: name, Reason: "untracked"})
	}
	if len(output) > maxEntries {
		return nil, fail("scope", "manifest-entry-limit")
	}
	sort.Slice(output, func(i, j int) bool {
		if output[i].Path == output[j].Path {
			return output[i].Reason < output[j].Reason
		}
		return output[i].Path < output[j].Path
	})
	return output, nil
}

func policyModificationFindings(manifest []ChangeEntry, protectedPaths []string) ([]Finding, error) {
	output := []Finding{}
	for _, entry := range manifest {
		if !isProtectedPolicyPath(entry.Path, protectedPaths) {
			continue
		}
		identity := map[string]any{"kind": "security-guard/policy-path", "policyPath": entry.Path}
		fingerprint, err := DigestJSON(map[string]any{
			"fingerprintVersion": 1, "adapterNamespace": "security-guard",
			"adapterFingerprintMajor": 1, "ruleId": "policy-self-modification",
			"category": "policy-integrity",
			"repositoryRelativePathOrArtifactIdentity": entry.Path,
			"semanticIdentity":                         identity,
		})
		if err != nil {
			return nil, err
		}
		evidenceDigest, err := DigestJSON(map[string]string{"ruleId": "policy-self-modification", "path": entry.Path})
		if err != nil {
			return nil, err
		}
		output = append(output, Finding{
			Kind: "security-guard/finding", Version: 1, FingerprintVersion: 1,
			Fingerprint: fingerprint, AdapterID: "security-guard", AdapterVersion: Version,
			RuleID: "policy-self-modification", Category: "policy-integrity",
			Severity: "high", Confidence: "high", Title: "Candidate changes trusted policy",
			Message:   "Candidate policy changes cannot judge the candidate and require external review.",
			Locations: []FindingLocation{{Path: entry.Path, StartLine: 1, StartColumn: 1}},
			Scope:     []string{entry.Path}, Identity: identity,
			Evidence: map[string]string{
				"kind":   "redacted-normalized",
				"sha256": evidenceDigest,
			},
			HelpURI: nil, ComparisonState: "new", Disposition: "blocking",
		})
	}
	return output, nil
}

func resolveWaiverSubjects(
	repository *GitRepository,
	identity scanIdentity,
	waivers []DurableWaiver,
	candidateBlobs map[string]GitBlob,
) (map[string]WaiverSubjectState, error) {
	output := map[string]WaiverSubjectState{}
	for _, waiver := range waivers {
		changed := manifestContainsPath(identity.Manifest, waiver.Path)
		state := WaiverSubjectState{Path: waiver.Path, CandidateChanged: changed}
		baseBlob, baseExists, err := repository.BlobAtOptional(identity.Base, waiver.Path)
		if err != nil {
			return nil, err
		}
		state.BaseExists = baseExists
		if baseExists {
			state.BaseSHA256 = SHA256(baseBlob.Bytes)
			state.BaseMode = baseBlob.Mode
			state.BaseObjectType = baseBlob.Type
			state.BaseObjectID = baseBlob.ObjectID
		}
		if candidate, ok := candidateBlobs[waiver.Path]; ok {
			state.CandidateExists = true
			state.CandidateSHA256 = SHA256(candidate.Bytes)
			state.CandidateMode = candidate.Mode
			state.CandidateObjectType = candidate.Type
			state.CandidateObjectID = candidate.ObjectID
		} else if !changed {
			if identity.Snapshot != nil {
				state.CandidateExists = baseExists
				state.CandidateSHA256 = state.BaseSHA256
				state.CandidateMode = state.BaseMode
				state.CandidateObjectType = state.BaseObjectType
				state.CandidateObjectID = state.BaseObjectID
			} else if identity.CandidateCommit != nil {
				candidate, exists, err := repository.BlobAtOptional(*identity.CandidateCommit, waiver.Path)
				if err != nil {
					return nil, err
				}
				state.CandidateExists = exists
				if exists {
					state.CandidateSHA256 = SHA256(candidate.Bytes)
					state.CandidateMode = candidate.Mode
					state.CandidateObjectType = candidate.Type
					state.CandidateObjectID = candidate.ObjectID
				}
			}
		}
		output[waiver.Path] = state
	}
	return output, nil
}

func manifestContainsPath(manifest []ChangeEntry, name string) bool {
	for _, entry := range manifest {
		if entry.Path == name {
			return true
		}
	}
	return false
}

func isWorkflowPath(name string) bool {
	return strings.HasPrefix(name, ".github/workflows/") &&
		(strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml")) &&
		name != ".github/workflows/.yml" && name != ".github/workflows/.yaml"
}

func ExitCode(envelope *RunEnvelope) int {
	switch envelope.Decision.Outcome {
	case "error":
		return 2
	case "rejected":
		return 1
	default:
		return 0
	}
}

func externalControls() []ExternalControl {
	ids := []string{
		"codeql", "dependabot", "dependency-review", "protected-environment",
		"provenance-attestation", "repository-ruleset", "secret-protection",
	}
	output := make([]ExternalControl, len(ids))
	for index, id := range ids {
		output[index] = ExternalControl{ID: id, Status: "not-observed"}
	}
	return output
}
