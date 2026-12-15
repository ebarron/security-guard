package guard

import (
	"time"

	"github.com/ebarron/security-guard/schemas"
)

const (
	Version                   = "0.1.0-prototype.4"
	SchemaBase                = schemas.Base
	ConfigPath                = ".security-guard/config.json"
	ZizmorVersion             = "1.32.0"
	GitleaksVersion           = "8.30.1"
	MaxWaiverValidityDays     = 90
	MaxWaiverValidity         = 90 * 24 * time.Hour
	WaiverDirectory           = ".security-guard/waivers/"
	DangerousTriggersEvidence = "zizmor/dangerous-triggers/v1"
)

var SchemaIDs = schemas.IDs()

type AdapterLimits struct {
	TimeoutMS          int `json:"timeoutMs"`
	TerminationGraceMS int `json:"terminationGraceMs"`
	MaxOutputBytes     int `json:"maxOutputBytes"`
	MaxFindings        int `json:"maxFindings"`
	MaxArgBytes        int `json:"maxArgBytes"`
	MaxTempBytes       int `json:"maxTempBytes"`
	MaxTempEntries     int `json:"maxTempEntries"`
}

type SubjectLimits struct {
	MaxManifestEntries        int `json:"maxManifestEntries"`
	MaxWorkflowFiles          int `json:"maxWorkflowFiles"`
	MaxWorkflowBytes          int `json:"maxWorkflowBytes"`
	MaxAggregateWorkflowBytes int `json:"maxAggregateWorkflowBytes"`
	MaxSourceFiles            int `json:"maxSourceFiles,omitempty"`
	MaxSourceBytes            int `json:"maxSourceBytes,omitempty"`
	MaxAggregateSourceBytes   int `json:"maxAggregateSourceBytes,omitempty"`
}

type RepositoryPolicyIdentity struct {
	Provider      string `json:"provider"`
	NumericID     string `json:"numericId"`
	NodeID        string `json:"nodeId"`
	CanonicalSlug string `json:"canonicalSlug"`
	ObjectFormat  string `json:"objectFormat"`
}

type ConfigAdapter struct {
	ID             string        `json:"id"`
	Required       bool          `json:"required"`
	Category       string        `json:"category"`
	Policy         string        `json:"policy"`
	DefinitionPath string        `json:"definitionPath"`
	Scopes         []string      `json:"scopes,omitempty"`
	Limits         AdapterLimits `json:"limits"`
}

type WaiverApprover struct {
	Identity  string `json:"identity"`
	Authority string `json:"authority"`
}

type SemanticSubject struct {
	Kind   string `json:"kind"`
	Digest string `json:"digest"`
}

type HighSeverityWaiverPolicy struct {
	ID                   string          `json:"id"`
	AdapterID            string          `json:"adapterId"`
	AdapterVersion       string          `json:"adapterVersion"`
	RuleID               string          `json:"ruleId"`
	Category             string          `json:"category"`
	SemanticSubject      SemanticSubject `json:"semanticSubject"`
	RuleEvidenceKind     string          `json:"ruleEvidenceKind"`
	Classification       string          `json:"classification"`
	CompensatingControls []string        `json:"compensatingControls"`
}

type WaiverPolicy struct {
	MaxValidityDays        int                        `json:"maxValidityDays"`
	AuthorizedApprovers    []WaiverApprover           `json:"authorizedApprovers"`
	HighSeverityExceptions []HighSeverityWaiverPolicy `json:"highSeverityExceptions"`
}

type Config struct {
	Kind                    string                   `json:"kind"`
	Version                 int                      `json:"version"`
	Profile                 string                   `json:"profile"`
	Network                 string                   `json:"network"`
	LockFile                string                   `json:"lockFile"`
	AdapterDefinitionPaths  []string                 `json:"adapterDefinitionPaths"`
	WaiverFiles             []string                 `json:"waiverFiles"`
	WaiverPolicy            WaiverPolicy             `json:"waiverPolicy"`
	Repository              RepositoryPolicyIdentity `json:"repository"`
	SubjectLimits           SubjectLimits            `json:"subjectLimits"`
	Adapters                []ConfigAdapter          `json:"adapters"`
	FullAdvisorySuiteSHA256 string                   `json:"fullAdvisorySuiteSha256,omitempty"`
}

type VersionProbe struct {
	Argv           []string `json:"argv"`
	ExpectedStdout string   `json:"expectedStdout"`
}

type PlatformLock struct {
	OS               string       `json:"os"`
	Arch             string       `json:"arch"`
	ArtifactURL      string       `json:"artifactUrl"`
	ArtifactSHA256   string       `json:"artifactSha256"`
	ArchiveMember    string       `json:"archiveMember"`
	ExecutablePath   string       `json:"executablePath"`
	ExecutableSHA256 string       `json:"executableSha256"`
	VersionProbe     VersionProbe `json:"versionProbe"`
}

type Tool struct {
	ID        string         `json:"id"`
	Provider  string         `json:"provider"`
	Version   string         `json:"version"`
	Platforms []PlatformLock `json:"platforms"`
}

type ToolLock struct {
	Kind    string `json:"kind"`
	Version int    `json:"version"`
	Tools   []Tool `json:"tools"`
}

type NativeAdapter struct {
	ToolID          string `json:"toolId"`
	Version         string `json:"version"`
	OutputFormat    string `json:"outputFormat"`
	CleanExitCode   int    `json:"cleanExitCode"`
	FindingExitCode int    `json:"findingExitCode"`
}

type AdapterPolicyFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Role   string `json:"role"`
}

type AdapterDefinition struct {
	Kind             string              `json:"kind"`
	Version          int                 `json:"version"`
	ID               string              `json:"id"`
	ProtocolVersion  int                 `json:"protocolVersion"`
	Native           NativeAdapter       `json:"native"`
	PolicyFiles      []AdapterPolicyFile `json:"policyFiles,omitempty"`
	AuthorizedOwners []string            `json:"authorizedOwners,omitempty"`
}

type EventEvidence struct {
	Kind       string                   `json:"kind"`
	Version    int                      `json:"version"`
	Repository RepositoryPolicyIdentity `json:"repository"`
	Base       string                   `json:"base"`
	Candidate  string                   `json:"candidate"`
}

type ChangeEntry struct {
	Status      string `json:"status"`
	Path        string `json:"path"`
	OldMode     string `json:"oldMode"`
	NewMode     string `json:"newMode"`
	OldObjectID string `json:"oldObjectId"`
	NewObjectID string `json:"newObjectId"`
}

type ExcludedPath struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

type FindingLocation struct {
	Path        string `json:"path"`
	StartLine   int    `json:"startLine"`
	StartColumn int    `json:"startColumn"`
}

type RuleEvidence struct {
	Kind           string `json:"kind"`
	SemanticDigest string `json:"semanticDigest"`
}

type WaiverReference struct {
	ID        string `json:"id"`
	ExpiresAt string `json:"expiresAt"`
	Owner     string `json:"owner"`
}

type Finding struct {
	Kind               string            `json:"kind"`
	Version            int               `json:"version"`
	FingerprintVersion int               `json:"fingerprintVersion"`
	Fingerprint        string            `json:"fingerprint"`
	AdapterID          string            `json:"adapterId"`
	AdapterVersion     string            `json:"adapterVersion"`
	RuleID             string            `json:"ruleId"`
	Category           string            `json:"category"`
	Severity           string            `json:"severity"`
	Confidence         string            `json:"confidence"`
	Title              string            `json:"title"`
	Message            string            `json:"message"`
	Locations          []FindingLocation `json:"locations"`
	Scope              []string          `json:"scope"`
	Identity           map[string]any    `json:"identity"`
	Evidence           map[string]string `json:"evidence"`
	HelpURI            *string           `json:"helpUri"`
	RuleEvidence       *RuleEvidence     `json:"ruleEvidence"`
	ComparisonState    string            `json:"comparisonState"`
	Disposition        string            `json:"disposition"`
	Waiver             *WaiverReference  `json:"waiver"`
}

type DurableWaiver struct {
	Kind                  string                   `json:"kind"`
	Version               int                      `json:"version"`
	ID                    string                   `json:"id"`
	GrantType             string                   `json:"grantType"`
	Repository            RepositoryPolicyIdentity `json:"repository"`
	AdapterID             string                   `json:"adapterId"`
	AdapterVersion        string                   `json:"adapterVersion"`
	RuleID                string                   `json:"ruleId"`
	Category              string                   `json:"category"`
	Fingerprint           string                   `json:"fingerprint"`
	SemanticSubject       SemanticSubject          `json:"semanticSubject"`
	Path                  string                   `json:"path"`
	Scope                 []string                 `json:"scope"`
	ReviewedSubjectSHA256 string                   `json:"reviewedSubjectSha256"`
	EvidenceSHA256        string                   `json:"evidenceSha256,omitempty"`
	PolicyDigest          string                   `json:"policyDigest"`
	Owner                 string                   `json:"owner"`
	Approver              WaiverApprover           `json:"approver"`
	Reason                string                   `json:"reason"`
	CompensatingControls  []string                 `json:"compensatingControls"`
	FollowUp              string                   `json:"followUp"`
	IssuedAt              string                   `json:"issuedAt"`
	ExpiresAt             string                   `json:"expiresAt"`
	HighSeverityPolicyID  *string                  `json:"highSeverityPolicyId"`
}

type GuardErrorRecord struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

type GitIdentity struct {
	PathIdentity     string `json:"pathIdentity"`
	ExecutableSHA256 string `json:"executableSha256"`
	Version          string `json:"version"`
	ObjectFormat     string `json:"objectFormat"`
	Trust            string `json:"trust"`
}

type BuildSetting struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type ModuleIdentity struct {
	Path        string          `json:"path"`
	Version     string          `json:"version"`
	Sum         string          `json:"sum"`
	Replacement *ModuleIdentity `json:"replacement,omitempty"`
}

type RuntimeIdentity struct {
	GoVersion        string           `json:"goVersion"`
	ExecutableSHA256 string           `json:"executableSha256"`
	BuildInfoSHA256  string           `json:"buildInfoSha256"`
	MainModule       ModuleIdentity   `json:"mainModule"`
	Dependencies     []ModuleIdentity `json:"dependencies"`
	BuildSettings    []BuildSetting   `json:"buildSettings"`
	ReleaseBuilt     bool             `json:"releaseBuilt"`
	Git              GitIdentity      `json:"git"`
}

type PolicyFile struct {
	Path     string `json:"path"`
	ObjectID string `json:"objectId"`
	SHA256   string `json:"sha256"`
}

type ExternalControl struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

type DecisionCounts struct {
	Findings int `json:"findings"`
	Blocking int `json:"blocking"`
	Waived   int `json:"waived"`
	Legacy   int `json:"legacy"`
	Errors   int `json:"errors"`
}

type Decision struct {
	Outcome            string         `json:"outcome"`
	Authority          string         `json:"authority"`
	Counts             DecisionCounts `json:"counts"`
	BlockingReferences []string       `json:"blockingReferences"`
}

type AdapterRecord struct {
	ID               string   `json:"id"`
	ProtocolVersion  int      `json:"protocolVersion"`
	ExecutableSHA256 string   `json:"executableSha256"`
	ToolVersion      string   `json:"toolVersion"`
	RequestDigest    string   `json:"requestDigest,omitempty"`
	ArgvDigest       string   `json:"argvDigest"`
	TimeoutMS        int      `json:"timeoutMs"`
	Network          string   `json:"network"`
	ScopeKind        string   `json:"scopeKind,omitempty"`
	RequestedScope   []string `json:"requestedScope"`
	ObservedScope    []string `json:"observedScope"`
	Status           string   `json:"status"`
	DiagnosticCodes  []string `json:"diagnosticCodes"`
	TempObservation  string   `json:"tempObservation"`
}

func isSingleZizmorRecord(adapters []AdapterRecord) bool {
	if len(adapters) != 1 {
		return false
	}
	for _, adapter := range adapters {
		return adapter.ID == "zizmor"
	}
	return false
}

type Comparison struct {
	Policy  string            `json:"policy"`
	Active  int               `json:"active"`
	Waived  int               `json:"waived"`
	Legacy  int               `json:"legacy"`
	Waivers []WaiverReference `json:"waivers"`
}

type RunEnvelope struct {
	Kind      string `json:"kind"`
	Version   int    `json:"version"`
	RunDigest string `json:"runDigest"`
	Identity  struct {
		Repository struct {
			RepositoryPolicyIdentity
			Evidence string `json:"evidence"`
		} `json:"repository"`
		Mode           string `json:"mode"`
		Profile        string `json:"profile"`
		Network        string `json:"network"`
		EvaluationTime string `json:"evaluationTime"`
		Candidate      struct {
			Kind          string  `json:"kind"`
			Commit        *string `json:"commit"`
			ContentDigest string  `json:"contentDigest"`
			Tree          string  `json:"tree"`
		} `json:"candidate"`
		Base           string            `json:"base"`
		MergeBase      string            `json:"mergeBase"`
		BaseIsAncestor bool              `json:"baseIsAncestor"`
		VirtualMerge   any               `json:"virtualMerge"`
		Runtime        RuntimeIdentity   `json:"runtime"`
		Schemas        map[string]string `json:"schemas"`
		Policy         struct {
			SourceCommit       string       `json:"sourceCommit"`
			PolicyDigest       string       `json:"policyDigest"`
			PolicyBundleDigest string       `json:"policyBundleDigest"`
			Files              []PolicyFile `json:"files"`
		} `json:"policy"`
	} `json:"identity"`
	Inputs struct {
		ChangeManifest       []ChangeEntry  `json:"changeManifest"`
		ManifestDigest       string         `json:"manifestDigest"`
		RequestedScope       []string       `json:"requestedScope"`
		ExcludedScope        []ExcludedPath `json:"excludedScope"`
		ExcludedScopeDigest  string         `json:"excludedScopeDigest"`
		LockDigest           string         `json:"lockDigest"`
		EnvironmentNames     []string       `json:"environmentNames"`
		ExternalEventDigest  *string        `json:"externalEventDigest"`
		IndexSHA256Before    *string        `json:"indexSha256Before"`
		IndexSHA256After     *string        `json:"indexSha256After"`
		StatusSnapshotDigest *string        `json:"statusSnapshotDigest"`
	} `json:"inputs"`
	Adapters         []AdapterRecord    `json:"adapters"`
	Findings         []Finding          `json:"findings"`
	Comparison       Comparison         `json:"comparison"`
	ExternalControls []ExternalControl  `json:"externalControls"`
	Errors           []GuardErrorRecord `json:"errors"`
	Decision         Decision           `json:"decision"`
	Artifacts        []any              `json:"artifacts"`
}

type ErrorEnvelope struct {
	Kind      string `json:"kind"`
	Version   int    `json:"version"`
	RunDigest string `json:"runDigest"`
	Command   string `json:"command"`
	Identity  struct {
		Runtime    any    `json:"runtime"`
		Repository string `json:"repository"`
		Policy     string `json:"policy"`
		Subject    string `json:"subject"`
	} `json:"identity"`
	ExternalControls []ExternalControl  `json:"externalControls"`
	Errors           []GuardErrorRecord `json:"errors"`
	Decision         Decision           `json:"decision"`
}

type AdapterResponse struct {
	Kind           string             `json:"kind"`
	Version        int                `json:"version"`
	RequestDigest  string             `json:"requestDigest"`
	Adapter        map[string]string  `json:"adapter"`
	Tool           map[string]string  `json:"tool"`
	Status         string             `json:"status"`
	ScopeKind      string             `json:"scopeKind,omitempty"`
	RequestedScope []string           `json:"requestedScope"`
	ObservedScope  []string           `json:"observedScope"`
	Findings       []Finding          `json:"findings"`
	Diagnostics    []GuardErrorRecord `json:"diagnostics"`
}
