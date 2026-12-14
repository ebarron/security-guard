package harness_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type adapterContract struct {
	Kind    string `json:"kind"`
	Version int    `json:"version"`
	Adapter struct {
		ID              string `json:"id"`
		Category        string `json:"category"`
		ProtocolVersion int    `json:"protocolVersion"`
	} `json:"adapter"`
	ToolFixture struct {
		SourcePackage   string   `json:"sourcePackage"`
		Version         string   `json:"version"`
		Network         string   `json:"network"`
		RuntimeDownload bool     `json:"runtimeDownload"`
		Argv            []string `json:"argv"`
	} `json:"toolFixture"`
	Repository struct {
		CanonicalSlug         string   `json:"canonicalSlug"`
		ConfigPath            string   `json:"configPath"`
		LockPath              string   `json:"lockPath"`
		AdapterDefinitionPath string   `json:"adapterDefinitionPath"`
		ObjectFormats         []string `json:"objectFormats"`
		LinkedWorktree        bool     `json:"linkedWorktree"`
		WorkflowPaths         []string `json:"workflowPaths"`
	} `json:"repository"`
	Scenarios []adapterScenario `json:"scenarios"`
}

type adapterScenario struct {
	ID                     string `json:"id"`
	Command                string `json:"command"`
	FixtureMarker          string `json:"fixtureMarker"`
	ExpectedExit           int    `json:"expectedExit"`
	ExpectedDecision       string `json:"expectedDecision"`
	ExpectedError          string `json:"expectedError"`
	ExpectedAdapterID      string `json:"expectedAdapterId"`
	ExpectedAdapterVersion string `json:"expectedAdapterVersion"`
}

type adapterScenarioResult struct {
	Command        string
	Marker         string
	Exit           int
	Decision       string
	Error          string
	AdapterID      string
	AdapterVersion string
	ObservedPaths  []string
}

type adapterContractExecutor func(*testing.T, adapterContract, []adapterScenario) []adapterScenarioResult

type adapterExecutorRegistration struct {
	MandatoryScenarios []adapterScenario
	Execute            adapterContractExecutor
}

var adapterExecutors = map[string]adapterExecutorRegistration{}

func registerAdapterExecutor(
	id string,
	mandatoryScenarios []adapterScenario,
	executor adapterContractExecutor,
) {
	if id == "" || len(mandatoryScenarios) == 0 || executor == nil {
		panic("duplicate or invalid adapter contract executor")
	}
	if _, exists := adapterExecutors[id]; exists {
		panic("duplicate or invalid adapter contract executor")
	}
	adapterExecutors[id] = adapterExecutorRegistration{
		MandatoryScenarios: append([]adapterScenario{}, mandatoryScenarios...),
		Execute:            executor,
	}
}

func TestAdapterCategoryContractsExecute(t *testing.T) {
	matches, err := filepath.Glob(filepath.Join("fixtures", "adapters", "*", "contract.json"))
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(matches)
	if len(matches) == 0 {
		t.Fatal("no adapter category contracts discovered")
	}
	categories := map[string]string{}
	seenZizmor := false
	for _, name := range matches {
		var contract adapterContract
		decodeStrictFile(t, name, &contract)
		validateAdapterContract(t, name, contract)
		if previous, exists := categories[contract.Adapter.Category]; exists {
			t.Fatalf("adapter category %q duplicated by %s and %s", contract.Adapter.Category, previous, name)
		}
		categories[contract.Adapter.Category] = name
		registration, exists := adapterExecutors[contract.Adapter.ID]
		if !exists {
			t.Fatalf("adapter %q has metadata but no executing scenario implementation", contract.Adapter.ID)
		}
		mandatory := mandatoryScenariosForAdapter(t, contract, registration)
		results := registration.Execute(t, contract, mandatory)
		assertContractResults(t, contract.Adapter.ID, mandatory, results)
		seenZizmor = seenZizmor || contract.Adapter.ID == "zizmor"
	}
	if !seenZizmor {
		t.Fatal("Zizmor category fixture was not executed")
	}
}

func validateAdapterContract(t *testing.T, name string, contract adapterContract) {
	t.Helper()
	if contract.Kind != "security-guard/harness-adapter-contract" ||
		contract.Version != 1 ||
		contract.Adapter.ID == "" ||
		contract.Adapter.Category == "" ||
		contract.Adapter.ProtocolVersion < 1 {
		t.Fatalf("%s has invalid adapter identity", name)
	}
	if contract.ToolFixture.SourcePackage == "" ||
		contract.ToolFixture.Version == "" ||
		contract.ToolFixture.Network != "deny" ||
		contract.ToolFixture.RuntimeDownload ||
		len(contract.ToolFixture.Argv) == 0 {
		t.Fatalf("%s permits an unpinned, online, or unspecified tool fixture", name)
	}
	if contract.Repository.CanonicalSlug == "example-org/fixed-repository" ||
		!strings.Contains(contract.Repository.CanonicalSlug, "/") ||
		contract.Repository.ConfigPath != ".security-guard/config.json" ||
		contract.Repository.LockPath == "" ||
		contract.Repository.AdapterDefinitionPath == "" ||
		!contract.Repository.LinkedWorktree {
		t.Fatalf("%s does not describe a neutral linked-worktree repository", name)
	}
	if !equalStringSets(contract.Repository.ObjectFormats, []string{"sha1", "sha256"}) {
		t.Fatalf("%s object formats=%v", name, contract.Repository.ObjectFormats)
	}
	if len(contract.Repository.WorkflowPaths) < 2 {
		t.Fatalf("%s lacks materially different workflow paths", name)
	}
	for _, path := range contract.Repository.WorkflowPaths {
		if !isHarnessWorkflowPath(path) ||
			strings.Count(strings.TrimPrefix(path, ".github/workflows/"), "/") < 2 ||
			strings.Contains(strings.ToLower(path), "fixed-repository") {
			t.Fatalf("%s contains a non-neutral workflow path %q", name, path)
		}
	}
	seen := map[string]bool{}
	for _, scenario := range contract.Scenarios {
		if scenario.ID == "" || seen[scenario.ID] ||
			scenario.Command == "" || scenario.FixtureMarker == "" ||
			scenario.ExpectedExit < 0 || scenario.ExpectedExit > 2 ||
			scenario.ExpectedDecision == "" ||
			scenario.ExpectedAdapterID != contract.Adapter.ID ||
			scenario.ExpectedAdapterVersion != contract.ToolFixture.Version {
			t.Fatalf("%s has invalid scenario %#v", name, scenario)
		}
		seen[scenario.ID] = true
	}
	if len(contract.Scenarios) == 0 {
		t.Fatalf("%s has no executable scenarios", name)
	}
}

func mandatoryScenariosForAdapter(
	t *testing.T,
	contract adapterContract,
	registration adapterExecutorRegistration,
) []adapterScenario {
	t.Helper()
	if err := validateMandatoryScenarioCoverage(contract, registration.MandatoryScenarios); err != nil {
		t.Fatalf("%s mandatory scenario coverage: %v", contract.Adapter.ID, err)
	}
	return append([]adapterScenario{}, registration.MandatoryScenarios...)
}

func validateMandatoryScenarioCoverage(contract adapterContract, mandatory []adapterScenario) error {
	if len(contract.Scenarios) != len(mandatory) {
		return fmt.Errorf("scenario count=%d want=%d", len(contract.Scenarios), len(mandatory))
	}
	contractByID := make(map[string]adapterScenario, len(contract.Scenarios))
	for _, scenario := range contract.Scenarios {
		if _, exists := contractByID[scenario.ID]; exists {
			return fmt.Errorf("duplicate contract scenario %q", scenario.ID)
		}
		contractByID[scenario.ID] = scenario
	}
	mandatoryIDs := make(map[string]bool, len(mandatory))
	for _, expected := range mandatory {
		if expected.ID == "" || mandatoryIDs[expected.ID] {
			return fmt.Errorf("invalid executor-owned scenario %q", expected.ID)
		}
		mandatoryIDs[expected.ID] = true
		actual, exists := contractByID[expected.ID]
		if !exists {
			return fmt.Errorf("missing executor-owned scenario %q", expected.ID)
		}
		if actual != expected {
			return fmt.Errorf("scenario %q capability mismatch", expected.ID)
		}
	}
	for id := range contractByID {
		if !mandatoryIDs[id] {
			return fmt.Errorf("unexpected contract-only scenario %q", id)
		}
	}
	return nil
}

func assertContractResults(
	t *testing.T,
	adapterID string,
	mandatory []adapterScenario,
	results []adapterScenarioResult,
) {
	t.Helper()
	if len(results) != len(mandatory) {
		t.Fatalf("%s executed %d scenarios, want %d", adapterID, len(results), len(mandatory))
	}
	for index, scenario := range mandatory {
		result := results[index]
		if result.Command != scenario.Command ||
			result.Marker != scenario.FixtureMarker ||
			result.Exit != scenario.ExpectedExit ||
			result.Decision != scenario.ExpectedDecision ||
			result.Error != scenario.ExpectedError ||
			result.AdapterID != scenario.ExpectedAdapterID ||
			result.AdapterVersion != scenario.ExpectedAdapterVersion {
			t.Fatalf("%s scenario %s mismatch: %#v", adapterID, scenario.ID, result)
		}
	}
}

func requireCompleteFixtureCoverage(expected, observed []string) error {
	expectedSet := map[string]bool{}
	for _, path := range expected {
		expectedSet[path] = true
	}
	for _, path := range observed {
		delete(expectedSet, path)
	}
	if len(expectedSet) != 0 {
		return errors.New("repository-assumption-detected")
	}
	return nil
}

func decodeStrictFile(t *testing.T, name string, destination any) {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		t.Fatalf("%s has trailing JSON: %v", name, err)
	}
}

func equalStringSets(left, right []string) bool {
	leftCopy := append([]string{}, left...)
	rightCopy := append([]string{}, right...)
	sort.Strings(leftCopy)
	sort.Strings(rightCopy)
	if len(leftCopy) != len(rightCopy) {
		return false
	}
	for index := range leftCopy {
		if leftCopy[index] != rightCopy[index] {
			return false
		}
	}
	return true
}

func isHarnessWorkflowPath(path string) bool {
	return strings.HasPrefix(path, ".github/workflows/") &&
		(strings.HasSuffix(path, ".yml") || strings.HasSuffix(path, ".yaml"))
}
