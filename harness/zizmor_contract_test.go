package harness_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

var zizmorMandatoryScenarios = []adapterScenario{
	{
		ID: "clean", Command: "scan-full", FixtureMarker: "guard-fixture: clean",
		ExpectedExit: 0, ExpectedDecision: "accepted",
		ExpectedAdapterID: "zizmor", ExpectedAdapterVersion: "1.32.0",
	},
	{
		ID: "known-bad", Command: "scan-full", FixtureMarker: "guard-fixture: known-bad",
		ExpectedExit: 1, ExpectedDecision: "rejected",
		ExpectedAdapterID: "zizmor", ExpectedAdapterVersion: "1.32.0",
	},
	{
		ID: "malformed-output", Command: "scan-full", FixtureMarker: "guard-fixture: malformed-output",
		ExpectedExit: 2, ExpectedDecision: "error", ExpectedError: "zizmor-malformed-output",
		ExpectedAdapterID: "zizmor", ExpectedAdapterVersion: "1.32.0",
	},
	{
		ID: "timeout", Command: "scan-full", FixtureMarker: "guard-fixture: timeout",
		ExpectedExit: 2, ExpectedDecision: "error", ExpectedError: "process-timeout",
		ExpectedAdapterID: "zizmor", ExpectedAdapterVersion: "1.32.0",
	},
	{
		ID: "secret-canary", Command: "scan-full",
		FixtureMarker: "guard-fixture: known-bad\nguard-fixture: secret-canary",
		ExpectedExit:  1, ExpectedDecision: "rejected",
		ExpectedAdapterID: "zizmor", ExpectedAdapterVersion: "1.32.0",
	},
}

func init() {
	registerAdapterExecutor("zizmor", zizmorMandatoryScenarios, executeZizmorContract)
}

type adapterNativeResult struct {
	exitCode int
	stdout   []byte
	stderr   []byte
	timedOut bool
	childPID int
}

func executeZizmorContract(
	t *testing.T,
	contract adapterContract,
	mandatory []adapterScenario,
) []adapterScenarioResult {
	t.Helper()
	if contract.ToolFixture.SourcePackage != "./harness/testbin/fakezizmor" ||
		contract.Adapter.Category != "workflow-analysis" {
		t.Fatal("Zizmor contract is not bound to its executing fixture")
	}
	version := runProcess(t, fakeZizmor, productionEnvironment(nil), "--version")
	if version.ExitCode != 0 || string(version.Stdout) != "zizmor 1.32.0\n" || len(version.Stderr) != 0 {
		t.Fatal("fake Zizmor identity probe failed")
	}
	versionFields := strings.Fields(string(version.Stdout))
	if len(versionFields) != 2 {
		t.Fatal("fake Zizmor identity probe was malformed")
	}
	results := make([]adapterScenarioResult, 0, len(mandatory))
	for index, scenario := range mandatory {
		if scenario.Command != "scan-full" {
			t.Fatalf("Zizmor scenario %s requested unsupported command %q", scenario.ID, scenario.Command)
		}
		root := t.TempDir()
		path := contract.Repository.WorkflowPaths[index%len(contract.Repository.WorkflowPaths)]
		subject := filepath.Join(root, filepath.FromSlash(path))
		writeFile(t, subject, workflow(scenario.FixtureMarker))
		observedMarker := fixtureMarkersFromSubject(t, subject)
		timeout := 2 * time.Second
		if scenario.ID == "timeout" {
			timeout = 50 * time.Millisecond
		}
		native := runAdapterProcess(t, fakeZizmor, contract.ToolFixture.Argv, subject, timeout)
		result := classifyZizmorNative(t, native)
		result.Command = "scan-full"
		result.Marker = observedMarker
		result.AdapterID = versionFields[0]
		result.AdapterVersion = versionFields[1]
		result.ObservedPaths = []string{path}
		if native.timedOut {
			assertTimeoutCleanup(t, subject, native.childPID)
		}
		if bytes.Contains([]byte(result.Error), []byte("SECRET_")) ||
			bytes.Contains([]byte(result.Decision), []byte("SUPER_SECRET")) {
			t.Fatal("adapter classification retained a secret canary")
		}
		results = append(results, result)
	}
	return results
}

func TestExecutorOwnedMandatoryScenariosRejectContractReduction(t *testing.T) {
	contract := loadZizmorContract(t)
	registration := adapterExecutors["zizmor"]
	if err := validateMandatoryScenarioCoverage(contract, registration.MandatoryScenarios); err != nil {
		t.Fatalf("baseline executor-owned coverage failed: %v", err)
	}
	required := []string{"known-bad", "malformed-output", "timeout", "secret-canary"}
	for _, id := range required {
		t.Run("delete-"+id, func(t *testing.T) {
			reduced := contract
			reduced.Scenarios = make([]adapterScenario, 0, len(contract.Scenarios)-1)
			for _, scenario := range contract.Scenarios {
				if scenario.ID != id {
					reduced.Scenarios = append(reduced.Scenarios, scenario)
				}
			}
			if err := validateMandatoryScenarioCoverage(
				reduced,
				registration.MandatoryScenarios,
			); err == nil {
				t.Fatalf("coherent deletion of %q escaped executor-owned coverage", id)
			}
		})
	}

	t.Run("weaken-blocking-capability", func(t *testing.T) {
		weakened := contract
		weakened.Scenarios = append([]adapterScenario{}, contract.Scenarios...)
		for index := range weakened.Scenarios {
			if weakened.Scenarios[index].ID == "known-bad" {
				weakened.Scenarios[index].ExpectedExit = 0
				weakened.Scenarios[index].ExpectedDecision = "accepted"
			}
		}
		if err := validateMandatoryScenarioCoverage(
			weakened,
			registration.MandatoryScenarios,
		); err == nil {
			t.Fatal("coherent blocking-capability reduction escaped executor-owned coverage")
		}
	})
}

func fixtureMarkersFromSubject(t *testing.T, subject string) string {
	t.Helper()
	data, err := os.ReadFile(subject)
	if err != nil {
		t.Fatal(err)
	}
	markers := []string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimPrefix(line, "# ")
		if strings.HasPrefix(line, "guard-fixture:") {
			markers = append(markers, line)
		}
	}
	return strings.Join(markers, "\n")
}

func runAdapterProcess(
	t *testing.T,
	binary string,
	argv []string,
	subject string,
	timeout time.Duration,
) adapterNativeResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	args := append(append([]string{}, argv...), subject)
	command := exec.Command(binary, args...)
	command.Env = []string{
		"HOME=" + suiteHome,
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
		"PATH=/usr/bin:/bin",
		"TMPDIR=" + filepath.Dir(subject),
		"TZ=UTC",
	}
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Start(); err != nil {
		t.Fatalf("start adapter fixture: %v", err)
	}
	wait := make(chan error, 1)
	go func() { wait <- command.Wait() }()
	result := adapterNativeResult{}
	select {
	case err := <-wait:
		result.exitCode = processExitCode(t, err)
	case <-ctx.Done():
		result.timedOut = true
		result.exitCode = 2
		// The parent can report the PID before the child starts. Do not
		// test cleanup until the child itself has recorded its liveness.
		result.childPID = observeTimeoutChild(subject, command.Process.Pid, time.Second)
		killErr := syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		<-wait
		if killErr != nil {
			t.Fatalf("kill timeout fixture process group: %v", killErr)
		}
	}
	result.stdout = stdout.Bytes()
	result.stderr = stderr.Bytes()
	return result
}

func observeTimeoutChild(subject string, group int, budget time.Duration) int {
	deadline := time.Now().Add(budget)
	for {
		pidData, pidErr := os.ReadFile(subject + ".child-pid")
		aliveData, aliveErr := os.ReadFile(subject + ".child-alive")
		if pidErr == nil && aliveErr == nil {
			pid, pidErr := strconv.Atoi(strings.TrimSpace(string(pidData)))
			fields := strings.Fields(string(aliveData))
			if pidErr == nil && pid > 0 && len(fields) == 2 &&
				fields[0] == strconv.Itoa(pid) && fields[1] == strconv.Itoa(group) {
				if actual, err := syscall.Getpgid(pid); err == nil && actual == group {
					return pid
				}
			}
		}
		if time.Now().After(deadline) {
			return 0
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func processExitCode(t *testing.T, err error) int {
	t.Helper()
	if err == nil {
		return 0
	}
	var exitError *exec.ExitError
	if !errors.As(err, &exitError) {
		t.Fatalf("adapter process: %v", err)
	}
	return exitError.ExitCode()
}

func classifyZizmorNative(t *testing.T, native adapterNativeResult) adapterScenarioResult {
	t.Helper()
	if native.timedOut {
		return adapterScenarioResult{Exit: 2, Decision: "error", Error: "process-timeout"}
	}
	var parsed []any
	if err := json.Unmarshal(native.stdout, &parsed); err != nil {
		return adapterScenarioResult{Exit: 2, Decision: "error", Error: "zizmor-malformed-output"}
	}
	switch {
	case native.exitCode == 0 && len(parsed) == 0:
		return adapterScenarioResult{Exit: 0, Decision: "accepted"}
	case native.exitCode == 14 && len(parsed) > 0:
		return adapterScenarioResult{Exit: 1, Decision: "rejected"}
	default:
		return adapterScenarioResult{Exit: 2, Decision: "error", Error: "zizmor-execution-failed"}
	}
}

func assertTimeoutCleanup(t *testing.T, subject string, childPID int) {
	t.Helper()
	if childPID <= 0 {
		t.Fatal("timeout fixture did not establish a live child in its process group")
	}
	for range 100 {
		err := syscall.Kill(childPID, 0)
		if errors.Is(err, syscall.ESRCH) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := syscall.Kill(childPID, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("timeout child %d remained alive", childPID)
	}
	for _, suffix := range []string{".child-pid", ".child-alive"} {
		if err := os.Remove(subject + suffix); err != nil {
			t.Fatal(err)
		}
	}
	if matches, err := filepath.Glob(subject + ".child-*"); err != nil || len(matches) != 0 {
		t.Fatalf("timeout fixture artifacts remained: %v %v", matches, err)
	}
}

func TestFakeZizmorRejectsArgvDrift(t *testing.T) {
	contract := loadZizmorContract(t)
	subject := filepath.Join(t.TempDir(), "subject.yml")
	writeFile(t, subject, workflow("guard-fixture: clean"))
	cases := [][]string{
		append([]string{}, contract.ToolFixture.Argv[1:]...),
		append(append([]string{}, contract.ToolFixture.Argv...), "--extra"),
	}
	for _, argv := range cases {
		result := runProcess(t, fakeZizmor, productionEnvironment(nil), append(argv, subject)...)
		if result.ExitCode != 64 ||
			string(result.Stderr) != "fakezizmor: incompatible invocation\n" ||
			len(result.Stdout) != 0 {
			t.Fatalf("argv drift was not rejected safely: %#v", result)
		}
	}
}

type negativeFixture struct {
	Kind                 string   `json:"kind"`
	Version              int      `json:"version"`
	ID                   string   `json:"id"`
	SentinelPath         string   `json:"sentinelPath"`
	RequiredNeutralPaths []string `json:"requiredNeutralPaths"`
	ExpectedError        string   `json:"expectedError"`
}

func TestLiveSelectorMutationDetectsFixedPathAssumption(t *testing.T) {
	var fixture negativeFixture
	decodeStrictFile(
		t,
		filepath.Join("fixtures", "negative", "fixed-path-assumption.json"),
		&fixture,
	)
	if fixture.Kind != "security-guard/harness-negative-fixture" ||
		fixture.Version != 1 ||
		fixture.SentinelPath != ".github/workflows/ci.yml" ||
		fixture.ExpectedError != "repository-assumption-detected" ||
		len(fixture.RequiredNeutralPaths) == 0 {
		t.Fatalf("invalid negative fixture: %#v", fixture)
	}
	repository := newFixtureRepository(t, repositoryOptions{
		WorkflowPath: fixture.RequiredNeutralPaths[0],
		Marker:       "guard-fixture: known-bad",
	})
	writeFile(
		t,
		filepath.Join(repository.Root, filepath.FromSlash(fixture.SentinelPath)),
		workflow("guard-fixture: known-bad"),
	)
	git(t, repository.Root, "add", "--", fixture.SentinelPath)
	commit(t, repository.Root, "add fixed-repository-assumption sentinel")
	contract := loadZizmorContract(t)

	all := discoverAndScanZizmor(t, repository, contract, isHarnessWorkflowPath)
	if err := requireCompleteFixtureCoverage(fixture.RequiredNeutralPaths, all.ObservedPaths); err != nil {
		t.Fatalf("neutral nested discovery failed: %v; observed=%v", err, all.ObservedPaths)
	}
	fixedOnly := discoverAndScanZizmor(t, repository, contract, func(path string) bool {
		return path == fixture.SentinelPath
	})
	err := requireCompleteFixtureCoverage(fixture.RequiredNeutralPaths, fixedOnly.ObservedPaths)
	if err == nil || err.Error() != fixture.ExpectedError {
		t.Fatalf("live fixed-repository-path mutation was not detected: %v; observed=%v", err, fixedOnly.ObservedPaths)
	}
	if !equalStringSets(fixedOnly.ObservedPaths, []string{fixture.SentinelPath}) {
		t.Fatalf("selector probe did not execute its sentinel: %v", fixedOnly.ObservedPaths)
	}
}

func discoverAndScanZizmor(
	t *testing.T,
	repository *fixtureRepository,
	contract adapterContract,
	selector func(string) bool,
) adapterScenarioResult {
	t.Helper()
	output := git(t, repository.Root, "ls-tree", "-r", "--name-only", "HEAD")
	paths := []string{}
	for _, path := range strings.Split(output, "\n") {
		if path != "" && isHarnessWorkflowPath(path) && selector(path) {
			paths = append(paths, path)
		}
	}
	sortStrings(paths)
	result := adapterScenarioResult{
		Command:        "scan-full",
		Decision:       "accepted",
		AdapterID:      contract.Adapter.ID,
		AdapterVersion: contract.ToolFixture.Version,
	}
	for _, path := range paths {
		subject := filepath.Join(repository.Root, filepath.FromSlash(path))
		native := runAdapterProcess(t, fakeZizmor, contract.ToolFixture.Argv, subject, time.Second)
		classified := classifyZizmorNative(t, native)
		if classified.Exit == 2 {
			t.Fatalf("discovered adapter scan failed for %s: %s", path, classified.Error)
		}
		result.ObservedPaths = append(result.ObservedPaths, path)
		if classified.Exit == 1 {
			result.Exit = 1
			result.Decision = "rejected"
		}
	}
	return result
}

func loadZizmorContract(t *testing.T) adapterContract {
	t.Helper()
	var contract adapterContract
	decodeStrictFile(
		t,
		filepath.Join("fixtures", "adapters", "zizmor", "contract.json"),
		&contract,
	)
	return contract
}

func sortStrings(values []string) {
	for index := 1; index < len(values); index++ {
		for cursor := index; cursor > 0 && values[cursor] < values[cursor-1]; cursor-- {
			values[cursor], values[cursor-1] = values[cursor-1], values[cursor]
		}
	}
}
