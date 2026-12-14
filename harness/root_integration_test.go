package harness_test

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRootProvisionedProductionIntegration(t *testing.T) {
	if os.Getenv(rootIntegrationEnv) != "1" {
		t.Skip("set SECURITY_GUARD_ROOT_INTEGRATION=1 for pinned offline root integration")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("opt-in root integration requires Docker")
	}
	if linuxProductionGuard == "" || linuxFakeZizmor == "" || linuxFakeDigest == "" {
		t.Fatal("Linux integration artifacts were not built")
	}
	rootGitDigest := verifyPinnedRootRuntime(t)

	contract := loadZizmorContract(t)
	registration, exists := adapterExecutors[contract.Adapter.ID]
	if !exists {
		t.Fatalf("adapter %q has no root integration executor", contract.Adapter.ID)
	}
	mandatory := mandatoryScenariosForAdapter(t, contract, registration)
	t.Run("contract-scenarios", func(t *testing.T) {
		for index, scenario := range mandatory {
			t.Run(scenario.ID, func(t *testing.T) {
				timeoutMS := 2000
				if scenario.ID == "timeout" {
					timeoutMS = 500
				}
				repository := newFixtureRepository(t, repositoryOptions{
					WorkflowPath:    contract.Repository.WorkflowPaths[index%len(contract.Repository.WorkflowPaths)],
					Marker:          scenario.FixtureMarker,
					TimeoutMS:       timeoutMS,
					IdentityOrdinal: index + 10,
					TargetOS:        "linux",
					TargetArch:      "arm64",
					ToolBinary:      linuxFakeZizmor,
					ToolDigest:      linuxFakeDigest,
				})
				head := git(t, repository.Root, "rev-parse", "HEAD")
				argv := []string{"scan", "full", "--ref", head, "--format", "json"}
				var result cliResult
				if scenario.ID == "timeout" {
					result = runObservedRootTimeout(t, repository, argv...)
				} else {
					result = runRootContainerGuard(t, repository, "ready", "0755", argv...)
				}
				assertExit(t, result, scenario.ExpectedExit)
				evidence := decodeObject(t, result.Stdout)
				decision := nestedObject(t, evidence, "decision")
				if stringValue(t, decision, "outcome") != scenario.ExpectedDecision {
					t.Fatalf("decision=%s want=%s", stringValue(t, decision, "outcome"), scenario.ExpectedDecision)
				}
				errors := errorCodes(t, evidence)
				actualError := ""
				if len(errors) != 0 {
					actualError = errors[0]
				}
				if actualError != scenario.ExpectedError {
					t.Fatalf("error=%s want=%s", actualError, scenario.ExpectedError)
				}
				adapter := arrayValue(t, evidence, "adapters")[0].(map[string]any)
				if stringValue(t, adapter, "id") != scenario.ExpectedAdapterID ||
					stringValue(t, adapter, "toolVersion") != scenario.ExpectedAdapterVersion {
					t.Fatalf("adapter identity mismatch: %#v", adapter)
				}
				assertNoPrivateEvidence(t, repository, result)
			})
		}
	})

	t.Run("tool-boundaries", func(t *testing.T) {
		repository := newFixtureRepository(t, repositoryOptions{
			TargetOS:   "linux",
			TargetArch: "arm64",
			ToolBinary: linuxFakeZizmor,
			ToolDigest: linuxFakeDigest,
		})
		for _, testCase := range []struct {
			name  string
			mode  string
			perms string
			code  string
		}{
			{"missing", "missing", "0755", "tool-missing"},
			{"wrong", "wrong", "0755", "tool-checksum-mismatch"},
			{"insecure-root", "ready", "0777", "tool-cache-insecure"},
		} {
			t.Run(testCase.name, func(t *testing.T) {
				result := runRootContainerGuard(
					t, repository, testCase.mode, testCase.perms,
					"doctor", "--format", "json",
				)
				assertExit(t, result, 2)
				if codes := errorCodes(t, decodeObject(t, result.Stdout)); !containsString(codes, testCase.code) {
					t.Fatalf("errors=%v want=%s", codes, testCase.code)
				}
				assertNoPrivateEvidence(t, repository, result)
			})
		}
	})

	t.Run("ci-remains-non-authoritative", func(t *testing.T) {
		repository := newFixtureRepository(t, repositoryOptions{
			TargetOS:        "linux",
			TargetArch:      "arm64",
			ToolBinary:      linuxFakeZizmor,
			ToolDigest:      linuxFakeDigest,
			IdentityOrdinal: 40,
		})
		base := git(t, repository.Root, "rev-parse", "HEAD")
		git(t, repository.Root, "checkout", "-qb", "ci-candidate")
		path := ".github/workflows/ci-neutral/deep/candidate.yml"
		writeFile(t, filepath.Join(repository.Root, filepath.FromSlash(path)), workflow("guard-fixture: clean"))
		git(t, repository.Root, "add", "--", path)
		candidate := commit(t, repository.Root, "ci candidate")
		git(t, repository.Root, "checkout", "-q", "--detach", base)
		eventPath := filepath.Join(t.TempDir(), "event.json")
		writeJSON(t, eventPath, map[string]any{
			"kind":       "security-guard/github-event",
			"version":    1,
			"repository": repository.RepositoryIdentity,
			"base":       base,
			"candidate":  candidate,
		})
		if err := os.Chmod(eventPath, 0o600); err != nil {
			t.Fatal(err)
		}
		result := runRootContainerGuard(
			t, repository, "ready", "0755",
			"scan", "ci",
			"--base", base,
			"--candidate", candidate,
			"--event", eventPath,
			"--git", "/usr/bin/git",
			"--git-sha256", rootGitDigest,
			"--format", "json",
		)
		assertExit(t, result, 2)
		evidence := decodeObject(t, result.Stdout)
		decision := nestedObject(t, evidence, "decision")
		if stringValue(t, decision, "authority") != "unavailable" ||
			stringValue(t, decision, "outcome") != "error" ||
			!containsString(errorCodes(t, evidence), "authoritative-prerequisites-unavailable") {
			t.Fatalf("CI authority was overstated: %#v", decision)
		}
		assertNoPrivateEvidence(t, repository, result)
	})

	t.Run("renderer-parity", func(t *testing.T) {
		blocking := newFixtureRepository(t, repositoryOptions{
			Marker:     "guard-fixture: known-bad",
			TargetOS:   "linux",
			TargetArch: "arm64",
			ToolBinary: linuxFakeZizmor,
			ToolDigest: linuxFakeDigest,
		})
		assertRootRendererParity(t, blocking, "rejected", 1)

		waived := newWaiverRepository(t, repositoryOptions{
			TargetOS:   "linux",
			TargetArch: "arm64",
			ToolBinary: linuxFakeZizmor,
			ToolDigest: linuxFakeDigest,
		})
		assertRootRendererParity(t, waived, "accepted-with-waivers", 0)

		failed := newFixtureRepository(t, repositoryOptions{
			Marker:     "guard-fixture: malformed-output",
			TargetOS:   "linux",
			TargetArch: "arm64",
			ToolBinary: linuxFakeZizmor,
			ToolDigest: linuxFakeDigest,
		})
		assertRootRendererParity(t, failed, "error", 2)
	})

	t.Run("waiver-time-boundaries", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		for _, testCase := range []struct {
			name   string
			window waiverWindow
		}{
			{
				name: "expired",
				window: waiverWindow{
					IssuedAt:  now.Add(-48 * time.Hour),
					ExpiresAt: now.Add(-24 * time.Hour),
				},
			},
			{
				name: "not-yet-valid",
				window: waiverWindow{
					IssuedAt:  now.Add(24 * time.Hour),
					ExpiresAt: now.Add(48 * time.Hour),
				},
			},
		} {
			t.Run(testCase.name, func(t *testing.T) {
				repository := newWaiverRepositoryWithWindow(
					t,
					repositoryOptions{
						TargetOS:   "linux",
						TargetArch: "arm64",
						ToolBinary: linuxFakeZizmor,
						ToolDigest: linuxFakeDigest,
					},
					testCase.window,
				)
				head := git(t, repository.Root, "rev-parse", "HEAD")
				result := runRootContainerGuard(
					t,
					repository,
					"ready",
					"0755",
					"scan", "full", "--ref", head, "--format", "json",
				)
				assertExit(t, result, 1)
				evidence := decodeObject(t, result.Stdout)
				decision := nestedObject(t, evidence, "decision")
				counts := nestedObject(t, decision, "counts")
				if stringValue(t, decision, "outcome") != "rejected" ||
					fmt.Sprint(counts["blocking"]) != "1" ||
					fmt.Sprint(counts["waived"]) != "0" ||
					len(arrayValue(t, nestedObject(t, evidence, "comparison"), "waivers")) != 0 {
					t.Fatalf("%s waiver unexpectedly applied: %#v", testCase.name, decision)
				}
				assertNoPrivateEvidence(t, repository, result)
			})
		}
	})

	command := exec.Command(
		"docker", "ps", "-aq",
		"--filter", "label=security-guard.harness=root-integration",
	)
	command.Env = dockerClientEnvironment()
	if output, err := command.Output(); err != nil || len(bytes.TrimSpace(output)) != 0 {
		t.Fatalf("root integration left a container: %v %s", err, output)
	}
}

func assertRootRendererParity(t *testing.T, repository *fixtureRepository, outcome string, exit int) {
	t.Helper()
	head := git(t, repository.Root, "rev-parse", "HEAD")
	jsonResult := runRootContainerGuard(
		t, repository, "ready", "0755",
		"scan", "full", "--ref", head, "--format", "json",
	)
	humanResult := runRootContainerGuard(
		t, repository, "ready", "0755",
		"scan", "full", "--ref", head, "--format", "human",
	)
	sarifResult := runRootContainerGuard(
		t, repository, "ready", "0755",
		"scan", "full", "--ref", head, "--format", "sarif",
	)
	summaryResult := runRootContainerGuard(
		t, repository, "ready", "0755",
		"scan", "full", "--ref", head, "--format", "summary-json",
	)
	assertExit(t, jsonResult, exit)
	assertExit(t, humanResult, exit)
	assertExit(t, sarifResult, exit)
	assertExit(t, summaryResult, exit)
	jsonEvidence := decodeObject(t, jsonResult.Stdout)
	decision := nestedObject(t, jsonEvidence, "decision")
	counts := nestedObject(t, decision, "counts")
	if stringValue(t, decision, "outcome") != outcome ||
		!bytes.Contains(humanResult.Stdout, []byte("decision: "+outcome)) ||
		!bytes.Contains(humanResult.Stdout, []byte("authority: "+stringValue(t, decision, "authority"))) ||
		!bytes.Contains(humanResult.Stdout, []byte(fmt.Sprintf(
			"counts: findings=%v blocking=%v waived=%v legacy=%v errors=%v",
			counts["findings"], counts["blocking"], counts["waived"],
			counts["legacy"], counts["errors"],
		))) {
		t.Fatalf("human renderer parity failed for %s:\n%s", outcome, humanResult.Stdout)
	}
	jsonControls := arrayValue(t, jsonEvidence, "externalControls")
	for _, raw := range jsonControls {
		control := raw.(map[string]any)
		rendered := "external-control: " + stringValue(t, control, "id") +
			"=" + stringValue(t, control, "status")
		if !bytes.Contains(humanResult.Stdout, []byte(rendered)) {
			t.Fatalf("human renderer omitted %q for %s", rendered, outcome)
		}
	}
	for _, raw := range arrayValue(t, jsonEvidence, "findings") {
		finding := raw.(map[string]any)
		if !bytes.Contains(humanResult.Stdout, []byte(stringValue(t, finding, "fingerprint"))) {
			t.Fatalf("human renderer omitted finding fingerprint for %s", outcome)
		}
	}
	for _, code := range errorCodes(t, jsonEvidence) {
		if !bytes.Contains(humanResult.Stdout, []byte(code)) {
			t.Fatalf("human renderer omitted error code %s", code)
		}
	}
	sarif := decodeObject(t, sarifResult.Stdout)
	run := arrayValue(t, sarif, "runs")[0].(map[string]any)
	properties := nestedObject(t, run, "properties")
	if stringValue(t, properties, "decision") != outcome ||
		stringValue(t, properties, "authority") != stringValue(t, decision, "authority") {
		t.Fatalf("SARIF renderer parity failed for %s: %#v", outcome, properties)
	}
	if !reflect.DeepEqual(nestedObject(t, properties, "counts"), counts) ||
		!reflect.DeepEqual(arrayValue(t, properties, "externalControls"), jsonControls) {
		t.Fatalf("SARIF counts or external controls diverged for %s", outcome)
	}
	jsonFindings := arrayValue(t, jsonEvidence, "findings")
	sarifResults := arrayValue(t, run, "results")
	if len(jsonFindings) != len(sarifResults) {
		t.Fatalf("SARIF finding count mismatch for %s", outcome)
	}
	for index, raw := range jsonFindings {
		fingerprint := stringValue(t, raw.(map[string]any), "fingerprint")
		sarifFingerprint := stringValue(
			t,
			nestedObject(t, sarifResults[index].(map[string]any), "partialFingerprints"),
			"securityGuardFingerprint",
		)
		if fingerprint != sarifFingerprint {
			t.Fatalf("SARIF fingerprint mismatch for %s", outcome)
		}
	}
	if outcome == "accepted-with-waivers" {
		assertWaiverRendererParity(
			t,
			jsonEvidence,
			humanResult.Stdout,
			run,
			sarifResults,
		)
	}
	summary := decodeSummaryObject(t, summaryResult.Stdout)
	subject := nestedObject(t, summary, "subject")
	if stringValue(t, summary, "command") != "scan-full" ||
		stringValue(t, summary, "decision") != outcome ||
		fmt.Sprint(summary["exitCode"]) != strconv.Itoa(exit) ||
		len(stringValue(t, summary, "runDigest")) != 64 ||
		len(stringValue(t, summary, "evidenceDigest")) != 64 ||
		stringValue(t, subject, "resolvedRef") != head ||
		!reflect.DeepEqual(nestedObject(t, summary, "counts"), counts) ||
		!reflect.DeepEqual(
			arrayValue(t, summary, "externalControls"),
			jsonControls,
		) {
		t.Fatalf("summary renderer parity failed for %s: %#v", outcome, summary)
	}
	for _, result := range []cliResult{jsonResult, humanResult, sarifResult, summaryResult} {
		assertNoPrivateEvidence(t, repository, result)
	}
}

func assertWaiverRendererParity(
	t *testing.T,
	jsonEvidence map[string]any,
	human []byte,
	sarifRun map[string]any,
	sarifResults []any,
) {
	t.Helper()
	const waiverID = "reviewed-nested-workflow"
	findings := arrayValue(t, jsonEvidence, "findings")
	if len(findings) != 1 || len(sarifResults) != 1 {
		t.Fatalf("waiver renderer finding counts=%d/%d", len(findings), len(sarifResults))
	}
	finding := findings[0].(map[string]any)
	findingWaiver := nestedObject(t, finding, "waiver")
	if stringValue(t, finding, "disposition") != "waived" ||
		stringValue(t, findingWaiver, "id") != waiverID {
		t.Fatalf("JSON waiver disposition mismatch: %#v", finding)
	}
	comparison := nestedObject(t, jsonEvidence, "comparison")
	waivers := arrayValue(t, comparison, "waivers")
	if len(waivers) != 1 ||
		!reflect.DeepEqual(waivers[0].(map[string]any), findingWaiver) {
		t.Fatalf("JSON waiver references mismatch: %#v", waivers)
	}
	counts := nestedObject(t, nestedObject(t, jsonEvidence, "decision"), "counts")
	if fmt.Sprint(counts["findings"]) != "1" ||
		fmt.Sprint(counts["blocking"]) != "0" ||
		fmt.Sprint(counts["waived"]) != "1" ||
		fmt.Sprint(counts["errors"]) != "0" {
		t.Fatalf("JSON waiver counts mismatch: %#v", counts)
	}
	if !bytes.Contains(human, []byte(" waived ")) ||
		!bytes.Contains(human, []byte("waiver: "+waiverID+" ")) {
		t.Fatalf("human waiver metadata missing:\n%s", human)
	}

	sarifResult := sarifResults[0].(map[string]any)
	if stringValue(t, nestedObject(t, sarifResult, "properties"), "disposition") != "waived" {
		t.Fatalf("SARIF waiver disposition mismatch: %#v", sarifResult)
	}
	suppressions := arrayValue(t, sarifResult, "suppressions")
	if len(suppressions) != 1 {
		t.Fatalf("SARIF waiver suppressions=%#v", suppressions)
	}
	suppression := suppressions[0].(map[string]any)
	if stringValue(t, suppression, "kind") != "external" ||
		stringValue(t, suppression, "status") != "accepted" {
		t.Fatalf("SARIF waiver suppression mismatch: %#v", suppression)
	}
	suppressionProperties := nestedObject(t, suppression, "properties")
	if stringValue(t, suppressionProperties, "waiverId") != waiverID ||
		stringValue(t, suppressionProperties, "expiresAt") !=
			stringValue(t, findingWaiver, "expiresAt") ||
		stringValue(t, suppressionProperties, "owner") !=
			stringValue(t, findingWaiver, "owner") {
		t.Fatalf("SARIF waiver suppression metadata mismatch: %#v", suppressionProperties)
	}
	waiverIDs := arrayValue(t, nestedObject(t, sarifRun, "properties"), "waiverIds")
	if len(waiverIDs) != 1 || waiverIDs[0] != waiverID {
		t.Fatalf("SARIF waiver IDs mismatch: %#v", waiverIDs)
	}
}

func runObservedRootTimeout(
	t *testing.T,
	repository *fixtureRepository,
	argv ...string,
) cliResult {
	t.Helper()
	privateTemp := t.TempDir()
	observation := filepath.Join(privateTemp, "security-guard-timeout-observation")
	if err := os.MkdirAll(observation, 0o700); err != nil {
		t.Fatal(err)
	}
	toolPath := "/opt/security-guard/tools/" + repository.ToolRelativePath
	script := `
set -eu
tool_path="$1"
shift
observation=/tmp/security-guard-timeout-observation
mkdir -p "$(dirname "$tool_path")"
cp /fixture/fake-zizmor "$tool_path"
chmod 0555 "$tool_path"
set +e
/fixture/security-guard "$@" >"$observation/guard.stdout" 2>"$observation/guard.stderr" &
guard_pid=$!
set -e
attempt=0
while kill -0 "$guard_pid" 2>/dev/null && [ "$attempt" -lt 3000 ]; do
  if [ -s "$observation/child.pid" ] && [ -s "$observation/child.alive" ]; then
    child_pid="$(cat "$observation/child.pid")"
    set -- $(cat "$observation/child.alive")
    if [ "$child_pid" = "$1" ] && kill -0 "$child_pid" 2>/dev/null; then
      printf '%s %s\n' "$child_pid" "$2" >"$observation/alive-during-guard"
      break
    fi
  fi
  attempt=$((attempt + 1))
  sleep 0.01
done
set +e
wait "$guard_pid"
guard_exit=$?
set -e
printf '%s\n' "$guard_exit" >"$observation/guard.exit"
printf 'done\n' >"$observation/guard.done"
sleep 30
`
	containerArgv := []string{
		"run",
		"-d",
		"--pull=never",
		"--network=none",
		"--read-only",
		"--init",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges=true",
		"--pids-limit=128",
		"--memory=512m",
		"--cpus=1",
		"--label=security-guard.harness=root-integration",
		"--entrypoint=/bin/sh",
		"--tmpfs=/opt/security-guard/tools:rw,exec,nosuid,nodev,size=16m,mode=0755",
		"--mount=type=bind,src=" + privateTemp + ",dst=/tmp",
		"--mount=type=bind,src=" + repository.Root + ",dst=/fixture/repository,readonly",
		"--mount=type=bind,src=" + linuxProductionGuard + ",dst=/fixture/security-guard,readonly",
		"--mount=type=bind,src=" + linuxFakeZizmor + ",dst=/fixture/fake-zizmor,readonly",
		pinnedRootImage,
		"-ceu",
		script,
		"security-guard-timeout-observer",
		toolPath,
	}
	containerArgv = append(containerArgv, containerRepositoryArgs(argv)...)
	command := exec.Command("docker", containerArgv...)
	command.Env = dockerClientEnvironment()
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("start observed timeout container: %v\n%s", err, output)
	}
	containerID := strings.TrimSpace(string(output))
	removed := false
	t.Cleanup(func() {
		if !removed {
			removeRootContainer(containerID)
		}
	})

	waitForPath(t, filepath.Join(observation, "guard.done"), 10*time.Second)
	exitText := strings.TrimSpace(readRequiredFile(t, filepath.Join(observation, "guard.exit")))
	exitCode, err := strconv.Atoi(exitText)
	if err != nil {
		t.Fatalf("invalid observed guard exit %q: %v", exitText, err)
	}
	pidFields := strings.Fields(readRequiredFile(t, filepath.Join(observation, "child.pid")))
	aliveFields := strings.Fields(readRequiredFile(t, filepath.Join(observation, "child.alive")))
	observedFields := strings.Fields(readRequiredFile(t, filepath.Join(observation, "alive-during-guard")))
	if len(pidFields) != 1 || len(aliveFields) != 2 || len(observedFields) != 2 ||
		pidFields[0] != aliveFields[0] ||
		!reflect.DeepEqual(aliveFields, observedFields) {
		t.Fatalf(
			"timeout child was not observably alive during guard execution: pid=%v alive=%v observed=%v",
			pidFields,
			aliveFields,
			observedFields,
		)
	}
	assertContainerProcessGroupGone(t, containerID, aliveFields[0], aliveFields[1])
	assertExactRecursiveFiles(t, privateTemp, []string{
		"security-guard-timeout-observation/",
		"security-guard-timeout-observation/alive-during-guard",
		"security-guard-timeout-observation/child.alive",
		"security-guard-timeout-observation/child.pid",
		"security-guard-timeout-observation/guard.done",
		"security-guard-timeout-observation/guard.exit",
		"security-guard-timeout-observation/guard.stderr",
		"security-guard-timeout-observation/guard.stdout",
	})
	assertNoRecursiveTimeoutArtifacts(t, repository.Root)
	result := cliResult{
		ExitCode: exitCode,
		Stdout:   []byte(readRequiredFile(t, filepath.Join(observation, "guard.stdout"))),
		Stderr:   []byte(readRequiredFile(t, filepath.Join(observation, "guard.stderr"))),
	}
	removeRootContainer(containerID)
	removed = true
	return result
}

func waitForPath(t *testing.T, name string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if _, err := os.Stat(name); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", filepath.Base(name))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func readRequiredFile(t *testing.T, name string) string {
	t.Helper()
	value, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(value)
}

func assertContainerProcessGroupGone(
	t *testing.T,
	containerID string,
	childPID string,
	groupID string,
) {
	t.Helper()
	command := exec.Command("docker", "exec", containerID, "/bin/ps", "-o", "pid,pgid,stat,comm")
	command.Env = dockerClientEnvironment()
	output, err := command.Output()
	if err != nil {
		t.Fatalf("inspect timeout process group: %v", err)
	}
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] == "PID" {
			continue
		}
		if fields[0] == childPID || fields[1] == groupID {
			t.Fatalf(
				"production guard left timeout child/process-group alive: pid=%s pgid=%s processes=%s",
				childPID,
				groupID,
				output,
			)
		}
	}
}

func assertExactRecursiveFiles(t *testing.T, root string, expected []string) {
	t.Helper()
	observed := []string{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == root {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		if entry.IsDir() {
			relative += "/"
		}
		observed = append(observed, relative)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sortStrings(observed)
	expected = append([]string{}, expected...)
	sortStrings(expected)
	if !reflect.DeepEqual(observed, expected) {
		t.Fatalf("recursive timeout artifacts=%v want=%v", observed, expected)
	}
}

func assertNoRecursiveTimeoutArtifacts(t *testing.T, root string) {
	t.Helper()
	if err := findRecursiveTimeoutArtifact(root); err != nil {
		t.Fatal(err)
	}
}

func findRecursiveTimeoutArtifact(root string) error {
	return filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		name := entry.Name()
		if strings.Contains(name, "child.pid") ||
			strings.Contains(name, "child-pid") ||
			strings.Contains(name, "child.alive") ||
			strings.Contains(name, "timeout-observation") {
			return fmt.Errorf("timeout artifact escaped to %s", path)
		}
		return nil
	})
}

func TestRecursiveTimeoutArtifactInspectionRejectsNestedMarker(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "one", "two", "three", "child.pid")
	writeFile(t, nested, "123\n")
	if err := findRecursiveTimeoutArtifact(root); err == nil {
		t.Fatal("recursive timeout inspection missed a deeply nested child marker")
	}
}

func removeRootContainer(containerID string) {
	command := exec.Command("docker", "rm", "-f", containerID)
	command.Env = dockerClientEnvironment()
	_ = command.Run()
}

func runRootContainerGuard(
	t *testing.T,
	repository *fixtureRepository,
	toolMode string,
	rootMode string,
	argv ...string,
) cliResult {
	t.Helper()
	toolPath := "/opt/security-guard/tools/" + repository.ToolRelativePath
	script := `
set -eu
tool_path="$1"
tool_mode="$2"
shift 2
mkdir -p "$(dirname "$tool_path")"
case "$tool_mode" in
  ready) cp /fixture/fake-zizmor "$tool_path" ;;
  wrong) cp /fixture/security-guard "$tool_path" ;;
  missing) ;;
  *) exit 97 ;;
esac
if [ -e "$tool_path" ]; then chmod 0555 "$tool_path"; fi
exec /fixture/security-guard "$@"
`
	containerArgv := []string{
		"run",
		"--rm",
		"--pull=never",
		"--network=none",
		"--read-only",
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges=true",
		"--pids-limit=128",
		"--memory=512m",
		"--cpus=1",
		"--label=security-guard.harness=root-integration",
		"--entrypoint=/bin/sh",
		"--tmpfs=/tmp:rw,exec,nosuid,nodev,size=64m,mode=1777",
		"--tmpfs=/opt/security-guard/tools:rw,exec,nosuid,nodev,size=16m,mode=" + rootMode,
		"--mount=type=bind,src=" + repository.Root + ",dst=/fixture/repository,readonly",
		"--mount=type=bind,src=" + linuxProductionGuard + ",dst=/fixture/security-guard,readonly",
		"--mount=type=bind,src=" + linuxFakeZizmor + ",dst=/fixture/fake-zizmor,readonly",
	}
	guardArgv := containerRepositoryArgs(argv)
	for index := range guardArgv {
		if guardArgv[index] == "--event" && index+1 < len(guardArgv) {
			eventPath := guardArgv[index+1]
			containerArgv = append(
				containerArgv,
				"--mount=type=bind,src="+eventPath+",dst=/fixture/event.json,readonly",
			)
			guardArgv[index+1] = "/fixture/event.json"
		}
	}
	containerArgv = append(containerArgv,
		pinnedRootImage,
		"-ceu",
		script,
		"security-guard-root-integration",
		toolPath,
		toolMode,
	)
	containerArgv = append(containerArgv, guardArgv...)
	command := exec.Command("docker", containerArgv...)
	command.Env = dockerClientEnvironment()
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	exitCode := 0
	if err != nil {
		var exitError *exec.ExitError
		if !errors.As(err, &exitError) {
			t.Fatalf("run root integration: %v", err)
		}
		exitCode = exitError.ExitCode()
	}
	return cliResult{ExitCode: exitCode, Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
}

func verifyPinnedRootRuntime(t *testing.T) string {
	t.Helper()
	inspect := exec.Command(
		"docker",
		"image",
		"inspect",
		"--format",
		"{{.Id}}\n{{.Architecture}}\n{{.Os}}",
		pinnedRootImage,
	)
	inspect.Env = dockerClientEnvironment()
	inspectOutput, err := inspect.Output()
	if err != nil {
		t.Fatalf("pinned image is not available offline: %v", err)
	}
	inspectFields := strings.Fields(string(inspectOutput))
	if len(inspectFields) != 3 {
		t.Fatalf("invalid pinned image inspection: %q", inspectOutput)
	}
	command := exec.Command(
		"docker", "run", "--rm", "--pull=never", "--network=none",
		"--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges=true",
		"--entrypoint=/bin/sh",
		pinnedRootImage,
		"-ceu",
		"git --version; sha256sum /usr/bin/git",
	)
	command.Env = dockerClientEnvironment()
	output, err := command.Output()
	if err != nil {
		t.Fatalf("verify pinned container Git: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(output)), "\n")
	if len(lines) != 2 {
		t.Fatalf("invalid pinned Git evidence: %q", output)
	}
	digestFields := strings.Fields(lines[1])
	if len(digestFields) != 2 {
		t.Fatalf("invalid pinned Git digest: %q", output)
	}
	if err := validateRootRuntimePin(
		inspectFields[0],
		inspectFields[1],
		inspectFields[2],
		lines[0],
		digestFields[0],
	); err != nil {
		t.Fatal(err)
	}
	return pinnedRootGitHash
}

func validateRootRuntimePin(imageID, architecture, operatingSystem, gitVersion, gitHash string) error {
	if imageID != pinnedRootImage {
		return fmt.Errorf("root image ID %q does not match audited pin", imageID)
	}
	if architecture != pinnedRootArch || operatingSystem != "linux" {
		return fmt.Errorf("root image platform %s/%s does not match audited pin", operatingSystem, architecture)
	}
	if gitVersion != pinnedRootGit {
		return fmt.Errorf("root Git version %q does not match audited pin", gitVersion)
	}
	if gitHash != pinnedRootGitHash {
		return fmt.Errorf("root Git executable %q does not match audited pin", gitHash)
	}
	return nil
}

func TestRootRuntimePinRejectsAuditDrift(t *testing.T) {
	valid := []string{
		pinnedRootImage,
		pinnedRootArch,
		"linux",
		pinnedRootGit,
		pinnedRootGitHash,
	}
	if err := validateRootRuntimePin(valid[0], valid[1], valid[2], valid[3], valid[4]); err != nil {
		t.Fatalf("valid root runtime pin failed: %v", err)
	}
	for index, replacement := range []string{
		"sha256:" + strings.Repeat("0", 64),
		"amd64",
		"darwin",
		"git version 2.39.5",
		strings.Repeat("0", 64),
	} {
		t.Run(strconv.Itoa(index), func(t *testing.T) {
			mutated := append([]string{}, valid...)
			mutated[index] = replacement
			if err := validateRootRuntimePin(
				mutated[0],
				mutated[1],
				mutated[2],
				mutated[3],
				mutated[4],
			); err == nil {
				t.Fatalf("root runtime drift at field %d was accepted", index)
			}
		})
	}
}

func containerRepositoryArgs(argv []string) []string {
	output := append([]string{}, argv...)
	for index := range output {
		if output[index] == "--root" && index+1 < len(output) {
			output[index+1] = "/fixture/repository"
		}
	}
	hasRoot := false
	for _, argument := range output {
		hasRoot = hasRoot || argument == "--root"
	}
	if !hasRoot {
		output = append(output, "--root", "/fixture/repository")
	}
	return output
}

func dockerClientEnvironment() []string {
	output := []string{}
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		switch name {
		case "DOCKER_HOST", "DOCKER_CONTEXT", "HOME", "PATH":
			output = append(output, entry)
		}
	}
	return output
}
