package harness_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProductionBoundaryCLIEnvironmentAndRootCache(t *testing.T) {
	help := runHelp(t, "--help")
	assertExit(t, help, 0)
	for _, token := range []string{"doctor", "scan", "canary"} {
		if !bytes.Contains(help.Stdout, []byte(token)) {
			t.Fatalf("help omitted %q: %s", token, help.Stdout)
		}
	}

	unsupported := runHelp(t, "not-a-command")
	assertExit(t, unsupported, 2)
	if codes := errorCodes(t, decodeObject(t, unsupported.Stdout)); !containsString(codes, "unsupported-command") {
		t.Fatalf("unsupported command errors=%v", codes)
	}

	repository := newFixtureRepository(t, repositoryOptions{})
	doctor := repository.runGuard(t, "doctor", "--format", "json")
	assertExit(t, doctor, 2)
	if codes := errorCodes(t, decodeObject(t, doctor.Stdout)); !containsString(codes, "tool-root-missing") {
		t.Fatalf("unprivileged production root error=%v", codes)
	}
	assertNoPrivateEvidence(t, repository, doctor)
	doctorSummary := repository.runGuard(t, "doctor", "--format", "summary-json")
	assertExit(t, doctorSummary, 2)
	summary := decodeSummaryObject(t, doctorSummary.Stdout)
	if stringValue(t, summary, "kind") != "security-guard/summary" ||
		stringValue(t, summary, "command") != "doctor" ||
		stringValue(t, summary, "decision") != "error" ||
		fmt.Sprint(summary["exitCode"]) != "2" ||
		!containsString(summaryDiagnostics(t, summary), "tool-root-missing") {
		t.Fatalf("production summary boundary: %#v", summary)
	}
	assertNoPrivateEvidence(t, repository, doctorSummary)

	hiddenFlag := repository.runGuard(t, "doctor", "--tool-root", repository.ToolRoot, "--format", "json")
	assertExit(t, hiddenFlag, 2)
	if codes := errorCodes(t, decodeObject(t, hiddenFlag.Stdout)); !containsString(codes, "unsupported-option") {
		t.Fatalf("hidden tool-root flag was accepted: %v", codes)
	}

	for name, extra := range map[string]map[string]string{
		"forbidden-tool-root-environment": {
			"SECURITY_GUARD_TOOL_ROOT": repository.ToolRoot,
		},
		"forbidden-git-environment": {
			"GIT_CONFIG_GLOBAL": filepath.Join(repository.Root, "attacker.gitconfig"),
		},
	} {
		t.Run(name, func(t *testing.T) {
			result := repository.runGuardWithEnvironment(t, extra, "doctor", "--format", "json")
			assertExit(t, result, 2)
			if codes := errorCodes(t, decodeObject(t, result.Stdout)); !containsString(codes, "forbidden-runtime-environment") {
				t.Fatalf("forbidden environment errors=%v", codes)
			}
			assertNoPrivateEvidence(t, repository, result)
		})
	}
}

func TestProductionBoundaryRepositoryMatrix(t *testing.T) {
	for _, objectFormat := range []string{"sha1", "sha256"} {
		t.Run(objectFormat, func(t *testing.T) {
			if !supportsObjectFormat(objectFormat) {
				t.Skipf("installed Git does not support %s repositories", objectFormat)
			}
			repository := newFixtureRepository(t, repositoryOptions{
				ObjectFormat: objectFormat,
				WorkflowPath: ".github/workflows/product-a/deep/modified.yml",
			})
			renameSource := ".github/workflows/product-b/release/rename-source.yml"
			deletedWorkflow := ".github/workflows/product-c/retired/delete.yml"
			writeFile(t, filepath.Join(repository.Root, filepath.FromSlash(renameSource)), workflow("guard-fixture: clean"))
			writeFile(t, filepath.Join(repository.Root, filepath.FromSlash(deletedWorkflow)), workflow("guard-fixture: clean"))
			writeFile(t, filepath.Join(repository.Root, "src", "tracked-modified.txt"), "base\n")
			writeFile(t, filepath.Join(repository.Root, "src", "mode-change.txt"), "mode\n")
			git(t, repository.Root, "add", "--", ".")
			base := commit(t, repository.Root, "matrix base")

			git(t, repository.Root, "checkout", "-qb", "matrix-candidate")
			writeFile(
				t,
				filepath.Join(repository.Root, filepath.FromSlash(repository.WorkflowPath)),
				workflow("guard-fixture: known-bad"),
			)
			renameTarget := ".github/workflows/product-b/release/nested/rename-target.yml"
			if err := os.MkdirAll(filepath.Dir(filepath.Join(repository.Root, filepath.FromSlash(renameTarget))), 0o700); err != nil {
				t.Fatal(err)
			}
			git(t, repository.Root, "mv", "--", renameSource, renameTarget)
			if err := os.Remove(filepath.Join(repository.Root, filepath.FromSlash(deletedWorkflow))); err != nil {
				t.Fatal(err)
			}
			addedWorkflow := ".github/workflows/product-d/security/added.yml"
			writeFile(t, filepath.Join(repository.Root, filepath.FromSlash(addedWorkflow)), workflow("guard-fixture: clean"))
			writeFile(t, filepath.Join(repository.Root, "src", "tracked-modified.txt"), "candidate\n")
			if err := os.Chmod(filepath.Join(repository.Root, "src", "mode-change.txt"), 0o700); err != nil {
				t.Fatal(err)
			}
			git(t, repository.Root, "add", "-A")
			candidate := commit(t, repository.Root, "matrix candidate")
			git(t, repository.Root, "checkout", "-q", "--detach", base)

			full := repository.runGuard(t, "scan", "full", "--ref", candidate, "--format", "json")
			assertExit(t, full, 2)
			fullEvidence := decodeObject(t, full.Stdout)
			if !containsString(errorCodes(t, fullEvidence), "tool-root-missing") {
				t.Fatalf("full scan did not reach production tool boundary: %v", errorCodes(t, fullEvidence))
			}
			statuses, modes := manifestState(t, fullEvidence)
			for path, status := range map[string]string{
				repository.WorkflowPath:    "M",
				renameSource:               "D",
				renameTarget:               "A",
				deletedWorkflow:            "D",
				addedWorkflow:              "A",
				"src/tracked-modified.txt": "M",
				"src/mode-change.txt":      "M",
			} {
				if statuses[path] != status {
					t.Fatalf("full manifest %s=%q want=%q; all=%v", path, statuses[path], status, statuses)
				}
			}
			if modes["src/mode-change.txt"][0] == modes["src/mode-change.txt"][1] {
				t.Fatal("full manifest omitted mode transition")
			}
			identity := nestedObject(t, fullEvidence, "identity")
			if stringValue(t, nestedObject(t, identity, "repository"), "objectFormat") != objectFormat ||
				stringValue(t, nestedObject(t, identity, "runtime", "git"), "objectFormat") != objectFormat {
				t.Fatalf("object format evidence mismatch: %#v", identity)
			}
			assertNoPrivateEvidence(t, repository, full)

			linked := filepath.Join(filepath.Dir(repository.Root), "linked-production-boundary")
			git(t, repository.Root, "worktree", "add", "-q", "--detach", linked, base)
			linkedRepository := *repository
			linkedRepository.Root = linked
			linkedFull := linkedRepository.runGuard(t, "scan", "full", "--ref", candidate, "--format", "json")
			assertExit(t, linkedFull, 2)
			if !containsString(errorCodes(t, decodeObject(t, linkedFull.Stdout)), "tool-root-missing") {
				t.Fatal("linked worktree did not reach production tool boundary")
			}

			writeFile(t, filepath.Join(linked, "scratch", "dirty.txt"), "untracked\n")
			dirty := linkedRepository.runGuard(t, "scan", "full", "--ref", candidate, "--format", "json")
			assertExit(t, dirty, 2)
			if !containsString(errorCodes(t, decodeObject(t, dirty.Stdout)), "working-tree-not-clean") {
				t.Fatalf("dirty linked full errors=%v", errorCodes(t, decodeObject(t, dirty.Stdout)))
			}
			if err := os.RemoveAll(filepath.Join(linked, "scratch")); err != nil {
				t.Fatal(err)
			}

			fastPath := ".github/workflows/product-e/security/fast-added.yml"
			writeFile(t, filepath.Join(linked, filepath.FromSlash(fastPath)), workflow("guard-fixture: known-bad"))
			writeFile(t, filepath.Join(linked, "src", "tracked-modified.txt"), "fast staged\n")
			git(t, linked, "add", "--", fastPath, "src/tracked-modified.txt")
			writeFile(t, filepath.Join(linked, filepath.FromSlash(fastPath)), workflow("guard-fixture: clean"))
			writeFile(t, filepath.Join(linked, "scratch", "untracked.txt"), "untracked\n")
			fast := linkedRepository.runGuard(t, "scan", "fast", "--staged", "--format", "json")
			assertExit(t, fast, 2)
			fastEvidence := decodeObject(t, fast.Stdout)
			if !containsString(errorCodes(t, fastEvidence), "tool-root-missing") {
				t.Fatalf("fast scan did not reach production tool boundary: %v", errorCodes(t, fastEvidence))
			}
			fastStatuses, _ := manifestState(t, fastEvidence)
			if fastStatuses[fastPath] != "A" || fastStatuses["src/tracked-modified.txt"] != "M" {
				t.Fatalf("fast manifest=%v", fastStatuses)
			}
			exclusions := map[string]string{}
			for _, raw := range arrayValue(t, nestedObject(t, fastEvidence, "inputs"), "excludedScope") {
				entry := raw.(map[string]any)
				exclusions[stringValue(t, entry, "path")] = stringValue(t, entry, "reason")
			}
			if exclusions[fastPath] != "unstaged" || exclusions["scratch/untracked.txt"] != "untracked" {
				t.Fatalf("fast exclusions=%v", exclusions)
			}
			assertNoPrivateEvidence(t, repository, fast)
		})
	}
}

func TestProductionBoundaryMultipleIdentitiesAndReproducibleCommits(t *testing.T) {
	first := newFixtureRepository(t, repositoryOptions{IdentityOrdinal: 1})
	second := newFixtureRepository(t, repositoryOptions{IdentityOrdinal: 1})
	third := newFixtureRepository(t, repositoryOptions{IdentityOrdinal: 2})
	firstHead := git(t, first.Root, "rev-parse", "HEAD")
	secondHead := git(t, second.Root, "rev-parse", "HEAD")
	if firstHead != secondHead {
		t.Fatalf("fixed-date independently generated repositories differ: %s %s", firstHead, secondHead)
	}

	for _, repository := range []*fixtureRepository{first, third} {
		result := repository.runGuard(t, "scan", "full", "--ref", git(t, repository.Root, "rev-parse", "HEAD"), "--format", "json")
		assertExit(t, result, 2)
		evidence := decodeObject(t, result.Stdout)
		slug := stringValue(t, nestedObject(t, evidence, "identity", "repository"), "canonicalSlug")
		if slug != repository.RepositoryIdentity["canonicalSlug"] {
			t.Fatalf("repository identity mismatch: %s", slug)
		}
		assertNoPrivateEvidence(t, repository, result)
	}

	writeFile(t, filepath.Join(first.Root, "dirty.txt"), "dirty\n")
	writeFile(t, filepath.Join(second.Root, "dirty.txt"), "dirty\n")
	firstError := first.runGuard(t, "scan", "full", "--ref", firstHead, "--format", "json")
	secondError := second.runGuard(t, "scan", "full", "--ref", secondHead, "--format", "json")
	assertExit(t, firstError, 2)
	assertExit(t, secondError, 2)
	if !bytes.Equal(firstError.Stdout, secondError.Stdout) {
		t.Fatal("equivalent production pre-policy error evidence was not byte-deterministic")
	}
}

func TestProductionBoundaryErrorRendererParity(t *testing.T) {
	repository := newFixtureRepository(t, repositoryOptions{})
	head := git(t, repository.Root, "rev-parse", "HEAD")
	writeFile(t, filepath.Join(repository.Root, "dirty.txt"), "dirty\n")
	jsonResult := repository.runGuard(t, "scan", "full", "--ref", head, "--format", "json")
	humanResult := repository.runGuard(t, "scan", "full", "--ref", head, "--format", "human")
	sarifResult := repository.runGuard(t, "scan", "full", "--ref", head, "--format", "sarif")
	assertExit(t, jsonResult, 2)
	assertExit(t, humanResult, 2)
	assertExit(t, sarifResult, 2)
	jsonEvidence := decodeObject(t, jsonResult.Stdout)
	runDigest := stringValue(t, jsonEvidence, "runDigest")
	if !bytes.Contains(humanResult.Stdout, []byte("decision: error")) ||
		!bytes.Contains(humanResult.Stdout, []byte("authority: unavailable")) ||
		!bytes.Contains(humanResult.Stdout, []byte(runDigest)) {
		t.Fatalf("human error parity failed:\n%s", humanResult.Stdout)
	}
	sarif := decodeObject(t, sarifResult.Stdout)
	run := arrayValue(t, sarif, "runs")[0].(map[string]any)
	properties := nestedObject(t, run, "properties")
	if stringValue(t, properties, "decision") != "error" ||
		stringValue(t, properties, "authority") != "unavailable" ||
		stringValue(t, properties, "runDigest") != runDigest {
		t.Fatalf("SARIF error parity failed: %#v", properties)
	}
	for _, result := range []cliResult{jsonResult, humanResult, sarifResult} {
		assertNoPrivateEvidence(t, repository, result)
	}
}

func TestProductionBoundaryIncompleteHistory(t *testing.T) {
	repository := newFixtureRepository(t, repositoryOptions{})
	result := repository.runGuard(
		t,
		"scan", "full",
		"--ref", strings.Repeat("a", 40),
		"--format", "json",
	)
	assertExit(t, result, 2)
	if !containsString(errorCodes(t, decodeObject(t, result.Stdout)), "git-object-unavailable") {
		t.Fatalf("incomplete history errors=%v", errorCodes(t, decodeObject(t, result.Stdout)))
	}
	assertNoPrivateEvidence(t, repository, result)
	for _, ref := range []string{"HEAD", strings.Repeat("A", 40), strings.Repeat("a", 39)} {
		summaryResult := repository.runGuard(
			t,
			"scan", "full", "--ref", ref,
			"--format", "summary-json",
		)
		assertExit(t, summaryResult, 2)
		summary := decodeSummaryObject(t, summaryResult.Stdout)
		if !containsString(summaryDiagnostics(t, summary), "invalid-full-identity") ||
			fmt.Sprint(summary["exitCode"]) != "2" {
			t.Fatalf("injected ref %q summary=%#v", ref, summary)
		}
		assertNoPrivateEvidence(t, repository, summaryResult)
	}
}

func summaryDiagnostics(t *testing.T, summary map[string]any) []string {
	t.Helper()
	raw := arrayValue(t, summary, "diagnostics")
	output := make([]string, 0, len(raw))
	for _, value := range raw {
		code, ok := value.(string)
		if !ok {
			t.Fatalf("summary diagnostic is not a string: %#v", value)
		}
		output = append(output, code)
	}
	return output
}

func manifestState(t *testing.T, evidence map[string]any) (map[string]string, map[string][2]string) {
	t.Helper()
	statuses := map[string]string{}
	modes := map[string][2]string{}
	for _, raw := range arrayValue(t, nestedObject(t, evidence, "inputs"), "changeManifest") {
		entry := raw.(map[string]any)
		path := stringValue(t, entry, "path")
		statuses[path] = stringValue(t, entry, "status")
		modes[path] = [2]string{
			stringValue(t, entry, "oldMode"),
			stringValue(t, entry, "newMode"),
		}
	}
	return statuses, modes
}

type waiverWindow struct {
	IssuedAt  time.Time
	ExpiresAt time.Time
}

func activeWaiverWindow(reference time.Time) waiverWindow {
	reference = reference.UTC().Truncate(time.Second)
	return waiverWindow{
		IssuedAt:  reference.Add(-time.Hour),
		ExpiresAt: reference.Add(30 * 24 * time.Hour),
	}
}

func newWaiverRepository(t *testing.T, options repositoryOptions) *fixtureRepository {
	t.Helper()
	return newWaiverRepositoryWithWindow(t, options, activeWaiverWindow(time.Now()))
}

func newWaiverRepositoryWithWindow(
	t *testing.T,
	options repositoryOptions,
	window waiverWindow,
) *fixtureRepository {
	t.Helper()
	if options.WorkflowPath == "" {
		options.WorkflowPath = ".github/workflows/independent-team/security/reviewed.yml"
	}
	options.Marker = "guard-fixture: known-bad"
	repository := newEmptyRepository(t, options)
	targetOS := options.TargetOS
	if targetOS == "" {
		targetOS = "linux"
	}
	targetArch := options.TargetArch
	if targetArch == "" {
		targetArch = "arm64"
	}
	config, lock, definition := repository.policyDocuments(2000, targetOS, targetArch)
	platform := lock["tools"].([]any)[0].(map[string]any)["platforms"].([]any)[0].(map[string]any)
	platform["executableSha256"] = options.ToolDigest
	platform["artifactSha256"] = options.ToolDigest
	waiverPath := ".security-guard/waivers/reviewed-nested-workflow.json"
	controls := []any{
		"Candidate bytes remain unexecuted during advisory analysis.",
		"Independent review binds the exact trusted workflow bytes.",
	}
	route := map[string]any{
		"feature": map[string]any{"kind": "Normal"},
		"segments": []any{
			map[string]any{"kind": "key", "value": "on"},
			map[string]any{"kind": "index", "value": 0},
		},
	}
	routeDigest := canonicalDigest(t, route)
	fingerprint := canonicalDigest(t, map[string]any{
		"fingerprintVersion":      1,
		"adapterNamespace":        "zizmor",
		"adapterFingerprintMajor": 1,
		"ruleId":                  "dangerous-triggers",
		"category":                "workflow-analysis",
		"repositoryRelativePathOrArtifactIdentity": repository.WorkflowPath,
		"semanticIdentity": map[string]any{
			"kind":        "zizmor/source",
			"routeDigest": routeDigest,
		},
	})
	config["waiverFiles"] = []any{waiverPath}
	config["waiverPolicy"] = map[string]any{
		"maxValidityDays": 90,
		"authorizedApprovers": []any{map[string]any{
			"identity":  "independent-reviewer",
			"authority": "protected-independent-review",
		}},
		"highSeverityExceptions": []any{map[string]any{
			"id":                   "reviewed-trigger-policy",
			"adapterId":            "zizmor",
			"adapterVersion":       "1.32.0",
			"ruleId":               "dangerous-triggers",
			"category":             "workflow-analysis",
			"semanticSubject":      map[string]any{"kind": "zizmor/source", "digest": routeDigest},
			"ruleEvidenceKind":     "zizmor/dangerous-triggers/v1",
			"classification":       "non-exploitable",
			"compensatingControls": controls,
		}},
	}
	definitionData := encodedJSON(t, definition)
	policyDigest := canonicalDigest(t, map[string]any{
		"config":  config,
		"lock":    lock,
		"schemas": publicSchemaIDs(),
		"adapterDefinitions": []any{map[string]any{
			"path":   definitionPath,
			"sha256": bytesSHA256(definitionData),
		}},
	})
	workflowData := []byte(workflow("guard-fixture: known-bad"))
	policyID := "reviewed-trigger-policy"
	waiver := map[string]any{
		"kind":                  "security-guard/durable-waiver",
		"version":               1,
		"id":                    "reviewed-nested-workflow",
		"grantType":             "durable-trusted-base",
		"repository":            repository.RepositoryIdentity,
		"adapterId":             "zizmor",
		"adapterVersion":        "1.32.0",
		"ruleId":                "dangerous-triggers",
		"category":              "workflow-analysis",
		"fingerprint":           fingerprint,
		"semanticSubject":       map[string]any{"kind": "zizmor/source", "digest": routeDigest},
		"path":                  repository.WorkflowPath,
		"scope":                 []any{repository.WorkflowPath},
		"reviewedSubjectSha256": bytesSHA256(workflowData),
		"policyDigest":          policyDigest,
		"owner":                 "neutral-security-owners",
		"approver": map[string]any{
			"identity":  "independent-reviewer",
			"authority": "protected-independent-review",
		},
		"reason":               "The exact reviewed fixture is non-exploitable under the bound controls.",
		"compensatingControls": controls,
		"followUp":             "SEC-204",
		"issuedAt":             window.IssuedAt.UTC().Format(time.RFC3339),
		"expiresAt":            window.ExpiresAt.UTC().Format(time.RFC3339),
		"highSeverityPolicyId": policyID,
	}
	repository.Config = config
	repository.Lock = lock
	repository.Definition = definition
	repository.writePolicy(t)
	writeJSON(t, filepath.Join(repository.Root, filepath.FromSlash(waiverPath)), waiver)
	writeBytes(t, filepath.Join(repository.Root, filepath.FromSlash(repository.WorkflowPath)), workflowData)
	writeFile(t, filepath.Join(repository.Root, "README.md"), "waiver trust-boundary fixture\n")
	git(t, repository.Root, "add", "--", ".")
	commit(t, repository.Root, "trusted reviewed waiver base")
	return repository
}

func TestActiveWaiverWindowIsRelativeAndBounded(t *testing.T) {
	reference := time.Date(2031, 4, 5, 6, 7, 8, 987654321, time.FixedZone("offset", 3600))
	window := activeWaiverWindow(reference)
	expectedReference := reference.UTC().Truncate(time.Second)
	if !window.IssuedAt.Equal(expectedReference.Add(-time.Hour)) ||
		!window.ExpiresAt.Equal(expectedReference.Add(30*24*time.Hour)) ||
		window.ExpiresAt.Sub(window.IssuedAt) > 90*24*time.Hour {
		t.Fatalf("relative waiver window is invalid: %#v", window)
	}
}

func encodedJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(data, '\n')
}

func canonicalDigest(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return bytesSHA256(data)
}

func publicSchemaIDs() map[string]any {
	const base = "https://security-guard.dev/schemas/prototype/v0.1"
	return map[string]any{
		"adapterDefinition": base + "/adapter-definition.schema.json",
		"adapterResponse":   base + "/adapter-response.schema.json",
		"config":            base + "/config.schema.json",
		"error":             base + "/error.schema.json",
		"event":             base + "/event.schema.json",
		"finding":           base + "/finding.schema.json",
		"run":               base + "/run.schema.json",
		"sarifProfile":      base + "/sarif-2.1.0-profile.schema.json",
		"toolLock":          base + "/tool-lock.schema.json",
		"waiver":            base + "/waiver.schema.json",
	}
}
