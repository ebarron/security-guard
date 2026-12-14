package guard

import (
	"bytes"
	"compress/zlib"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestGitExecutableLocalConfigCannotRunSubprocesses(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	marker := filepath.Join(t.TempDir(), "executed")
	command := filepath.Join(t.TempDir(), "hostile-git-command")
	writeFile(t, command, "#!/bin/sh\nprintf executed >>"+marker+"\n")
	if err := os.Chmod(command, 0o500); err != nil {
		t.Fatal(err)
	}
	probe := exec.Command(command)
	probe.Env = []string{"PATH=/usr/bin:/bin"}
	if err := probe.Run(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(marker); err != nil {
		t.Fatal("hostile marker command positive canary did not execute")
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	hooks := t.TempDir()
	for _, hook := range []string{"post-checkout", "post-index-change", "post-merge", "pre-commit"} {
		path := filepath.Join(hooks, hook)
		writeFile(t, path, "#!/bin/sh\nprintf executed >>"+marker+"\n")
		if err := os.Chmod(path, 0o500); err != nil {
			t.Fatal(err)
		}
	}
	runFixtureGitRaw(t, fixture.Root, "config", "core.fsmonitor", command)
	runFixtureGitRaw(t, fixture.Root, "config", "core.hooksPath", hooks)
	if _, err := runFixtureGitCommand(
		fixture.Root, t.TempDir(), true, "status", "--porcelain=v2",
	); err == nil {
		t.Fatal("fixture Git path accepted executable repository config")
	}
	if _, err := runFixtureGitCommand(
		fixture.Root, t.TempDir(), true, "read-tree", "HEAD",
	); err == nil {
		t.Fatal("fixture Git path accepted executable repository config")
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatal("fixture Git path executed hostile repository config")
	}
	_, err := Scan(ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime)
	if AsGuardError(err).Code != "git-executable-config" {
		t.Fatalf("production scan did not reject executable Git config: %v", err)
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatal("production Git path executed hostile repository config")
	}
}

func TestGitExecutableConfigChecksHandleMultipleWorktrees(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	linkedRoot := filepath.Join(t.TempDir(), "linked")
	runGit(t, fixture.Root, "worktree", "add", "-q", "--detach", linkedRoot, "HEAD")

	if _, err := Scan(ScanRequest{
		Mode: "fast-staged", Root: fixture.Root,
	}, fixture.Runtime); err != nil {
		t.Fatalf("safe repository with multiple worktrees was rejected: %v", err)
	}
}

func TestGitExecutableWorktreeConfigCannotRunSubprocesses(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	marker := filepath.Join(t.TempDir(), "executed")
	command := filepath.Join(t.TempDir(), "hostile-worktree-command")
	writeFile(t, command, "#!/bin/sh\nprintf executed >>"+marker+"\n")
	if err := os.Chmod(command, 0o500); err != nil {
		t.Fatal(err)
	}
	runGit(t, fixture.Root, "config", "extensions.worktreeConfig", "true")
	runFixtureGitRaw(t, fixture.Root, "config", "--worktree", "core.fsmonitor", command)

	_, err := Scan(ScanRequest{
		Mode: "fast-staged", Root: fixture.Root,
	}, fixture.Runtime)
	if AsGuardError(err).Code != "git-executable-config" {
		t.Fatalf("production scan did not reject executable worktree config: %v", err)
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatal("production Git path executed hostile worktree config")
	}
}

func TestFilterAndSignerConfigCannotExecuteInFixtureOrProduction(t *testing.T) {
	tests := []struct {
		name    string
		configs [][2]string
		trigger []string
	}{
		{
			name:    "clean",
			configs: [][2]string{{"filter.hostile.clean", "$COMMAND"}},
			trigger: []string{"add", "--", "probe.txt"},
		},
		{
			name:    "smudge",
			configs: [][2]string{{"filter.hostile.smudge", "$COMMAND"}},
			trigger: []string{"checkout-index", "--force", "--", "probe.txt"},
		},
		{
			name:    "process",
			configs: [][2]string{{"filter.hostile.process", "$COMMAND"}},
			trigger: []string{"add", "--", "probe.txt"},
		},
		{
			name: "signer",
			configs: [][2]string{
				{"gpg.program", "$COMMAND"},
				{"commit.gpgSign", "true"},
			},
			trigger: []string{"commit", "--allow-empty", "-m", "hostile signer"},
		},
	}
	for _, scope := range []string{"local", "worktree"} {
		for _, testCase := range tests {
			t.Run(scope+"/"+testCase.name, func(t *testing.T) {
				fixture := newFixture(t, defaultTestLimits())
				writeFile(t, filepath.Join(fixture.Root, ".gitattributes"), "*.txt filter=hostile\n")
				writeFile(t, filepath.Join(fixture.Root, "probe.txt"), "filter probe\n")
				runGit(t, fixture.Root, "add", "--", ".gitattributes", "probe.txt")
				runGit(
					t, fixture.Root,
					"-c", "user.name=Test", "-c", "user.email=test@example.invalid",
					"commit", "-qm", "filter probe",
				)

				marker := filepath.Join(t.TempDir(), "executed")
				command := filepath.Join(t.TempDir(), "hostile-git-program")
				writeFile(t, command, "#!/bin/sh\nprintf executed >>"+marker+"\nexit 1\n")
				if err := os.Chmod(command, 0o500); err != nil {
					t.Fatal(err)
				}
				probe := exec.Command(command)
				probe.Env = []string{"PATH=/usr/bin:/bin"}
				if err := probe.Run(); err == nil {
					t.Fatal("hostile marker positive canary unexpectedly succeeded")
				}
				if _, err := os.Lstat(marker); err != nil {
					t.Fatal("hostile marker positive canary did not execute")
				}
				if err := os.Remove(marker); err != nil {
					t.Fatal(err)
				}

				configScope := []string{"config"}
				if scope == "worktree" {
					runGit(t, fixture.Root, "config", "extensions.worktreeConfig", "true")
					configScope = append(configScope, "--worktree")
				}
				for _, config := range testCase.configs {
					value := strings.ReplaceAll(config[1], "$COMMAND", command)
					runFixtureGitRaw(
						t, fixture.Root,
						append(append([]string{}, configScope...), config[0], value)...,
					)
				}

				if _, err := runFixtureGitCommand(
					fixture.Root, t.TempDir(), true, testCase.trigger...,
				); err == nil {
					t.Fatal("fixture Git accepted execution-capable config")
				}
				if _, err := os.Lstat(marker); !os.IsNotExist(err) {
					t.Fatal("fixture Git executed hostile configured program")
				}

				_, err := Scan(
					ScanRequest{Mode: "fast-staged", Root: fixture.Root},
					fixture.Runtime,
				)
				if AsGuardError(err).Code != "git-executable-config" {
					t.Fatalf("production scan did not reject execution-capable config: %v", err)
				}
				if _, err := os.Lstat(marker); !os.IsNotExist(err) {
					t.Fatal("production Git executed hostile configured program")
				}
			})
		}
	}
}

type hostileLazyFetchFixture struct {
	Root     string
	Home     string
	Marker   string
	Helper   string
	ObjectID string
}

func TestMissingPromisorObjectCannotLazyFetch(t *testing.T) {
	for _, format := range []string{"sha1", "sha256"} {
		t.Run(format, func(t *testing.T) {
			root, home := t.TempDir(), t.TempDir()
			if _, err := runFixtureGitCommand(
				root, home, true, "init", "-q", "--object-format="+format,
			); err != nil {
				if format == "sha256" {
					t.Skip("platform Git does not support SHA-256 repositories")
				}
				t.Fatal(err)
			}
			hostile := configureHostileLazyFetch(t, root, home)
			assertLazyFetchPositiveControl(t, hostile)

			var firstResult ProcessResult
			for run := 0; run < 2; run++ {
				result, err := runTrustedGitProcess(
					context.Background(),
					"/usr/bin/git",
					[]string{"-C", hostile.Root, "cat-file", "blob", hostile.ObjectID},
					hostile.Root,
					ProcessLimits{
						TerminationGrace: 100 * time.Millisecond,
						MaxOutputBytes:   64 * 1024,
						MaxTempBytes:     1024 * 1024,
						MaxTempEntries:   100,
						MaxArgBytes:      4096,
					},
				)
				if err != nil || result.Status == 0 {
					t.Fatalf("guarded missing-object read result=%#v err=%v", result, err)
				}
				if run == 0 {
					firstResult = result
				} else if result.Status != firstResult.Status ||
					!bytes.Equal(result.Stdout, firstResult.Stdout) ||
					!bytes.Equal(result.Stderr, firstResult.Stderr) {
					t.Fatal("guarded missing-object failure was nondeterministic")
				}
				if _, err := os.Lstat(hostile.Marker); !os.IsNotExist(err) {
					t.Fatal("production Git environment performed a lazy-fetch subprocess")
				}
			}

			firstError := ""
			for run := 0; run < 2; run++ {
				if _, err := runFixtureGitCommand(
					hostile.Root, hostile.Home, true,
					"cat-file", "blob", hostile.ObjectID,
				); err == nil {
					t.Fatal("fixture Git runner accepted lazy-fetch config")
				} else if run == 0 {
					firstError = err.Error()
				} else if err.Error() != firstError {
					t.Fatal("fixture lazy-fetch failure was nondeterministic")
				}
				if _, err := os.Lstat(hostile.Marker); !os.IsNotExist(err) {
					t.Fatal("fixture Git runner performed a lazy-fetch subprocess")
				}
			}
		})
	}

	fixture := newFixture(t, defaultTestLimits())
	hostile := configureHostileLazyFetch(t, fixture.Root, t.TempDir())
	assertLazyFetchPositiveControl(t, hostile)
	firstCode := ""
	for run := 0; run < 2; run++ {
		_, err := Scan(
			ScanRequest{Mode: "fast-staged", Root: fixture.Root},
			fixture.Runtime,
		)
		if AsGuardError(err).Code != "git-executable-config" {
			t.Fatalf("production scan did not reject lazy-fetch config: %v", err)
		}
		if run == 0 {
			firstCode = AsGuardError(err).Code
		} else if AsGuardError(err).Code != firstCode {
			t.Fatal("production lazy-fetch failure was nondeterministic")
		}
		if _, err := os.Lstat(hostile.Marker); !os.IsNotExist(err) {
			t.Fatal("production scan performed a lazy-fetch subprocess")
		}
	}
}

func configureHostileLazyFetch(
	t *testing.T,
	root, home string,
) hostileLazyFetchFixture {
	t.Helper()
	writeFile(t, filepath.Join(root, "lazy-fetch-probe.txt"), "missing promisor object\n")
	runGit(t, root, "add", "--", "lazy-fetch-probe.txt")
	runGit(
		t, root,
		"-c", "user.name=Test", "-c", "user.email=test@example.invalid",
		"commit", "-qm", "lazy fetch probe",
	)
	objectID := strings.TrimSpace(
		runGit(t, root, "rev-parse", "HEAD:lazy-fetch-probe.txt"),
	)
	objectPath := filepath.Join(root, ".git", "objects", objectID[:2], objectID[2:])
	if err := os.Remove(objectPath); err != nil {
		t.Fatal(err)
	}

	marker := filepath.Join(t.TempDir(), "lazy-fetch-executed")
	helper := filepath.Join(t.TempDir(), "hostile-lazy-fetch")
	writeFile(t, helper, "#!/bin/sh\nprintf executed >>"+marker+"\nexit 1\n")
	if err := os.Chmod(helper, 0o500); err != nil {
		t.Fatal(err)
	}
	for _, config := range [][2]string{
		{"extensions.partialClone", "lazy"},
		{"remote.lazy.promisor", "true"},
		{"remote.lazy.partialCloneFilter", "blob:none"},
		{"remote.lazy.url", "ext::" + helper},
		{"protocol.allow", "always"},
		{"protocol.ext.allow", "always"},
	} {
		runFixtureGitRaw(t, root, "config", config[0], config[1])
	}
	return hostileLazyFetchFixture{
		Root: root, Home: home, Marker: marker, Helper: helper, ObjectID: objectID,
	}
}

func assertLazyFetchPositiveControl(t *testing.T, hostile hostileLazyFetchFixture) {
	t.Helper()
	command := exec.Command(
		"/usr/bin/git", "-C", hostile.Root,
		"cat-file", "blob", hostile.ObjectID,
	)
	command.Env = []string{
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"HOME=" + hostile.Home,
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
		"PATH=/usr/bin:/bin",
		"TZ=UTC",
	}
	if err := command.Run(); err == nil {
		t.Fatal("hostile lazy-fetch positive control unexpectedly succeeded")
	}
	if _, err := os.Lstat(hostile.Marker); err != nil {
		t.Fatal("hostile lazy-fetch positive control did not execute")
	}
	if err := os.Remove(hostile.Marker); err != nil {
		t.Fatal(err)
	}
}

func TestPersistentLooseObjectRewritesFailIntegrity(t *testing.T) {
	tests := []struct {
		name       string
		objectType string
		objectID   func(*testFixture, string) string
	}{
		{
			name: "commit", objectType: "commit",
			objectID: func(_ *testFixture, head string) string { return head },
		},
		{
			name: "tree", objectType: "tree",
			objectID: func(fixture *testFixture, head string) string {
				return strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", head+"^{tree}"))
			},
		},
		{
			name: "policy-config-blob", objectType: "blob",
			objectID: func(fixture *testFixture, head string) string {
				return strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", head+":"+ConfigPath))
			},
		},
		{
			name: "workflow-blob", objectType: "blob",
			objectID: func(fixture *testFixture, head string) string {
				return strings.TrimSpace(runGit(
					t, fixture.Root, "rev-parse", head+":.github/workflows/integrity.yml",
				))
			},
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			fixture := newFixture(t, defaultTestLimits())
			stageWorkflow(t, fixture, ".github/workflows/integrity.yml", cleanWorkflow)
			runGit(
				t, fixture.Root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
				"commit", "-qm", "integrity subject",
			)
			head := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD"))
			objectID := testCase.objectID(fixture, head)
			original := []byte(runGit(t, fixture.Root, "cat-file", testCase.objectType, objectID))
			corrupt := append([]byte(nil), original...)
			if len(corrupt) == 0 {
				t.Fatal("empty rewrite target")
			}
			corrupt[len(corrupt)-1] ^= 1
			writeLooseGitObject(t, fixture.Root, objectID, testCase.objectType, corrupt)

			_, err := Scan(ScanRequest{
				Mode: "full-ref", Root: fixture.Root, Candidate: head,
			}, fixture.Runtime)
			if AsGuardError(err).Code != "git-object-integrity" {
				t.Fatalf("persistent object rewrite was not rejected: %v", err)
			}

			writeLooseGitObject(t, fixture.Root, objectID, testCase.objectType, original)
			if _, err := Scan(ScanRequest{
				Mode: "full-ref", Root: fixture.Root, Candidate: head,
			}, fixture.Runtime); err != nil {
				t.Fatalf("restoring exact object bytes did not restore scan behavior: %v", err)
			}
		})
	}
}

func TestConsumedObjectRewriteIsCaughtByFinalBarrier(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	stageWorkflow(t, fixture, ".github/workflows/integrity-race.yml", cleanWorkflow)
	runGit(
		t, fixture.Root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
		"commit", "-qm", "integrity race subject",
	)
	head := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD"))
	objectID := strings.TrimSpace(runGit(
		t, fixture.Root, "rev-parse", "HEAD:.github/workflows/integrity-race.yml",
	))
	original := []byte(runGit(t, fixture.Root, "cat-file", "blob", objectID))
	corrupt := append([]byte(nil), original...)
	corrupt[len(corrupt)-1] ^= 1
	scanObjectsConsumedHook = func() {
		writeLooseGitObject(t, fixture.Root, objectID, "blob", corrupt)
	}
	defer func() {
		scanObjectsConsumedHook = nil
		writeLooseGitObject(t, fixture.Root, objectID, "blob", original)
	}()
	_, err := Scan(ScanRequest{
		Mode: "full-ref", Root: fixture.Root, Candidate: head,
	}, fixture.Runtime)
	if AsGuardError(err).Code != "git-object-integrity" {
		t.Fatalf("final consumed-object barrier missed rewrite: %v", err)
	}
}

func TestGitObjectIdentitySupportsSHA1AndSHA256(t *testing.T) {
	content := []byte("hello\n")
	for _, testCase := range []struct {
		format string
		want   string
	}{
		{"sha1", "ce013625030ba8dba906f756967f9e9ca394464a"},
		{"sha256", "2cf8d83d9ee29543b34a87727421fdecb7e3f3a183d337639025de576db9ebb4"},
	} {
		got, err := gitObjectID(testCase.format, "blob", content)
		if err != nil || got != testCase.want {
			t.Fatalf("%s object ID=%q err=%v", testCase.format, got, err)
		}
	}
}

func TestSHA256RepositoryObjectsUseMeasuredFormat(t *testing.T) {
	root := t.TempDir()
	args, err := trustedGitArguments([]string{"-C", root, "init", "-q", "--object-format=sha256"})
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command("/usr/bin/git", args...)
	command.Env = []string{
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_ATTR_NOSYSTEM=1", "GIT_NO_LAZY_FETCH=1",
		"GIT_NO_REPLACE_OBJECTS=1", "GIT_OPTIONAL_LOCKS=0",
		"HOME=" + t.TempDir(), "LANG=C.UTF-8", "LC_ALL=C.UTF-8", "TZ=UTC",
	}
	if output, err := command.CombinedOutput(); err != nil {
		t.Skipf("platform Git does not support SHA-256 repositories: %s", output)
	}
	writeFile(t, filepath.Join(root, "README.md"), "sha256 repository\n")
	runGit(t, root, "add", "--", "README.md")
	runGit(
		t, root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
		"commit", "-qm", "sha256 subject",
	)
	gitBytes, err := os.ReadFile("/usr/bin/git")
	if err != nil {
		t.Fatal(err)
	}
	repository := &GitRepository{
		Root: root, Executable: "/usr/bin/git",
		ExecutableHash: SHA256(gitBytes), ExpectedHash: SHA256(gitBytes), TestMode: true,
	}
	format, err := repository.ObjectFormat()
	if err != nil || format != "sha256" {
		t.Fatalf("measured object format=%q err=%v", format, err)
	}
	head, err := repository.Head()
	if err != nil || len(head) != 64 {
		t.Fatalf("SHA-256 HEAD=%q err=%v", head, err)
	}
	blob, err := repository.BlobAt(head, "README.md")
	if err != nil || len(blob.ObjectID) != 64 || string(blob.Bytes) != "sha256 repository\n" {
		t.Fatalf("SHA-256 blob=%#v err=%v", blob, err)
	}
	if err := repository.VerifyConsumedObjects(); err != nil {
		t.Fatalf("SHA-256 final object barrier failed: %v", err)
	}
	writeFile(t, filepath.Join(root, "added.txt"), "sha256 added subject\n")
	runGit(t, root, "add", "--", "added.txt")
	snapshot, err := repository.SnapshotIndex()
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Cleanup()
	manifest, err := repository.RawManifest(head, snapshot.Tree, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest) != 1 || manifest[0].Path != "added.txt" ||
		len(manifest[0].OldObjectID) != 64 || !allZero(manifest[0].OldObjectID) ||
		len(manifest[0].NewObjectID) != 64 || allZero(manifest[0].NewObjectID) {
		t.Fatalf("SHA-256 manifest IDs were not format-exact: %#v", manifest)
	}
}

func writeLooseGitObject(t *testing.T, root, objectID, objectType string, content []byte) {
	t.Helper()
	path := filepath.Join(root, ".git", "objects", objectID[:2], objectID[2:])
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("loose object unavailable: %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		t.Fatal(err)
	}
	writer := zlib.NewWriter(file)
	if _, err := fmt.Fprintf(writer, "%s %d%c", objectType, len(content), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, info.Mode().Perm()); err != nil {
		t.Fatal(err)
	}
}

func TestStagedSnapshotExactManifestExclusionsAndDeterminism(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	stageWorkflow(t, fixture, ".github/workflows/finding.yml", badWorkflow)
	writeFile(t, filepath.Join(fixture.Root, "notes.txt"), "staged\n")
	runGit(t, fixture.Root, "add", "notes.txt")
	writeFile(t, filepath.Join(fixture.Root, ".github/workflows/finding.yml"), cleanWorkflow)
	writeFile(t, filepath.Join(fixture.Root, "untracked.txt"), "not staged\n")

	first, err := Scan(ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Scan(ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	if first.Decision.Outcome != "rejected" || first.Decision.Authority != "local-advisory" ||
		len(first.Findings) != 1 || first.Findings[0].RuleID != "dangerous-triggers" {
		t.Fatalf("staged bytes were not scanned exactly: %#v", first.Decision)
	}
	if first.Inputs.IndexSHA256Before == nil || first.Inputs.IndexSHA256After == nil ||
		*first.Inputs.IndexSHA256Before != *first.Inputs.IndexSHA256After {
		t.Fatal("index before/after identity was not preserved")
	}
	if first.Inputs.StatusSnapshotDigest == nil || !requireHex(*first.Inputs.StatusSnapshotDigest, 64) {
		t.Fatal("raw porcelain-v2 status snapshot digest was not recorded")
	}
	statuses := map[string]string{}
	for _, entry := range first.Inputs.ChangeManifest {
		statuses[entry.Path] = entry.Status
		if entry.OldMode == "" || entry.NewMode == "" || entry.OldObjectID == "" || entry.NewObjectID == "" {
			t.Fatalf("raw identity omitted for %s: %#v", entry.Path, entry)
		}
	}
	if statuses[".github/workflows/finding.yml"] != "A" || statuses["notes.txt"] != "A" {
		t.Fatalf("full manifest missing workflow/non-workflow paths: %#v", statuses)
	}
	excluded := map[string]string{}
	for _, entry := range first.Inputs.ExcludedScope {
		excluded[entry.Path] = entry.Reason
	}
	if excluded[".github/workflows/finding.yml"] != "unstaged" || excluded["untracked.txt"] != "untracked" {
		t.Fatalf("exclusions not derived from copied index: %#v", excluded)
	}
	firstJSON, _ := CanonicalJSON(first)
	secondJSON, _ := CanonicalJSON(second)
	if !bytes.Equal(firstJSON, secondJSON) || first.RunDigest != second.RunDigest {
		t.Fatal("identical inputs did not produce deterministic output")
	}
}

func TestManifestZeroObjectIDsMatchRepositoryFormat(t *testing.T) {
	record := func(oldObjectID, newObjectID string) []byte {
		header := fmt.Sprintf(
			":000000 100644 %s %s A", oldObjectID, newObjectID,
		)
		return append(append([]byte(header+"\x00"), []byte("probe.txt")...), 0)
	}
	zero40, zero64 := strings.Repeat("0", 40), strings.Repeat("0", 64)
	id40, id64 := strings.Repeat("a", 40), strings.Repeat("a", 64)
	for _, testCase := range []struct {
		name      string
		format    string
		oldObject string
		newObject string
		valid     bool
	}{
		{"sha1-correct-zero", "sha1", zero40, id40, true},
		{"sha1-sha256-zero", "sha1", zero64, id40, false},
		{"sha1-sha256-object", "sha1", zero40, id64, false},
		{"sha256-correct-zero", "sha256", zero64, id64, true},
		{"sha256-sha1-zero", "sha256", zero40, id64, false},
		{"sha256-sha1-object", "sha256", zero64, id40, false},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := parseRawManifest(
				record(testCase.oldObject, testCase.newObject),
				testCase.format,
			)
			if (err == nil) != testCase.valid {
				t.Fatalf("manifest validity=%v err=%v", testCase.valid, err)
			}
		})
	}

	fixture := newFixture(t, defaultTestLimits())
	stageWorkflow(t, fixture, ".github/workflows/zero-id.yml", cleanWorkflow)
	envelope, err := Scan(
		ScanRequest{Mode: "fast-staged", Root: fixture.Root},
		fixture.Runtime,
	)
	if err != nil || len(envelope.Inputs.ChangeManifest) == 0 {
		t.Fatalf("valid evidence fixture unavailable: %v", err)
	}
	entry := &envelope.Inputs.ChangeManifest[0]
	originalOld := entry.OldObjectID
	entry.OldObjectID = zero64
	if err := ValidateRun(envelope); err == nil {
		t.Fatal("SHA-1 evidence accepted a SHA-256 zero sentinel")
	}
	entry.OldObjectID = originalOld
	if err := ValidateRun(envelope); err != nil {
		t.Fatalf("restored SHA-1 evidence failed validation: %v", err)
	}

	envelope.Identity.Runtime.Git.ObjectFormat = "sha256"
	envelope.Identity.Repository.ObjectFormat = "sha256"
	envelope.Identity.Base = id64
	envelope.Identity.MergeBase = id64
	envelope.Identity.Candidate.Tree = id64
	envelope.Identity.Policy.SourceCommit = id64
	if envelope.Identity.Candidate.Commit != nil {
		value := id64
		envelope.Identity.Candidate.Commit = &value
	}
	for index := range envelope.Identity.Policy.Files {
		envelope.Identity.Policy.Files[index].ObjectID = id64
	}
	for index := range envelope.Inputs.ChangeManifest {
		change := &envelope.Inputs.ChangeManifest[index]
		if allZero(change.OldObjectID) {
			change.OldObjectID = zero64
		} else {
			change.OldObjectID = id64
		}
		if allZero(change.NewObjectID) {
			change.NewObjectID = zero64
		} else {
			change.NewObjectID = id64
		}
	}
	if err := ValidateRun(envelope); err != nil {
		t.Fatalf("synthetic SHA-256 evidence failed validation: %v", err)
	}
	envelope.Inputs.ChangeManifest[0].OldObjectID = zero40
	if err := ValidateRun(envelope); err == nil {
		t.Fatal("SHA-256 evidence accepted a SHA-1 zero sentinel")
	}
	if err := FinalizeRun(envelope); err == nil {
		t.Fatal("finalized SHA-256 evidence accepted a SHA-1 zero sentinel")
	}
}

func TestRunSemanticValidationRejectsEveryRepositoryPathSurface(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	stageWorkflow(t, fixture, ".github/workflows/finding.yml", badWorkflow)
	writeFile(t, filepath.Join(fixture.Root, "untracked.txt"), "excluded\n")
	envelope, err := Scan(ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		set  func(string) string
	}{
		{"policy-file", func(value string) string {
			old := envelope.Identity.Policy.Files[0].Path
			envelope.Identity.Policy.Files[0].Path = value
			return old
		}},
		{"manifest", func(value string) string {
			old := envelope.Inputs.ChangeManifest[0].Path
			envelope.Inputs.ChangeManifest[0].Path = value
			return old
		}},
		{"excluded", func(value string) string {
			old := envelope.Inputs.ExcludedScope[0].Path
			envelope.Inputs.ExcludedScope[0].Path = value
			return old
		}},
		{"input-scope", func(value string) string {
			old := envelope.Inputs.RequestedScope[0]
			envelope.Inputs.RequestedScope[0] = value
			return old
		}},
		{"adapter-requested", func(value string) string {
			old := envelope.Adapters[0].RequestedScope[0]
			envelope.Adapters[0].RequestedScope[0] = value
			return old
		}},
		{"adapter-observed", func(value string) string {
			old := envelope.Adapters[0].ObservedScope[0]
			envelope.Adapters[0].ObservedScope[0] = value
			return old
		}},
		{"finding-location", func(value string) string {
			old := envelope.Findings[0].Locations[0].Path
			envelope.Findings[0].Locations[0].Path = value
			return old
		}},
		{"finding-scope", func(value string) string {
			old := envelope.Findings[0].Scope[0]
			envelope.Findings[0].Scope[0] = value
			return old
		}},
	}
	for _, testCase := range cases {
		old := testCase.set("a//b")
		if err := ValidateRun(envelope); err == nil {
			t.Fatalf("%s accepted an unsafe path", testCase.name)
		}
		testCase.set(old)
	}
	oldVersion := envelope.Identity.Runtime.Git.Version
	envelope.Identity.Runtime.Git.Version = "git version 2.0 /tmp/private"
	if err := ValidateRun(envelope); err == nil {
		t.Fatal("embedded host path in runtime identity was accepted")
	}
	envelope.Identity.Runtime.Git.Version = oldVersion
	if err := ValidateRun(envelope); err != nil {
		t.Fatalf("restored valid run did not validate: %v", err)
	}
}

func TestManifestRepresentsRenameDeleteModeAndRejectsWorkflowSymlinkSubmodule(t *testing.T) {
	t.Run("rename-delete-mode", func(t *testing.T) {
		fixture := newFixture(t, defaultTestLimits())
		stageWorkflow(t, fixture, ".github/workflows/old.yml", cleanWorkflow)
		writeFile(t, filepath.Join(fixture.Root, "delete.txt"), "delete\n")
		writeFile(t, filepath.Join(fixture.Root, "mode.txt"), "mode\n")
		runGit(t, fixture.Root, "add", ".")
		runGit(t, fixture.Root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "subjects")
		runGit(t, fixture.Root, "mv", ".github/workflows/old.yml", ".github/workflows/new.yml")
		if err := os.Remove(filepath.Join(fixture.Root, "delete.txt")); err != nil {
			t.Fatal(err)
		}
		runGit(t, fixture.Root, "add", "-u")
		if err := os.Chmod(filepath.Join(fixture.Root, "mode.txt"), 0o755); err != nil {
			t.Fatal(err)
		}
		runGit(t, fixture.Root, "add", "mode.txt")
		envelope, err := Scan(ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime)
		if err != nil {
			t.Fatal(err)
		}
		entries := map[string]ChangeEntry{}
		for _, entry := range envelope.Inputs.ChangeManifest {
			entries[entry.Path] = entry
		}
		if entries[".github/workflows/old.yml"].Status != "D" ||
			entries[".github/workflows/new.yml"].Status != "A" ||
			entries["delete.txt"].Status != "D" ||
			entries["mode.txt"].Status != "M" ||
			entries["mode.txt"].OldMode == entries["mode.txt"].NewMode {
			t.Fatalf("raw no-renames manifest incorrect: %#v", entries)
		}
	})
	t.Run("symlink", func(t *testing.T) {
		fixture := newFixture(t, defaultTestLimits())
		name := filepath.Join(fixture.Root, ".github/workflows/link.yml")
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../../README.md", name); err != nil {
			t.Fatal(err)
		}
		runGit(t, fixture.Root, "add", ".github/workflows/link.yml")
		_, err := Scan(ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime)
		if AsGuardError(err).Code != "unsupported-workflow-type" {
			t.Fatalf("workflow symlink: %v", err)
		}
	})
	t.Run("submodule", func(t *testing.T) {
		fixture := newFixture(t, defaultTestLimits())
		head := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD"))
		runGit(t, fixture.Root, "update-index", "--add", "--cacheinfo", "160000,"+head+",.github/workflows/submodule.yml")
		_, err := Scan(ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime)
		if AsGuardError(err).Code != "unsupported-workflow-type" {
			t.Fatalf("workflow submodule: %v", err)
		}
	})
}

func TestGitReplacementGraftAndAlternateMetadataFailClosed(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	stageWorkflow(t, fixture, ".github/workflows/replacement.yml", cleanWorkflow)
	writeFile(t, filepath.Join(fixture.Root, ".security-guard/waivers/replacement.json"), "{}\n")
	runGit(t, fixture.Root, "add", "--", ".security-guard/waivers/replacement.json")
	runGit(
		t, fixture.Root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
		"commit", "-qm", "replacement targets",
	)
	head := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD"))
	parent := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD^"))
	tree := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD^{tree}"))
	parentTree := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", parent+"^{tree}"))
	replacementBlob := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD:README.md"))
	configBlob := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD:"+ConfigPath))
	waiverBlob := strings.TrimSpace(runGit(
		t, fixture.Root, "rev-parse", "HEAD:.security-guard/waivers/replacement.json",
	))
	workflowBlob := strings.TrimSpace(runGit(
		t, fixture.Root, "rev-parse", "HEAD:.github/workflows/replacement.yml",
	))
	baseline, err := Scan(ScanRequest{
		Mode: "full-ref", Root: fixture.Root, Candidate: head,
	}, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	baselineJSON, err := CanonicalJSON(baseline)
	if err != nil {
		t.Fatal(err)
	}

	gitDir := filepath.Join(fixture.Root, ".git")
	looseReplace := func(target, replacement string) func() {
		t.Helper()
		name := filepath.Join(gitDir, "refs", "replace", target)
		writeFile(t, name, replacement+"\n")
		return func() {
			if err := os.Remove(name); err != nil {
				t.Fatal(err)
			}
		}
	}
	tests := []struct {
		name    string
		install func() func()
	}{
		{"replace-policy-config-blob", func() func() {
			return looseReplace(configBlob, replacementBlob)
		}},
		{"replace-waiver-blob", func() func() {
			return looseReplace(waiverBlob, replacementBlob)
		}},
		{"replace-workflow-blob", func() func() {
			return looseReplace(workflowBlob, replacementBlob)
		}},
		{"replace-base-candidate-commit", func() func() {
			return looseReplace(head, parent)
		}},
		{"replace-base-candidate-tree", func() func() {
			return looseReplace(tree, parentTree)
		}},
		{"packed-replacement-ref", func() func() {
			name := filepath.Join(gitDir, "packed-refs")
			var original []byte
			existed := false
			if value, readErr := os.ReadFile(name); readErr == nil {
				original, existed = value, true
			} else if !os.IsNotExist(readErr) {
				t.Fatal(readErr)
			}
			writeFile(t, name, "# pack-refs with: peeled fully-peeled sorted\n"+
				parent+" refs/replace/"+head+"\n")
			return func() {
				if existed {
					if err := os.WriteFile(name, original, 0o600); err != nil {
						t.Fatal(err)
					}
				} else if err := os.Remove(name); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{"graft-file", func() func() {
			name := filepath.Join(gitDir, "info", "grafts")
			writeFile(t, name, head+"\n")
			return func() {
				if err := os.Remove(name); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{"graft-symlink", func() func() {
			target := filepath.Join(t.TempDir(), "grafts")
			writeFile(t, target, head+"\n")
			name := filepath.Join(gitDir, "info", "grafts")
			if err := os.Symlink(target, name); err != nil {
				t.Fatal(err)
			}
			return func() {
				if err := os.Remove(name); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{"alternate-object-store", func() func() {
			name := filepath.Join(gitDir, "objects", "info", "alternates")
			writeFile(t, name, filepath.Join(gitDir, "objects")+"\n")
			return func() {
				if err := os.Remove(name); err != nil {
					t.Fatal(err)
				}
			}
		}},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			cleanup := testCase.install()
			_, err := Scan(ScanRequest{
				Mode: "full-ref", Root: fixture.Root, Candidate: head,
			}, fixture.Runtime)
			code := AsGuardError(err).Code
			if code != "git-replacement-metadata" &&
				!(testCase.name == "graft-symlink" && code == "git-metadata-boundary-invalid") {
				t.Fatalf("replacement metadata did not fail trust: %v", err)
			}
			cleanup()
		})
	}
	restored, err := Scan(ScanRequest{
		Mode: "full-ref", Root: fixture.Root, Candidate: head,
	}, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	restoredJSON, err := CanonicalJSON(restored)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(baselineJSON, restoredJSON) {
		t.Fatal("removing replacement metadata did not restore deterministic evidence")
	}
}

func TestGitEnvironmentOverridesAreCentrallyRejected(t *testing.T) {
	for _, name := range []string{
		"GIT_CONFIG", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0",
		"GIT_DIR", "GIT_WORK_TREE", "GIT_OBJECT_DIRECTORY",
		"GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_ATTR_NOSYSTEM",
		"GIT_NO_LAZY_FETCH", "GIT_NO_REPLACE_OBJECTS",
		"GIT_REPLACE_REF_BASE",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "SECURITY_GUARD_LEAK_CANARY")
			if err := rejectDangerousEnvironment(); AsGuardError(err).Code != "forbidden-runtime-environment" {
				t.Fatalf("%s caller override was accepted: %v", name, err)
			}
		})
	}
	for _, entry := range []string{
		"GIT_CONFIG=/tmp/config", "GIT_DIR=/tmp/repository",
		"GIT_WORK_TREE=/tmp/worktree", "GIT_NO_LAZY_FETCH=0",
		"GIT_NO_REPLACE_OBJECTS=0",
		"GIT_REPLACE_REF_BASE=refs/attacker",
	} {
		if _, err := trustedGitEnvironment([]string{entry}); AsGuardError(err).Code != "forbidden-git-environment" {
			t.Fatalf("central Git runner accepted %s: %v", entry, err)
		}
	}
	for _, args := range [][]string{
		{"-c", "core.fsmonitor=/tmp/attacker", "status"},
		{"-ccore.hooksPath=/tmp/attacker", "status"},
		{"-cfilter.hostile.process=/tmp/attacker", "status"},
		{"-cgpg.program=/tmp/attacker", "status"},
		{"-ccommit.gpgSign=true", "status"},
		{"-cextensions.partialClone=origin", "status"},
		{"-cremote.origin.promisor=true", "status"},
		{"-cprotocol.allow=always", "status"},
		{"-cinclude.path=/tmp/attacker", "status"},
		{"--config-env=diff.external=ATTACKER", "diff"},
	} {
		if _, err := trustedGitArguments(args); AsGuardError(err).Code != "forbidden-git-config-argument" {
			t.Fatalf("central Git runner accepted config argv %v: %v", args, err)
		}
	}
	probe := filepath.Join(t.TempDir(), "git-probe")
	writeFile(
		t, probe,
		"#!/bin/sh\nprintf '%s\\n' \"$GIT_ATTR_NOSYSTEM\" \"$GIT_NO_LAZY_FETCH\" \"$GIT_NO_REPLACE_OBJECTS\" \"$GIT_OPTIONAL_LOCKS\" \"$1\"\n",
	)
	if err := os.Chmod(probe, 0o500); err != nil {
		t.Fatal(err)
	}
	result, err := runTrustedGitProcess(
		context.Background(), probe, []string{"status"}, t.TempDir(),
		ProcessLimits{
			TerminationGrace: 100 * time.Millisecond,
			MaxOutputBytes:   1024, MaxTempBytes: 1024 * 1024,
			MaxTempEntries: 100, MaxArgBytes: 1024,
		},
	)
	if err != nil || result.Status != 0 ||
		string(result.Stdout) != "1\n1\n1\n0\n--no-replace-objects\n" {
		t.Fatalf("central Git runner omitted replacement defenses: %v %q", err, result.Stdout)
	}
}

func TestSnapshotDetectsConcurrentIndexMutation(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	repository := &GitRepository{
		Root: fixture.Root, Executable: fixture.Runtime.Git.Path,
		ExecutableHash: fixture.Runtime.Git.SHA256, ExpectedHash: fixture.GitSHA256, TestMode: true,
	}
	snapshot, err := repository.SnapshotIndex()
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Cleanup()
	writeFile(t, filepath.Join(fixture.Root, "changed.txt"), "change\n")
	runGit(t, fixture.Root, "add", "changed.txt")
	if err := snapshot.VerifyOriginalIndex(); AsGuardError(err).Code != "concurrent-index-change" {
		t.Fatalf("concurrent index mutation not detected: %v", err)
	}
}

func TestScanDetectsWorktreeChangeAfterStatusCapture(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	stageWorkflow(t, fixture, ".github/workflows/slow.yml", cleanWorkflow)
	scanStatusCapturedHook = func() {
		writeFile(t, filepath.Join(fixture.Root, "changed-after-status.txt"), "changed\n")
	}
	defer func() { scanStatusCapturedHook = nil }()
	_, err := Scan(ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime)
	if AsGuardError(err).Code != "concurrent-worktree-change" {
		t.Fatalf("worktree mutation after captured status was not rejected: %v", err)
	}
}

func TestScanDetectsSamePathExcludedContentReplacement(t *testing.T) {
	for _, testCase := range []struct {
		name    string
		tracked bool
	}{
		{name: "unstaged", tracked: true},
		{name: "untracked", tracked: false},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			fixture := newFixture(t, defaultTestLimits())
			path := filepath.Join(fixture.Root, testCase.name+".txt")
			if testCase.tracked {
				writeFile(t, path, "base\n")
				runGit(t, fixture.Root, "add", filepath.Base(path))
				runGit(t, fixture.Root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "excluded base")
			}
			stageWorkflow(t, fixture, ".github/workflows/clean.yml", cleanWorkflow)
			writeFile(t, path, "first\n")
			before, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			scanStatusCapturedHook = func() {
				writeFile(t, path, "other\n")
				if err := os.Chtimes(path, before.ModTime(), before.ModTime()); err != nil {
					t.Fatal(err)
				}
			}
			defer func() { scanStatusCapturedHook = nil }()
			_, err = Scan(ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime)
			if AsGuardError(err).Code != "concurrent-worktree-change" {
				t.Fatalf("same-path content replacement was not detected: %v", err)
			}
		})
	}
}

func TestSnapshotRejectsSplitIndexAndObjectAlternates(t *testing.T) {
	t.Run("split-index", func(t *testing.T) {
		fixture := newFixture(t, defaultTestLimits())
		runGit(t, fixture.Root, "update-index", "--split-index")
		repository := &GitRepository{
			Root: fixture.Root, Executable: fixture.Runtime.Git.Path,
			ExecutableHash: fixture.Runtime.Git.SHA256, ExpectedHash: fixture.GitSHA256, TestMode: true,
		}
		if _, err := repository.SnapshotIndex(); AsGuardError(err).Code != "index-copy-failed" {
			t.Fatalf("split index was accepted: %v", err)
		}
	})
	t.Run("object-alternates", func(t *testing.T) {
		fixture := newFixture(t, defaultTestLimits())
		info := filepath.Join(fixture.Root, ".git", "objects", "info")
		if err := os.MkdirAll(info, 0o700); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(info, "alternates"), filepath.Join(fixture.Root, "other-objects")+"\n")
		repository := &GitRepository{
			Root: fixture.Root, Executable: fixture.Runtime.Git.Path,
			ExecutableHash: fixture.Runtime.Git.SHA256, ExpectedHash: fixture.GitSHA256, TestMode: true,
		}
		if _, err := repository.SnapshotIndex(); AsGuardError(err).Code != "git-replacement-metadata" {
			t.Fatalf("object alternates were accepted: %v", err)
		}
	})
}

func TestPrivateIndexAndObjectWritesLeaveOriginalMetadataAndBytesUnchanged(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	stageWorkflow(t, fixture, ".github/workflows/clean.yml", cleanWorkflow)
	runRoot, err := NewRunRoot()
	if err != nil {
		t.Fatal(err)
	}
	defer runRoot.Cleanup()
	repository := &GitRepository{
		Root: fixture.Root, Executable: fixture.Runtime.Git.Path,
		ExecutableHash: fixture.Runtime.Git.SHA256, ExpectedHash: fixture.GitSHA256,
		TestMode: true, RunRoot: runRoot,
	}
	indexPath := filepath.Join(fixture.Root, ".git", "index")
	objectsPath := filepath.Join(fixture.Root, ".git", "objects")
	indexBefore, err := statIdentity(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	objectsBefore := objectTreeSnapshot(t, objectsPath)
	snapshot, err := repository.SnapshotIndex()
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Cleanup()
	if _, err := repository.RawManifest(strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD")), snapshot.Tree, snapshot); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.CaptureStatusSnapshot(snapshot); err != nil {
		t.Fatal(err)
	}
	if err := repository.VerifyStatusSnapshot(snapshot); err != nil {
		t.Fatal(err)
	}
	if err := snapshot.VerifyOriginalIndex(); err != nil {
		t.Fatal(err)
	}
	indexAfter, err := statIdentity(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	if indexBefore != indexAfter {
		t.Fatalf("original index metadata changed: before=%#v after=%#v", indexBefore, indexAfter)
	}
	if objectsAfter := objectTreeSnapshot(t, objectsPath); !reflect.DeepEqual(objectsBefore, objectsAfter) {
		t.Fatal("original object database metadata or bytes changed")
	}
	privateBytes, privateEntries, err := temporaryUsage(snapshot.root, 10000)
	if err != nil || privateBytes == 0 || privateEntries == 0 {
		t.Fatalf("private index/object root was not used: bytes=%d entries=%d err=%v", privateBytes, privateEntries, err)
	}
}

func TestIndexSizeIsRejectedBeforeReadAllocation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "index")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(maxIndexBytes + 1); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := readRegularNoFollow(path, maxIndexBytes); AsGuardError(err).Code != "index-size-limit" {
		t.Fatalf("oversized index was not rejected from metadata: %v", err)
	}
}

func objectTreeSnapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	snapshot := map[string]string{}
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		identity, err := identityFromInfo(info)
		if err != nil {
			return err
		}
		digest := ""
		if info.Mode().IsRegular() {
			bytes, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			digest = SHA256(bytes)
		}
		snapshot[filepath.ToSlash(relative)] = fmt.Sprintf("%d:%d:%d:%d:%s", identity.Device, identity.Inode, identity.Size, identity.ModNano, digest)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestRawManifestRejectsInvalidUTF8AndNonNFC(t *testing.T) {
	header := []byte(":" + strings.Repeat("0", 6) + " 100644 " + strings.Repeat("0", 40) + " " + strings.Repeat("a", 40) + " A")
	invalid := append(append(append([]byte{}, header...), 0), 0xff, 0)
	if _, err := parseRawManifest(invalid, "sha1"); AsGuardError(err).Code != "invalid-utf8" {
		t.Fatalf("invalid UTF-8: %v", err)
	}
	nonNFC := append(append(append([]byte{}, header...), 0), []byte("e\u0301.yml")...)
	nonNFC = append(nonNFC, 0)
	if _, err := parseRawManifest(nonNFC, "sha1"); AsGuardError(err).Code != "non-nfc-path" {
		t.Fatalf("non-NFC path: %v", err)
	}
}

func TestPolicySelfModificationCannotJudgeItself(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	configPath := filepath.Join(fixture.Root, ConfigPath)
	bytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, append(bytes, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, fixture.Root, "add", ConfigPath)
	envelope, err := Scan(ScanRequest{Mode: "fast-staged", Root: fixture.Root}, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	if envelope.Decision.Outcome != "rejected" || len(envelope.Findings) != 1 ||
		envelope.Findings[0].RuleID != "policy-self-modification" ||
		envelope.Identity.Policy.SourceCommit != envelope.Identity.Base {
		t.Fatalf("candidate policy judged itself: %#v", envelope)
	}
}

func TestCIExactIdentityAlwaysFailsClosedWithoutAuthority(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	base := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD"))
	stageWorkflow(t, fixture, ".github/workflows/finding.yml", badWorkflow)
	runGit(t, fixture.Root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "candidate")
	candidate := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD"))
	eventPath := filepath.Join(t.TempDir(), "event.json")
	writeJSONFile(t, eventPath, EventEvidence{
		Kind: "security-guard/github-event", Version: 1,
		Repository: fixture.Config.Repository, Base: base, Candidate: candidate,
	})
	if err := os.Chmod(eventPath, 0o600); err != nil {
		t.Fatal(err)
	}
	envelope, err := Scan(ScanRequest{
		Mode: "ci", Root: fixture.Root, Base: base, Candidate: candidate, EventPath: eventPath,
	}, fixture.Runtime)
	if err != nil {
		t.Fatal(err)
	}
	if ExitCode(envelope) != 2 || envelope.Decision.Outcome != "error" ||
		envelope.Decision.Authority != "unavailable" ||
		envelope.Identity.Repository.Evidence != "unverified-event" ||
		envelope.Identity.Candidate.Commit == nil || *envelope.Identity.Candidate.Commit != candidate ||
		envelope.Inputs.ExternalEventDigest == nil {
		t.Fatalf("CI authority/identity was overstated: %#v", envelope.Decision)
	}
	foundAuthorityError := false
	for _, record := range envelope.Errors {
		foundAuthorityError = foundAuthorityError || record.Code == "authoritative-prerequisites-unavailable"
	}
	if !foundAuthorityError {
		t.Fatal("CI did not fail for unresolved provider/sandbox prerequisites")
	}
}

func TestAmbiguousMergeBasesFail(t *testing.T) {
	fixture := newFixture(t, defaultTestLimits())
	root := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD"))
	tree := strings.TrimSpace(runGit(t, fixture.Root, "rev-parse", "HEAD^{tree}"))
	a1 := commitTree(t, fixture.Root, tree, "a1", root)
	b1 := commitTree(t, fixture.Root, tree, "b1", root)
	a2 := commitTree(t, fixture.Root, tree, "a2", a1, b1)
	b2 := commitTree(t, fixture.Root, tree, "b2", b1, a1)
	repository := &GitRepository{
		Root: fixture.Root, Executable: fixture.Runtime.Git.Path,
		ExecutableHash: fixture.Runtime.Git.SHA256, ExpectedHash: fixture.GitSHA256, TestMode: true,
	}
	_, err := repository.MergeBase(a2, b2)
	if AsGuardError(err).Code != "merge-base-ambiguous" {
		t.Fatalf("ambiguous merge bases accepted: %v", err)
	}
}

func commitTree(t *testing.T, root, tree, message string, parents ...string) string {
	t.Helper()
	args := []string{"-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit-tree", tree}
	for _, parent := range parents {
		args = append(args, "-p", parent)
	}
	args = append(args, "-m", message)
	return strings.TrimSpace(runGit(t, root, args...))
}

func TestGitDigestVersionSymlinkSwapAndEnvironmentBoundaries(t *testing.T) {
	config, err := DefaultRuntimeConfig()
	if err != nil {
		t.Fatal(err)
	}
	config.TestMode = true
	config.ToolRoot = t.TempDir()
	config.Now = func() time.Time { return time.Unix(0, 0).UTC() }
	config.ExpectedGitSHA256 = strings.Repeat("0", 64)
	if _, err := BootstrapRuntime(config); AsGuardError(err).Code != "tool-checksum-mismatch" {
		t.Fatalf("wrong Git digest: %v", err)
	}
	symlink := filepath.Join(t.TempDir(), "git")
	if err := os.Symlink("/usr/bin/git", symlink); err != nil {
		t.Fatal(err)
	}
	config.GitPath = symlink
	bytes, _ := os.ReadFile("/usr/bin/git")
	config.ExpectedGitSHA256 = SHA256(bytes)
	if _, err := BootstrapRuntime(config); err == nil {
		t.Fatal("Git symlink accepted")
	}
	wrongVersionGit := filepath.Join(t.TempDir(), "git")
	writeFile(t, wrongVersionGit, "#!/bin/sh\necho not-git\n")
	if err := os.Chmod(wrongVersionGit, 0o500); err != nil {
		t.Fatal(err)
	}
	wrongVersionBytes, _ := os.ReadFile(wrongVersionGit)
	config.GitPath = wrongVersionGit
	config.ExpectedGitSHA256 = SHA256(wrongVersionBytes)
	if _, err := BootstrapRuntime(config); AsGuardError(err).Code != "git-bootstrap-insecure" {
		t.Fatalf("wrong Git version: %v", err)
	}
	script := filepath.Join(t.TempDir(), "git")
	writeFile(t, script, "#!/bin/sh\nexec /usr/bin/git \"$@\"\n")
	if err := os.Chmod(script, 0o500); err != nil {
		t.Fatal(err)
	}
	scriptBytes, _ := os.ReadFile(script)
	config.GitPath = script
	config.ExpectedGitSHA256 = SHA256(scriptBytes)
	context, err := BootstrapRuntime(config)
	if err != nil {
		t.Fatal(err)
	}
	defer context.Cleanup()
	if err := os.Chmod(script, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho git version swapped\n"), 0o500); err != nil {
		t.Fatal(err)
	}
	repository := &GitRepository{
		Root: t.TempDir(), Executable: script, ExecutableHash: context.Git.SHA256,
		ExpectedHash: config.ExpectedGitSHA256, TestMode: true,
	}
	if _, err := repository.ObjectFormat(); AsGuardError(err).Code != "git-bootstrap-insecure" {
		t.Fatalf("Git swap not detected: %v", err)
	}
	t.Setenv("GIT_EXEC_PATH", "/tmp/attacker")
	if err := rejectDangerousEnvironment(); AsGuardError(err).Code != "forbidden-runtime-environment" {
		t.Fatalf("dangerous environment accepted: %v", err)
	}
}
