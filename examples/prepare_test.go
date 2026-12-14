package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ebarron/security-guard/internal/guard"
)

var exampleRepo = guard.RepositoryPolicyIdentity{
	Provider: "github", NumericID: "123456", NodeID: "R_kgDOStarterTest",
	CanonicalSlug: "example/field-guide", ObjectFormat: "sha1",
}

func TestStarterIsDeterministicAndUsesRealLocks(t *testing.T) {
	first, err := renderProfile(exampleRepo, "repo-owner")
	if err != nil {
		t.Fatal(err)
	}
	second, err := renderProfile(exampleRepo, "repo-owner")
	if err != nil || len(first) != 6 || !reflect.DeepEqual(first, second) {
		t.Fatalf("profile changed on repeat: %v", err)
	}
	lock, err := guard.DecodeSchemaStrict[guard.ToolLock]("tool-lock", first[0].data)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"zizmor", "gitleaks"}
	if len(lock.Tools) != len(want) {
		t.Fatalf("wrong number of tools: %d", len(lock.Tools))
	}
	for i, tool := range lock.Tools {
		seen := map[string]bool{}
		if tool.ID != want[i] || len(tool.Platforms) != 4 {
			t.Fatalf("unexpected tool: %s (%d platforms)", tool.ID, len(tool.Platforms))
		}
		for _, p := range tool.Platforms {
			if seen[p.OS+"/"+p.Arch] || !strings.HasPrefix(p.ArtifactURL, "https://github.com/") ||
				p.ArtifactSHA256 == strings.Repeat("0", 64) || p.ExecutableSHA256 == strings.Repeat("0", 64) {
				t.Fatalf("unusable lock for %s/%s", p.OS, p.Arch)
			}
			seen[p.OS+"/"+p.Arch] = true
		}
	}
	bad := exampleRepo
	bad.CanonicalSlug = "../field-guide"
	if _, err := renderProfile(bad, "repo-owner"); err == nil {
		t.Fatal("invalid identity accepted")
	}
	if _, err := renderProfile(exampleRepo, "UNREVIEWED OWNER"); err == nil {
		t.Fatal("invalid owner accepted")
	}
}

func TestStarterNeverClobbersAndCleansPartialWrites(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, ".security-guard")
	files := []profileFile{{"config.json", []byte("first")}}
	if err := writeProfile(target, files); err != nil {
		t.Fatal(err)
	}
	if err := writeProfile(target, []profileFile{{"config.json", []byte("new")}}); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("write to existing directory: %v", err)
	}
	alias := filepath.Join(parent, "alias")
	if err := os.Symlink(target, alias); err != nil {
		t.Fatal(err)
	}
	if err := writeProfile(alias, files); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("write through existing symlink: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(target, "config.json"))
	if err != nil || !bytes.Equal(got, files[0].data) {
		t.Fatalf("existing file changed: %v", err)
	}
	partial := filepath.Join(parent, "partial")
	if err := writeProfile(partial, []profileFile{files[0], files[0]}); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("duplicate file should fail: %v", err)
	}
	if _, err := os.Stat(partial); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("partial directory left behind: %v", err)
	}
}

func TestStarterRequiresCommittedTrustInCleanClone(t *testing.T) {
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(parent, "authoring checkout")
	clone := filepath.Join(parent, "fresh clone")
	gitPath := "/usr/bin/git"
	gitBytes, err := os.ReadFile(gitPath)
	if err != nil {
		t.Fatal(err)
	}
	git := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command(gitPath, append([]string{"-c", "user.name=Starter Test", "-c", "user.email=starter@example.invalid"}, args...)...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + parent, "GIT_CONFIG_NOSYSTEM=1", "LC_ALL=C"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v: %s", args[0], err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git(parent, "init", "-q", "--object-format=sha1", src)
	git(src, "commit", "-q", "--allow-empty", "-m", "initial")
	readPolicy := func(dir string) (*guard.TrustedPolicy, error) {
		repo := &guard.GitRepository{Root: dir, Executable: gitPath, ExecutableHash: guard.SHA256(gitBytes)}
		head, err := repo.Head()
		if err != nil {
			return nil, err
		}
		return guard.LoadTrustedPolicy(repo, head)
	}
	files, err := renderProfile(exampleRepo, "repo-owner")
	if err != nil {
		t.Fatal(err)
	}
	if err := writeProfile(filepath.Join(src, ".security-guard"), files); err != nil {
		t.Fatal(err)
	}
	for _, staged := range []bool{false, true} {
		if staged {
			git(src, "add", "--", ".security-guard")
		}
		if _, err := readPolicy(src); guard.AsGuardError(err).Code != "trusted-file-unavailable" {
			t.Fatalf("uncommitted policy accepted (staged=%v): %v", staged, err)
		}
	}
	git(src, "commit", "-qm", "reviewed starter")
	git(parent, "clone", "-q", "--no-local", src, clone)
	if status := git(clone, "status", "--porcelain"); status != "" {
		t.Fatal("fresh clone is dirty")
	}
	policy, err := readPolicy(clone)
	if err != nil {
		t.Fatal(err)
	}
	if policy.Config.Repository != exampleRepo || len(policy.Files) != 6 ||
		len(policy.Config.WaiverFiles)+len(policy.Config.WaiverPolicy.AuthorizedApprovers)+len(policy.Config.WaiverPolicy.HighSeverityExceptions) != 0 {
		t.Fatal("unexpected trusted policy in clean clone")
	}
	if err := os.WriteFile(filepath.Join(clone, ".security-guard", "gitleaks.toml"), []byte("# changed bytes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	unchanged, err := readPolicy(clone)
	if err != nil || unchanged.PolicyBundleDigest != policy.PolicyBundleDigest {
		t.Fatalf("working-tree policy affected trusted bytes: %v", err)
	}
	git(clone, "add", "--", ".security-guard/gitleaks.toml")
	git(clone, "commit", "-qm", "unexpected policy edit")
	if _, err := readPolicy(clone); guard.AsGuardError(err).Code != "adapter-policy-mismatch" {
		t.Fatalf("changed committed policy escaped digest pin: %v", err)
	}
}
