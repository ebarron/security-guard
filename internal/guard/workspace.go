package guard

import (
	"os"
	"path/filepath"
	"strings"
)

// summaryWorkspace binds the requested lexical root before any Git discovery.
// Legacy callers retain the existing Git metadata boundary.
type summaryWorkspace struct {
	root, controlPath, controlDigest string
	rootIdentity, controlIdentity    fileIdentity
	gitDir, commonDir                string
}

func captureSummaryWorkspace(input string) (*summaryWorkspace, error) {
	root, err := hardenedCLIRepositoryRoot(input)
	if err != nil {
		return nil, err
	}
	rootIdentity, err := secureGitDirectory(root)
	if err != nil {
		return nil, err
	}
	controlPath := filepath.Join(root, ".git")
	digest, control, err := captureGitControl(controlPath)
	if err != nil {
		return nil, err
	}
	workspace := &summaryWorkspace{
		root: root, controlPath: controlPath, controlDigest: digest,
		rootIdentity: rootIdentity, controlIdentity: control,
		gitDir: controlPath, commonDir: controlPath,
	}
	if !control.Mode.IsDir() {
		data, measured, identity, err := readRegularNoFollow(controlPath, 8192)
		if err != nil || measured != digest || identity != control {
			return nil, fail("trust", "git-metadata-boundary-changed")
		}
		gitDir, ok := gitControlTarget(root, strings.TrimPrefix(string(data), "gitdir: "))
		if !ok || filepath.Base(filepath.Dir(gitDir)) != "worktrees" {
			return nil, fail("trust", "git-metadata-boundary-invalid")
		}
		workspace.gitDir, workspace.commonDir = gitDir, filepath.Dir(filepath.Dir(gitDir))
	}
	if err := workspace.verifyGitLayout(workspace.gitDir, workspace.commonDir); err != nil {
		return nil, err
	}
	return workspace, nil
}

func (workspace *summaryWorkspace) verify(root string) error {
	if root != workspace.root {
		return fail("trust", "git-metadata-boundary-changed")
	}
	identity, err := secureGitDirectory(root)
	if err != nil || !sameGitDirectory(identity, workspace.rootIdentity) {
		return fail("trust", "git-metadata-boundary-changed")
	}
	digest, control, err := captureGitControl(workspace.controlPath)
	if err != nil || digest != workspace.controlDigest {
		return fail("trust", "git-metadata-boundary-changed")
	}
	if workspace.controlIdentity.Mode.IsDir() {
		if !sameGitDirectory(control, workspace.controlIdentity) {
			return fail("trust", "git-metadata-boundary-changed")
		}
	} else if control != workspace.controlIdentity {
		return fail("trust", "git-metadata-boundary-changed")
	}
	return nil
}

func (workspace *summaryWorkspace) verifyGitLayout(gitDir, commonDir string) error {
	if gitDir != workspace.gitDir || commonDir != workspace.commonDir {
		return fail("trust", "git-metadata-boundary-invalid")
	}
	if workspace.controlIdentity.Mode.IsDir() {
		if _, err := os.Lstat(filepath.Join(gitDir, "commondir")); !os.IsNotExist(err) {
			return fail("trust", "git-metadata-boundary-invalid")
		}
		return nil
	}
	// A .git file may point out of the root only for a registered linked
	// worktree, whose administration directory points back to this .git file.
	if _, err := secureGitDirectory(gitDir); err != nil {
		return err
	}
	for file, expected := range map[string]string{"gitdir": workspace.controlPath, "commondir": commonDir} {
		data, _, _, err := readRegularNoFollow(filepath.Join(gitDir, file), 8192)
		target, ok := gitControlTarget(gitDir, string(data))
		if err != nil || !ok || target != expected {
			return fail("trust", "git-metadata-boundary-invalid")
		}
	}
	return nil
}

func gitControlTarget(base, raw string) (string, bool) {
	target := strings.TrimSuffix(raw, "\n")
	if target == "" || containsUnsafeRootCharacter(target) {
		return "", false
	}
	if filepath.Clean(target) != target {
		return "", false
	}
	if filepath.IsAbs(target) {
		return target, true
	}
	// Git's own relative pointers can start with one or more '..'
	// components. Clean has already rejected interior backtracking.
	return filepath.Join(base, target), target != "."
}
