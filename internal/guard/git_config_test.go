package guard

import "testing"

func TestExecutionCapableGitConfigClassifier(t *testing.T) {
	executable := []string{
		"alias.review",
		"am.gpgSign",
		"browser.custom.cmd",
		"commit.gpgSign",
		"core.alternateRefsCommand",
		"core.askPass",
		"core.editor",
		"core.fsmonitor",
		"core.fsmonitorHookVersion",
		"core.gitProxy",
		"core.hooksPath",
		"core.pager",
		"core.sshCommand",
		"credential.https://example.invalid.helper",
		"diff.external",
		"diff.custom.command",
		"diff.custom.textconv",
		"difftool.custom.path",
		"Extensions.PartialClone",
		"filter.custom.clean",
		"filter.custom.process",
		"filter.custom.smudge",
		"future.tool.command",
		"gc.recentObjectsHook",
		"gpg.format",
		"gpg.program",
		"gpg.ssh.defaultKeyCommand",
		"guitool.custom.cmd",
		"hook.pre-commit.command",
		"include.path",
		"includeIf.gitdir:/tmp.path",
		"interactive.diffFilter",
		"log.showSignature",
		"man.custom.path",
		"merge.custom.driver",
		"merge.verifySignatures",
		"mergetool.custom.cmd",
		"pager.status",
		"protocol.ext.allow",
		"PrOtOcOl.Allow",
		"PROTOCOL.File.Allow",
		"push.gpgSign",
		"remote.origin.proxy",
		"REMOTE.Origin.ProxyAuthMethod",
		"remote.origin.receivepack",
		"REMOTE.Origin.Promisor",
		"remote.Team.Origin.partialCloneFilter",
		"remote.origin.uploadpack",
		"remote.origin.vcs",
		"sendemail.smtpServer",
		"sequence.editor",
		"submodule.child.update",
		"tag.forceSignAnnotated",
		"tag.gpgSign",
		"tar.custom.command",
		"trailer.issue.command",
		"uploadpack.packObjectsHook",
		"url.ext::command.insteadOf",
		"user.signingKey",
		"web.browser",
	}
	for _, key := range executable {
		if !ExecutionCapableGitConfigKey(key) {
			t.Errorf("execution-capable Git config key was accepted: %s", key)
		}
	}
	for _, key := range []string{
		"core.fileMode",
		"core.ignoreCase",
		"core.logAllRefUpdates",
		"core.repositoryFormatVersion",
		"extensions.objectFormat",
		"extensions.worktreeConfig",
		"remote.origin.fetch",
		"remote.origin.url",
	} {
		if ExecutionCapableGitConfigKey(key) {
			t.Errorf("read-only Git config key was rejected: %s", key)
		}
	}

	keys := []byte("core.filemode\x00filter.hostile.process\x00")
	executionCapable, err := GitConfigKeyListHasExecutionCapability(keys)
	if err != nil || !executionCapable {
		t.Fatalf("NUL config key classifier result=%v err=%v", executionCapable, err)
	}
	for _, malformed := range [][]byte{
		[]byte("core.filemode"),
		[]byte("core.filemode\x00\x00"),
		[]byte{0xff, 0},
	} {
		if _, err := GitConfigKeyListHasExecutionCapability(malformed); err == nil {
			t.Fatal("malformed Git config key list was accepted")
		}
	}
}
