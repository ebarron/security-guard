package guard

import (
	"errors"
	"strings"
	"unicode/utf8"
)

// ExecutionCapableGitConfigKey reports whether a repository or worktree
// configuration key can select, activate, or locate an external process.
// Matching is deliberately broader than the commands currently used by the
// guard. The production subcommand set is separately audited when it changes.
func ExecutionCapableGitConfigKey(key string) bool {
	key = strings.ToLower(strings.TrimSpace(key))
	if key == "" || strings.ContainsAny(key, "\x00\r\n") {
		return true
	}
	if strings.HasPrefix(key, "alias.") ||
		strings.HasPrefix(key, "filter.") ||
		strings.HasPrefix(key, "gpg.") ||
		strings.HasPrefix(key, "hook.") ||
		strings.HasPrefix(key, "pager.") ||
		strings.HasPrefix(key, "difftool.") ||
		strings.HasPrefix(key, "mergetool.") ||
		strings.HasPrefix(key, "guitool.") {
		return true
	}
	for _, suffix := range []string{
		".cmd", ".command", ".driver", ".gpgsign", ".helper",
		".program", ".showsignature", ".verifysignatures",
	} {
		if strings.HasSuffix(key, suffix) {
			return true
		}
	}
	switch key {
	case "core.alternaterefscommand",
		"core.askpass",
		"core.editor",
		"core.fsmonitor",
		"core.fsmonitorhookversion",
		"core.gitproxy",
		"core.hookspath",
		"core.pager",
		"core.sshcommand",
		"core.usereplacerefs",
		"credential.helper",
		"diff.external",
		"diff.guitool",
		"diff.tool",
		"extensions.partialclone",
		"gc.recentobjectshook",
		"help.browser",
		"imap.tunnel",
		"instaweb.browser",
		"instaweb.httpd",
		"interactive.difffilter",
		"log.showsignature",
		"man.viewer",
		"merge.guitool",
		"merge.tool",
		"merge.verifysignatures",
		"protocol.allow",
		"push.gpgsign",
		"rebase.gpgsign",
		"sendemail.smtpserver",
		"sequence.editor",
		"tag.forcesignannotated",
		"tag.gpgsign",
		"commit.gpgsign",
		"uploadpack.packobjectshook",
		"user.signingkey",
		"user.signingkeyfile",
		"web.browser":
		return true
	}
	if key == "include.path" || strings.HasPrefix(key, "includeif.") {
		return true
	}
	if strings.HasPrefix(key, "diff.") &&
		(strings.HasSuffix(key, ".command") || strings.HasSuffix(key, ".textconv")) {
		return true
	}
	if strings.HasPrefix(key, "merge.") && strings.HasSuffix(key, ".driver") {
		return true
	}
	if strings.HasPrefix(key, "credential.") && strings.HasSuffix(key, ".helper") {
		return true
	}
	if strings.HasPrefix(key, "browser.") &&
		(strings.HasSuffix(key, ".cmd") || strings.HasSuffix(key, ".path")) {
		return true
	}
	if strings.HasPrefix(key, "man.") &&
		(strings.HasSuffix(key, ".cmd") || strings.HasSuffix(key, ".path")) {
		return true
	}
	if strings.HasPrefix(key, "remote.") &&
		(strings.HasSuffix(key, ".partialclonefilter") ||
			strings.HasSuffix(key, ".promisor") ||
			strings.HasSuffix(key, ".proxy") ||
			strings.HasSuffix(key, ".proxyauthmethod") ||
			strings.HasSuffix(key, ".receivepack") ||
			strings.HasSuffix(key, ".uploadpack") ||
			strings.HasSuffix(key, ".vcs")) {
		return true
	}
	if strings.HasPrefix(key, "protocol.") && strings.HasSuffix(key, ".allow") {
		return true
	}
	if strings.HasPrefix(key, "submodule.") && strings.HasSuffix(key, ".update") {
		return true
	}
	if strings.HasPrefix(key, "trailer.") &&
		(strings.HasSuffix(key, ".cmd") || strings.HasSuffix(key, ".command")) {
		return true
	}
	if (strings.HasPrefix(key, "tar.") || strings.HasPrefix(key, "archive.")) &&
		strings.HasSuffix(key, ".command") {
		return true
	}
	if strings.HasPrefix(key, "url.") &&
		(strings.HasSuffix(key, ".insteadof") || strings.HasSuffix(key, ".pushinsteadof")) {
		return true
	}
	return false
}

// GitConfigKeyListHasExecutionCapability checks the NUL-delimited output of
// `git config --null --name-only --list`.
func GitConfigKeyListHasExecutionCapability(data []byte) (bool, error) {
	if len(data) == 0 {
		return false, nil
	}
	if data[len(data)-1] != 0 {
		return false, errors.New("Git config key list is not NUL terminated")
	}
	for _, raw := range strings.Split(string(data[:len(data)-1]), "\x00") {
		if raw == "" || !utf8.ValidString(raw) {
			return false, errors.New("Git config key list is malformed")
		}
		if ExecutionCapableGitConfigKey(raw) {
			return true, nil
		}
	}
	return false, nil
}
