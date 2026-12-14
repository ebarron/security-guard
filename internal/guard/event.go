package guard

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func LoadEventEvidence(eventPath, repositoryRoot string, testMode bool) (EventEvidence, string, error) {
	var empty EventEvidence
	if !filepath.IsAbs(eventPath) {
		return empty, "", fail("trust", "event-file-missing")
	}
	repository, err := filepath.EvalSymlinks(repositoryRoot)
	if err != nil {
		return empty, "", fail("config", "repository-root-missing")
	}
	eventRealPath, err := filepath.EvalSymlinks(eventPath)
	if err != nil {
		return empty, "", fail("trust", "event-file-missing")
	}
	relative, err := filepath.Rel(repository, eventRealPath)
	if err != nil || relative == "." ||
		(relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))) {
		return empty, "", fail("trust", "event-file-inside-repository")
	}
	metadata, err := os.Lstat(eventPath)
	if err != nil || !metadata.Mode().IsRegular() || metadata.Mode()&os.ModeSymlink != 0 ||
		metadata.Mode().Perm()&0o077 != 0 || metadata.Size() > 64*1024 {
		return empty, "", fail("trust", "event-file-insecure")
	}
	stat, ok := metadata.Sys().(*syscall.Stat_t)
	if !ok || (!testMode && stat.Uid != 0) {
		return empty, "", fail("trust", "event-file-insecure")
	}
	fd, err := syscall.Open(eventPath, syscall.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return empty, "", fail("trust", "event-file-insecure")
	}
	file := os.NewFile(uintptr(fd), filepath.Base(eventPath))
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return empty, "", fail("trust", "event-file-insecure")
	}
	openedStat, ok := opened.Sys().(*syscall.Stat_t)
	if !ok || openedStat.Dev != stat.Dev || openedStat.Ino != stat.Ino || opened.Size() > 64*1024 {
		return empty, "", fail("trust", "event-file-insecure")
	}
	bytes, err := io.ReadAll(io.LimitReader(file, 64*1024+1))
	if err != nil || len(bytes) > 64*1024 {
		return empty, "", fail("trust", "event-file-insecure")
	}
	event, err := DecodeSchemaStrict[EventEvidence]("event", bytes)
	if err != nil {
		return empty, "", err
	}
	if event.Kind != "security-guard/github-event" || event.Version != 1 {
		return empty, "", fail("config", "schema-validation-failed")
	}
	if err := validateRepositoryIdentity(event.Repository); err != nil {
		return empty, "", err
	}
	if !validObjectIDForFormat(event.Base, event.Repository.ObjectFormat) ||
		!validObjectIDForFormat(event.Candidate, event.Repository.ObjectFormat) {
		return empty, "", fail("config", "schema-validation-failed")
	}
	return event, SHA256(bytes), nil
}

func validateRepositoryIdentity(repository RepositoryPolicyIdentity) error {
	if repository.Provider != "github" ||
		(repository.ObjectFormat != "sha1" && repository.ObjectFormat != "sha256") ||
		repository.NumericID == "" || repository.NodeID == "" ||
		!validSlug(repository.CanonicalSlug) {
		return fail("config", "schema-validation-failed")
	}
	return nil
}
