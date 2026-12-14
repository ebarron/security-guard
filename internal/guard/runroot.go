package guard

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
)

const (
	maxBootstrapRunBytes = int64(1024 * 1024 * 1024)
	maxIndexBytes        = int64(64 * 1024 * 1024)
)

type RunRoot struct {
	Path    string
	mutex   sync.Mutex
	max     int64
	entries int
	known   int64
}

func NewRunRoot() (*RunRoot, error) {
	root, err := os.MkdirTemp(privateTempRoot, "security-guard-run-")
	if err != nil {
		return nil, fail("execution", "process-temp-limit")
	}
	if err := os.Chmod(root, 0o700); err != nil {
		_ = os.RemoveAll(root)
		return nil, fail("execution", "process-temp-limit")
	}
	return &RunRoot{Path: root, max: maxBootstrapRunBytes, entries: 1_000_000}, nil
}

func (root *RunRoot) Cleanup() {
	if root != nil && root.Path != "" {
		_ = os.RemoveAll(root.Path)
	}
}

func (root *RunRoot) SetLimit(limit int64) error {
	return root.SetLimits(limit, root.EntryLimit())
}

func (root *RunRoot) SetLimits(limit int64, entries int) error {
	if limit <= 0 || entries <= 0 {
		return fail("execution", "process-temp-limit")
	}
	observedBytes, observedEntries, err := temporaryUsage(root.Path, entries)
	if errors.Is(err, errTempEntryLimit) || observedEntries > entries {
		return fail("execution", "temp-entry-limit")
	}
	if err != nil || observedBytes > limit {
		return fail("execution", "process-temp-limit")
	}
	root.mutex.Lock()
	defer root.mutex.Unlock()
	if root.known > limit {
		return fail("execution", "process-temp-limit")
	}
	root.max = limit
	root.entries = entries
	return nil
}

func (root *RunRoot) ReserveKnown(bytes int64) error {
	root.mutex.Lock()
	defer root.mutex.Unlock()
	if bytes < 0 || root.known > root.max-bytes {
		return fail("execution", "process-temp-limit")
	}
	root.known += bytes
	return nil
}

func (root *RunRoot) Limit() int64 {
	root.mutex.Lock()
	defer root.mutex.Unlock()
	return root.max
}

func (root *RunRoot) Known() int64 {
	root.mutex.Lock()
	defer root.mutex.Unlock()
	return root.known
}

func (root *RunRoot) EntryLimit() int {
	root.mutex.Lock()
	defer root.mutex.Unlock()
	return root.entries
}

func (root *RunRoot) Subdir(name string) (string, error) {
	safe, err := SafeRepositoryPath(name)
	if err != nil {
		return "", err
	}
	path := filepath.Join(root.Path, filepath.FromSlash(safe))
	if err := os.Mkdir(path, 0o700); err != nil {
		return "", fail("execution", "process-temp-limit")
	}
	return path, nil
}

func (root *RunRoot) CheckObserved() error {
	maxEntries := root.EntryLimit()
	bytes, entries, err := temporaryUsage(root.Path, maxEntries)
	if err != nil {
		if errors.Is(err, errTempEntryLimit) {
			return fail("execution", "temp-entry-limit")
		}
		return fail("execution", "process-temp-limit")
	}
	if entries > maxEntries {
		return fail("execution", "temp-entry-limit")
	}
	if bytes > root.Limit() {
		return fail("execution", "process-temp-limit")
	}
	return nil
}

func runRootPath(root *RunRoot) string {
	if root == nil {
		return ""
	}
	return root.Path
}

func runRootLimit(root *RunRoot) int64 {
	if root == nil {
		return 0
	}
	return root.Limit()
}

func runRootEntryLimit(root *RunRoot) int {
	if root == nil {
		return 0
	}
	return root.EntryLimit()
}
