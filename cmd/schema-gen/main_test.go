package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/ebarron/security-guard/schemas"
)

func TestRunWritesCanonicalSchemasDeterministically(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "schemas"), 0o755); err != nil {
		t.Fatal(err)
	}
	expected, err := schemas.Generated()
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(expected))
	for name := range expected {
		names = append(names, name)
	}
	sort.Strings(names)

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	if exit := run(root, &stdout, &stderr); exit != 0 {
		t.Fatalf("first generation exited %d: %s", exit, stderr.String())
	}
	if got := strings.Fields(stdout.String()); !equalStrings(got, names) {
		t.Fatalf("generated names = %v, want %v", got, names)
	}

	first := make(map[string][]byte, len(names))
	for _, name := range names {
		path := filepath.Join(root, "schemas", name)
		contents, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(contents, expected[name]) {
			t.Fatalf("%s did not match the public generated schema", name)
		}
		if bytes.Count(contents, []byte{'\n'}) != 1 ||
			contents[len(contents)-1] != '\n' ||
			!json.Valid(contents) {
			t.Fatalf("%s is not canonical compact JSON with one trailing newline", name)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o644 {
			t.Fatalf("%s mode = %o, want 644", name, info.Mode().Perm())
		}
		first[name] = append([]byte(nil), contents...)
	}

	stdout.Reset()
	stderr.Reset()
	if exit := run(root, &stdout, &stderr); exit != 0 {
		t.Fatalf("second generation exited %d: %s", exit, stderr.String())
	}
	for _, name := range names {
		contents, err := os.ReadFile(filepath.Join(root, "schemas", name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(contents, first[name]) {
			t.Fatalf("%s changed across identical generation runs", name)
		}
	}
}

func TestRunReportsWriteFailureWithoutPartialSuccess(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	if exit := run(t.TempDir(), &stdout, &stderr); exit != 1 {
		t.Fatalf("write failure exit = %d, want 1", exit)
	}
	if stdout.Len() != 0 {
		t.Fatalf("write failure reported generated files: %q", stdout.String())
	}
	if stderr.String() != "schema-gen: write failed\n" {
		t.Fatalf("write failure stderr = %q", stderr.String())
	}
}

func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}
