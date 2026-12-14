package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"

	"github.com/ebarron/security-guard/schemas"
)

func schemaRoot() (string, error) {
	_, current, _, ok := runtime.Caller(0)
	if !ok {
		return "", fmt.Errorf("cannot locate generator")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(current), "..", "..")), nil
}

func run(root string, stdout, stderr io.Writer) int {
	generated, err := schemas.Generated()
	if err != nil {
		fmt.Fprintln(stderr, "schema-gen: generation failed")
		return 1
	}
	names := make([]string, 0, len(generated))
	for name := range generated {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		contents := generated[name]
		destination := filepath.Join(root, "schemas", name)
		if err := os.WriteFile(destination, contents, 0o644); err != nil {
			fmt.Fprintln(stderr, "schema-gen: write failed")
			return 1
		}
		fmt.Fprintln(stdout, name)
	}
	return 0
}

func main() {
	root, err := schemaRoot()
	if err != nil {
		fmt.Fprintln(os.Stderr, "schema-gen: cannot locate generator")
		os.Exit(1)
	}
	os.Exit(run(root, os.Stdout, os.Stderr))
}
