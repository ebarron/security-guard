package schemas

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestEmbeddedBundleHasExactFilesIDsAndBytes(t *testing.T) {
	generated, err := Generated()
	if err != nil {
		t.Fatal(err)
	}
	entries, err := published.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(generated) {
		t.Fatalf("embedded files=%d generated files=%d", len(entries), len(generated))
	}
	for _, entry := range entries {
		expected, ok := generated[entry.Name()]
		if !ok || entry.IsDir() {
			t.Fatalf("unexpected embedded entry %q", entry.Name())
		}
		actual, err := published.ReadFile(entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(actual, expected) {
			t.Fatalf("%s differs from generated source", entry.Name())
		}
		var schema map[string]any
		if err := json.Unmarshal(actual, &schema); err != nil {
			t.Fatal(err)
		}
		name := strings.TrimSuffix(entry.Name(), ".schema.json")
		if schema["$id"] != Base+"/"+name+".schema.json" ||
			schema["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
			t.Fatalf("%s has incorrect schema identity", entry.Name())
		}
	}
}

func TestEmbeddedSchemasCompileAtRuntime(t *testing.T) {
	if err := VerifyPublished(); err != nil {
		t.Fatal(err)
	}
	for _, name := range Names() {
		if compiled[name] == nil {
			t.Fatalf("%s was not compiled", name)
		}
	}
}

func TestGeneratedPatternsAvoidUnsupportedGoRegexpSyntax(t *testing.T) {
	generated, err := Generated()
	if err != nil {
		t.Fatal(err)
	}
	for name, schema := range generated {
		text := string(schema)
		if strings.Contains(text, `(?:`) || strings.Contains(text, `\\u0000`) {
			t.Fatalf("%s contains unsupported regexp syntax", name)
		}
	}
}
