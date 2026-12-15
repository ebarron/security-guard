// Package schemas owns the generated public contract schemas.
package schemas

//go:generate go run ../cmd/schema-gen

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"sort"
	"sync"

	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
)

const Base = "https://security-guard.dev/schemas/prototype/v0.1"

var names = []string{
	"adapter-definition", "adapter-response", "audit", "config", "control-evidence", "error", "event",
	"finding", "run", "sarif-2.1.0-profile", "summary", "tool-lock", "waiver",
}

//go:embed *.schema.json
var published embed.FS

func IDs() map[string]string {
	return map[string]string{
		"adapterDefinition": Base + "/adapter-definition.schema.json",
		"adapterResponse":   Base + "/adapter-response.schema.json",
		"config":            Base + "/config.schema.json",
		"error":             Base + "/error.schema.json",
		"event":             Base + "/event.schema.json",
		"finding":           Base + "/finding.schema.json",
		"run":               Base + "/run.schema.json",
		"sarifProfile":      Base + "/sarif-2.1.0-profile.schema.json",
		"toolLock":          Base + "/tool-lock.schema.json",
		"waiver":            Base + "/waiver.schema.json",
	}
}

func Generated() (map[string][]byte, error) {
	definitions := definitions()
	output := map[string][]byte{}
	for _, name := range names {
		value := definitions[name]
		value["$schema"] = "https://json-schema.org/draft/2020-12/schema"
		value["$id"] = Base + "/" + name + ".schema.json"
		encoded, err := json.Marshal(value)
		if err != nil {
			return nil, fmt.Errorf("encode %s schema: %w", name, err)
		}
		output[name+".schema.json"] = append(encoded, '\n')
	}
	return output, nil
}

func VerifyPublished() error {
	compiledOnce.Do(compilePublished)
	return compiledErr
}

func verifyPublishedBytes() error {
	generated, err := Generated()
	if err != nil {
		return err
	}
	entries, err := published.ReadDir(".")
	if err != nil {
		return fmt.Errorf("read embedded schemas: %w", err)
	}
	if len(entries) != len(generated) {
		return fmt.Errorf("embedded schema file count is %d, expected %d", len(entries), len(generated))
	}
	seen := map[string]bool{}
	for _, entry := range entries {
		if entry.IsDir() {
			return fmt.Errorf("unexpected embedded schema directory %s", entry.Name())
		}
		if _, ok := generated[entry.Name()]; !ok {
			return fmt.Errorf("unexpected embedded schema %s", entry.Name())
		}
		seen[entry.Name()] = true
	}
	for name, expected := range generated {
		if !seen[name] {
			return fmt.Errorf("missing embedded schema %s", name)
		}
		actual, err := published.ReadFile(name)
		if err != nil {
			return fmt.Errorf("embedded schema %s: %w", name, err)
		}
		if !bytes.Equal(actual, expected) {
			return fmt.Errorf("embedded schema %s is stale", name)
		}
	}
	return nil
}

var (
	compiledOnce sync.Once
	compiled     map[string]*jsonschema.Schema
	compiledErr  error
)

func Validate(name string, value any) error {
	compiledOnce.Do(compilePublished)
	if compiledErr != nil {
		return compiledErr
	}
	schema, ok := compiled[name]
	if !ok {
		return fmt.Errorf("unknown schema %q", name)
	}
	bytes, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode schema input: %w", err)
	}
	var document any
	if err := json.Unmarshal(bytes, &document); err != nil {
		return fmt.Errorf("decode schema input: %w", err)
	}
	if err := schema.Validate(document); err != nil {
		return fmt.Errorf("%s schema: %w", name, err)
	}
	return nil
}

func compilePublished() {
	if err := verifyPublishedBytes(); err != nil {
		compiledErr = err
		return
	}
	compiler := jsonschema.NewCompiler()
	compiler.DefaultDraft(jsonschema.Draft2020)
	compiler.AssertFormat()
	compiled = map[string]*jsonschema.Schema{}
	for _, name := range names {
		fileName := name + ".schema.json"
		bytes, err := published.ReadFile(fileName)
		if err != nil {
			compiledErr = err
			return
		}
		var document any
		if err := json.Unmarshal(bytes, &document); err != nil {
			compiledErr = err
			return
		}
		if err := compiler.AddResource(Base+"/"+fileName, document); err != nil {
			compiledErr = err
			return
		}
	}
	for _, name := range names {
		schema, err := compiler.Compile(Base + "/" + name + ".schema.json")
		if err != nil {
			compiledErr = err
			return
		}
		compiled[name] = schema
	}
}

func Names() []string {
	output := append([]string{}, names...)
	sort.Strings(output)
	return output
}

func definitions() map[string]map[string]any {
	digest := map[string]any{"type": "string", "pattern": "^[a-f0-9]{64}$"}
	safePath := map[string]any{
		"type": "string", "minLength": 1, "maxLength": 4096,
		"pattern": `^[^/\\\x00-\x1f\x7f]+(/[^/\\\x00-\x1f\x7f]+)*$`,
		"not":     map[string]any{"pattern": `(^|/)\.{1,2}(/|$)`},
	}
	exactSafePath := map[string]any{
		"type": "string", "minLength": 1, "maxLength": 4096,
		"pattern": `^[^/\\*?\[\]\x00-\x1f\x7f]+(/[^/\\*?\[\]\x00-\x1f\x7f]+)*$`,
		"not":     map[string]any{"pattern": `(^|/)\.{1,2}(/|$)`},
	}
	repository := strictObject(map[string]any{
		"provider": enum("github"), "numericId": nonemptyString(),
		"nodeId": nonemptyString(), "canonicalSlug": map[string]any{
			"type": "string", "pattern": `^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`,
		}, "objectFormat": enum("sha1", "sha256"),
	}, "provider", "numericId", "nodeId", "canonicalSlug", "objectFormat")
	identifier := waiverIdentifier()
	evidenceKind := map[string]any{
		"type": "string", "minLength": 3, "maxLength": 128,
		"pattern": `^[a-z0-9][a-z0-9./-]*$`,
	}
	semanticSubject := strictObject(map[string]any{
		"kind":   evidenceKind,
		"digest": digest,
	}, "kind", "digest")
	approver := strictObject(map[string]any{
		"identity":  identifier,
		"authority": identifier,
	}, "identity", "authority")
	control := map[string]any{
		"type": "string", "minLength": 10, "maxLength": 500,
		"pattern": `^[^*\x00-\x1f\x7f]+$`,
	}
	highSeverityException := strictObject(map[string]any{
		"id": identifier, "adapterId": identifier,
		"adapterVersion": identifier, "ruleId": identifier,
		"category": identifier, "semanticSubject": semanticSubject,
		"ruleEvidenceKind":     evidenceKind,
		"classification":       enum("non-exploitable"),
		"compensatingControls": arrayOf(control, 1, 32, true),
	}, "id", "adapterId", "adapterVersion", "ruleId", "category", "semanticSubject",
		"ruleEvidenceKind", "classification", "compensatingControls")
	waiverPolicy := strictObject(map[string]any{
		"maxValidityDays":        constValue(90),
		"authorizedApprovers":    arrayOf(approver, 0, 256, true),
		"highSeverityExceptions": arrayOf(highSeverityException, 0, 256, true),
	}, "maxValidityDays", "authorizedApprovers", "highSeverityExceptions")
	limits := strictObject(map[string]any{
		"timeoutMs": positiveInteger(), "terminationGraceMs": positiveInteger(),
		"maxOutputBytes": positiveInteger(), "maxFindings": positiveInteger(),
		"maxArgBytes": positiveInteger(), "maxTempBytes": positiveInteger(),
		"maxTempEntries": positiveInteger(),
	}, "timeoutMs", "terminationGraceMs", "maxOutputBytes", "maxFindings", "maxArgBytes", "maxTempBytes", "maxTempEntries")
	scopeKinds := enum("current-source", "pr-range", "full-history")
	config := strictObject(map[string]any{
		"kind": enum("security-guard/config"), "version": constValue(1),
		"profile": nonemptyString(), "network": enum("deny"), "lockFile": safePath,
		"adapterDefinitionPaths": arrayOf(safePath, 1, 8, true),
		"waiverFiles": arrayOf(map[string]any{
			"type": "string", "minLength": 32, "maxLength": 4096,
			"pattern": `^\.security-guard/waivers/[^/\\*?\[\]\x00-\x1f\x7f]+\.json$`,
		}, 0, 1000, true),
		"waiverPolicy":            waiverPolicy,
		"repository":              repository,
		"fullAdvisorySuiteSha256": digest,
		"subjectLimits": strictObject(map[string]any{
			"maxManifestEntries": positiveInteger(), "maxWorkflowFiles": positiveInteger(),
			"maxWorkflowBytes": positiveInteger(), "maxAggregateWorkflowBytes": positiveInteger(),
			"maxSourceFiles": positiveInteger(), "maxSourceBytes": positiveInteger(),
			"maxAggregateSourceBytes": positiveInteger(),
		}, "maxManifestEntries", "maxWorkflowFiles", "maxWorkflowBytes", "maxAggregateWorkflowBytes"),
		"adapters": arrayOf(strictObject(map[string]any{
			"id": enum("zizmor", "gitleaks"), "required": constValue(true),
			"category": enum("workflow-analysis", "secret-scanning"),
			"policy":   enum("absolute-zero"), "definitionPath": safePath,
			"scopes": arrayOf(scopeKinds, 1, 3, true), "limits": limits,
		}, "id", "required", "category", "policy", "definitionPath", "limits"), 1, 8, true),
	}, "kind", "version", "profile", "network", "lockFile", "adapterDefinitionPaths",
		"waiverFiles", "waiverPolicy", "repository", "subjectLimits", "adapters")

	platform := strictObject(map[string]any{
		"os": enum("darwin", "linux"), "arch": enum("arm64", "amd64"),
		"artifactUrl":    map[string]any{"type": "string", "pattern": "^https://"},
		"artifactSha256": digest, "archiveMember": safePath, "executablePath": safePath,
		"executableSha256": digest,
		"versionProbe": strictObject(map[string]any{
			"argv": map[string]any{"oneOf": []any{
				map[string]any{"const": []string{"--version"}},
				map[string]any{"const": []string{"version"}},
			}},
			"expectedStdout": enum("zizmor 1.32.0\n", "8.30.1\n"),
		}, "argv", "expectedStdout"),
	}, "os", "arch", "artifactUrl", "artifactSha256", "archiveMember", "executablePath", "executableSha256", "versionProbe")
	toolLock := strictObject(map[string]any{
		"kind": enum("security-guard/tool-lock"), "version": constValue(1),
		"tools": arrayOf(strictObject(map[string]any{
			"id": enum("zizmor", "gitleaks"), "provider": nonemptyString(),
			"version":   enum("1.32.0", "8.30.1"),
			"platforms": arrayOf(platform, 1, 4, true),
		}, "id", "provider", "version", "platforms"), 1, 8, true),
	}, "kind", "version", "tools")
	adapterPolicyFile := strictObject(map[string]any{
		"path": safePath, "sha256": digest,
		"role": enum("config", "historical-exceptions"),
	}, "path", "sha256", "role")
	adapterDefinition := strictObject(map[string]any{
		"kind": enum("security-guard/adapter-definition"), "version": constValue(1),
		"id": enum("zizmor", "gitleaks"), "protocolVersion": constValue(1),
		"native": strictObject(map[string]any{
			"toolId": enum("zizmor", "gitleaks"), "version": enum("1.32.0", "8.30.1"),
			"outputFormat": enum("json-v1", "json"), "cleanExitCode": constValue(0),
			"findingExitCode": enumInteger(1, 14),
		}, "toolId", "version", "outputFormat", "cleanExitCode", "findingExitCode"),
		"policyFiles":      arrayOf(adapterPolicyFile, 2, 2, true),
		"authorizedOwners": arrayOf(waiverIdentifier(), 1, 32, true),
	}, "kind", "version", "id", "protocolVersion", "native")
	event := strictObject(map[string]any{
		"kind": enum("security-guard/github-event"), "version": constValue(1),
		"repository": repository,
		"base":       objectID(),
		"candidate":  objectID(),
	}, "kind", "version", "repository", "base", "candidate")
	nullableIdentifier := map[string]any{
		"oneOf": []any{map[string]any{"type": "null"}, identifier},
	}
	waiver := strictObject(map[string]any{
		"kind": enum("security-guard/durable-waiver"), "version": constValue(1),
		"id": identifier, "grantType": enum("durable-trusted-base"),
		"repository": repository,
		"adapterId": map[string]any{
			"type": "string", "minLength": 1, "maxLength": 128,
			"pattern": `^[a-z0-9][a-z0-9-]*$`,
		},
		"adapterVersion": map[string]any{
			"type": "string", "minLength": 1, "maxLength": 128,
			"pattern": `^[A-Za-z0-9][A-Za-z0-9._+-]*$`,
		},
		"ruleId": map[string]any{
			"type": "string", "minLength": 1, "maxLength": 128,
			"pattern": `^[a-z0-9][a-z0-9-]*$`,
		},
		"category": map[string]any{
			"type": "string", "minLength": 1, "maxLength": 128,
			"pattern": `^[a-z0-9][a-z0-9-]*$`,
		},
		"fingerprint": digest, "semanticSubject": semanticSubject,
		"path": exactSafePath, "scope": arrayOf(exactSafePath, 1, 100000, true),
		"reviewedSubjectSha256": digest, "evidenceSha256": digest, "policyDigest": digest,
		"owner":    identifier,
		"approver": approver,
		"reason": map[string]any{
			"type": "string", "minLength": 20, "maxLength": 2000,
			"pattern": `^[^*\x00-\x1f\x7f]+$`,
		},
		"compensatingControls": arrayOf(control, 1, 32, true),
		"followUp": map[string]any{
			"type": "string", "minLength": 3, "maxLength": 128,
			"pattern": `^[A-Za-z0-9][A-Za-z0-9._-]{2,127}$`,
		},
		"issuedAt":             map[string]any{"type": "string", "format": "date-time"},
		"expiresAt":            map[string]any{"type": "string", "format": "date-time"},
		"highSeverityPolicyId": nullableIdentifier,
	}, "kind", "version", "id", "grantType", "repository", "adapterId",
		"adapterVersion", "ruleId", "category", "fingerprint", "semanticSubject",
		"path", "scope", "reviewedSubjectSha256", "policyDigest", "owner", "approver",
		"reason", "compensatingControls", "followUp", "issuedAt", "expiresAt",
		"highSeverityPolicyId")

	location := strictObject(map[string]any{
		"path": safePath, "startLine": positiveInteger(), "startColumn": positiveInteger(),
	}, "path", "startLine", "startColumn")
	identity := map[string]any{
		"oneOf": []any{
			strictObject(map[string]any{"kind": enum("zizmor/source"), "routeDigest": digest}, "kind", "routeDigest"),
			strictObject(map[string]any{"kind": enum("security-guard/policy-path"), "policyPath": safePath}, "kind", "policyPath"),
			strictObject(map[string]any{
				"kind": enum("gitleaks/secret"), "detector": map[string]any{
					"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,127}$",
				},
				"contextDigest": digest, "commit": objectID(),
			}, "kind", "detector", "contextDigest"),
		},
	}
	finding := strictObject(map[string]any{
		"kind": enum("security-guard/finding"), "version": constValue(1),
		"fingerprintVersion": constValue(1), "fingerprint": digest,
		"adapterId": enum("zizmor", "gitleaks", "security-guard"), "adapterVersion": nonemptyString(),
		"ruleId":     map[string]any{"type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,127}$"},
		"category":   enum("workflow-analysis", "secret-scanning", "policy-integrity"),
		"severity":   enum("critical", "high", "medium", "low", "note"),
		"confidence": enum("high", "medium", "low", "unknown"),
		"title":      nonemptyString(), "message": nonemptyString(),
		"locations": arrayOf(location, 1, 1024, false),
		"scope":     arrayOf(safePath, 1, 100000, true), "identity": identity,
		"evidence": strictObject(map[string]any{
			"kind": enum("redacted-normalized"), "sha256": digest,
		}, "kind", "sha256"),
		"helpUri": map[string]any{"type": []string{"string", "null"}},
		"ruleEvidence": map[string]any{"oneOf": []any{
			map[string]any{"type": "null"},
			strictObject(map[string]any{
				"kind": map[string]any{
					"type": "string", "minLength": 3, "maxLength": 128,
					"pattern": `^[a-z0-9][a-z0-9./-]*$`,
				},
				"semanticDigest": digest,
			}, "kind", "semanticDigest"),
		}},
		"comparisonState": enum("new"), "disposition": enum("blocking", "waived"),
		"waiver": map[string]any{"oneOf": []any{
			map[string]any{"type": "null"},
			waiverReference(),
		}},
	}, "kind", "version", "fingerprintVersion", "fingerprint", "adapterId",
		"adapterVersion", "ruleId", "category", "severity", "confidence", "title",
		"message", "locations", "scope", "identity", "evidence", "helpUri",
		"ruleEvidence", "comparisonState", "disposition", "waiver")

	diagnostic := strictObject(map[string]any{
		"id": nonemptyString(), "kind": nonemptyString(), "code": nonemptyString(), "message": nonemptyString(),
	}, "id", "kind", "code", "message")
	adapterResponse := strictObject(map[string]any{
		"kind": enum("security-guard/adapter-response"), "version": constValue(1),
		"requestDigest": digest,
		"adapter":       strictObject(map[string]any{"id": enum("zizmor", "gitleaks"), "version": enum("1")}, "id", "version"),
		"tool": strictObject(map[string]any{
			"id": enum("zizmor", "gitleaks"), "version": enum("1.32.0", "8.30.1"), "executableSha256": digest,
		}, "id", "version", "executableSha256"),
		"status":         enum("completed", "not-applicable", "error"),
		"scopeKind":      scopeKinds,
		"requestedScope": arrayOf(safePath, 0, 100000, true),
		"observedScope":  arrayOf(safePath, 0, 100000, true),
		"findings":       arrayOf(finding, 0, 100000, true),
		"diagnostics":    arrayOf(diagnostic, 0, 100000, false),
	}, "kind", "version", "requestDigest", "adapter", "tool", "status", "requestedScope", "observedScope", "findings", "diagnostics")

	run, runtimeIdentity := runSchema(digest, safePath, finding, diagnostic)
	errorSchema := errorSchemaDefinition(digest, runtimeIdentity, diagnostic)
	sarif := sarifSchemaDefinition(digest, safePath)
	summary := summarySchemaDefinition(digest)
	controlEvidence, audit := controlEvidenceSchemas()
	return map[string]map[string]any{
		"config": config, "tool-lock": toolLock, "adapter-definition": adapterDefinition,
		"event": event, "finding": finding, "adapter-response": adapterResponse,
		"run": run, "error": errorSchema, "sarif-2.1.0-profile": sarif,
		"summary": summary, "waiver": waiver,
		"control-evidence": controlEvidence, "audit": audit,
	}
}

func strictObject(properties map[string]any, required ...string) map[string]any {
	return map[string]any{
		"type": "object", "additionalProperties": false,
		"properties": properties, "required": required,
	}
}

func enum(values ...string) map[string]any { return map[string]any{"type": "string", "enum": values} }
func enumInteger(values ...int) map[string]any {
	return map[string]any{"type": "integer", "enum": values}
}
func constValue(value any) map[string]any { return map[string]any{"const": value} }
func nonemptyString() map[string]any      { return map[string]any{"type": "string", "minLength": 1} }
func positiveInteger() map[string]any     { return map[string]any{"type": "integer", "minimum": 1} }

func arrayOf(item map[string]any, minimum, maximum int, unique bool) map[string]any {
	return map[string]any{
		"type": "array", "items": item, "minItems": minimum,
		"maxItems": maximum, "uniqueItems": unique,
	}
}

func waiverReference() map[string]any {
	return strictObject(map[string]any{
		"id":        waiverIdentifier(),
		"expiresAt": map[string]any{"type": "string", "format": "date-time"},
		"owner":     waiverIdentifier(),
	}, "id", "expiresAt", "owner")
}

func waiverIdentifier() map[string]any {
	return map[string]any{
		"type": "string", "minLength": 3, "maxLength": 128,
		"pattern": `^[a-z0-9][a-z0-9._-]{2,127}$`,
	}
}

func externalControl() map[string]any {
	return strictObject(map[string]any{
		"id":     map[string]any{"type": "string", "pattern": "^[a-z][a-z0-9-]{0,127}$"},
		"status": enum("not-observed"),
	}, "id", "status")
}

func decision() map[string]any {
	return strictObject(map[string]any{
		"outcome":   enum("accepted", "accepted-with-waivers", "rejected", "error"),
		"authority": enum("local-advisory", "unavailable"),
		"counts": strictObject(map[string]any{
			"findings": map[string]any{"type": "integer", "minimum": 0},
			"blocking": map[string]any{"type": "integer", "minimum": 0},
			"waived":   map[string]any{"type": "integer", "minimum": 0},
			"legacy":   map[string]any{"type": "integer", "minimum": 0},
			"errors":   map[string]any{"type": "integer", "minimum": 0},
		}, "findings", "blocking", "waived", "legacy", "errors"),
		"blockingReferences": arrayOf(nonemptyString(), 0, 200000, true),
	}, "outcome", "authority", "counts", "blockingReferences")
}

func runSchema(digest, safePath, finding, diagnostic map[string]any) (map[string]any, map[string]any) {
	replacement := strictObject(map[string]any{
		"path": nonemptyString(), "version": map[string]any{"type": "string"},
		"sum": map[string]any{"type": "string"},
	}, "path", "version", "sum")
	module := strictObject(map[string]any{
		"path": nonemptyString(), "version": map[string]any{"type": "string"},
		"sum": map[string]any{"type": "string"}, "replacement": replacement,
	}, "path", "version", "sum")
	buildSetting := strictObject(map[string]any{
		"key":   enum("CGO_ENABLED", "GOARCH", "GOOS", "vcs", "vcs.modified", "vcs.revision", "vcs.time"),
		"value": map[string]any{"type": "string"},
	}, "key", "value")
	git := strictObject(map[string]any{
		"pathIdentity": nonemptyString(), "executableSha256": digest,
		"version":      map[string]any{"type": "string", "pattern": "^git version "},
		"objectFormat": enum("sha1", "sha256", "unresolved"),
		"trust":        enum("platform-root-owned-measured", "explicit-digest", "test-injected"),
	}, "pathIdentity", "executableSha256", "version", "objectFormat", "trust")
	runtimeIdentity := strictObject(map[string]any{
		"goVersion": nonemptyString(), "executableSha256": digest, "buildInfoSha256": digest, "mainModule": module,
		"dependencies":  arrayOf(module, 0, 10000, true),
		"buildSettings": arrayOf(buildSetting, 0, 16, true),
		"releaseBuilt":  map[string]any{"type": "boolean"}, "git": git,
	}, "goVersion", "executableSha256", "buildInfoSha256", "mainModule", "dependencies", "buildSettings", "releaseBuilt", "git")
	repository := strictObject(map[string]any{
		"provider": enum("github"), "numericId": nonemptyString(), "nodeId": nonemptyString(),
		"canonicalSlug": map[string]any{"type": "string", "pattern": `^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`},
		"objectFormat":  enum("sha1", "sha256"), "evidence": enum("policy-declared-local", "unverified-event"),
	}, "provider", "numericId", "nodeId", "canonicalSlug", "objectFormat", "evidence")
	schemaProperties := map[string]any{}
	for key, id := range IDs() {
		schemaProperties[key] = constValue(id)
	}
	schemaIDs := strictObject(schemaProperties,
		"adapterDefinition", "adapterResponse", "config", "error", "event",
		"finding", "run", "sarifProfile", "toolLock", "waiver")
	policyFile := strictObject(map[string]any{
		"path": safePath, "objectId": objectID(), "sha256": digest,
	}, "path", "objectId", "sha256")
	identity := strictObject(map[string]any{
		"repository": repository, "mode": enum("fast-staged", "full-ref", "ci"),
		"profile": nonemptyString(), "network": enum("deny"),
		"evaluationTime": map[string]any{"type": "string", "format": "date-time"},
		"candidate": strictObject(map[string]any{
			"kind": enum("index-tree", "commit"),
			"commit": map[string]any{"anyOf": []any{
				map[string]any{"type": "null"},
				objectID(),
			}},
			"contentDigest": digest, "tree": objectID(),
		}, "kind", "commit", "contentDigest", "tree"),
		"base":           objectID(),
		"mergeBase":      objectID(),
		"baseIsAncestor": map[string]any{"type": "boolean"},
		"virtualMerge":   map[string]any{"type": "null"}, "runtime": runtimeIdentity,
		"schemas": schemaIDs,
		"policy": strictObject(map[string]any{
			"sourceCommit": objectID(),
			"policyDigest": digest, "policyBundleDigest": digest,
			"files": arrayOf(policyFile, 3, 1018, true),
		}, "sourceCommit", "policyDigest", "policyBundleDigest", "files"),
	}, "repository", "mode", "profile", "network", "evaluationTime", "candidate", "base", "mergeBase", "baseIsAncestor", "virtualMerge", "runtime", "schemas", "policy")
	change := strictObject(map[string]any{
		"status": enum("A", "D", "M", "T"), "path": safePath,
		"oldMode":     map[string]any{"type": "string", "pattern": "^[0-9]{6}$"},
		"newMode":     map[string]any{"type": "string", "pattern": "^[0-9]{6}$"},
		"oldObjectId": objectID(), "newObjectId": objectID(),
	}, "status", "path", "oldMode", "newMode", "oldObjectId", "newObjectId")
	excluded := strictObject(map[string]any{
		"path": safePath, "reason": enum("unstaged", "untracked", "symlink", "gitlink"),
	}, "path", "reason")
	nullableDigest := map[string]any{"anyOf": []any{map[string]any{"type": "null"}, digest}}
	inputs := strictObject(map[string]any{
		"changeManifest": arrayOf(change, 0, 1000000, true), "manifestDigest": digest,
		"requestedScope":      arrayOf(safePath, 0, 100000, true),
		"excludedScope":       arrayOf(excluded, 0, 1000000, true),
		"excludedScopeDigest": digest, "lockDigest": digest,
		"environmentNames": arrayOf(map[string]any{
			"type": "string", "pattern": "^[A-Z][A-Z0-9_]{0,63}$",
		}, 0, 32, true),
		"externalEventDigest": nullableDigest,
		"indexSha256Before":   nullableDigest, "indexSha256After": nullableDigest,
		"statusSnapshotDigest": nullableDigest,
	}, "changeManifest", "manifestDigest", "requestedScope", "excludedScope", "excludedScopeDigest", "lockDigest", "environmentNames", "externalEventDigest", "indexSha256Before", "indexSha256After", "statusSnapshotDigest")
	adapter := strictObject(map[string]any{
		"id": enum("zizmor", "gitleaks"), "protocolVersion": constValue(1),
		"executableSha256": map[string]any{"anyOf": []any{digest, constValue("unresolved")}},
		"toolVersion":      enum("1.32.0", "8.30.1"),
		"requestDigest":    digest, "argvDigest": digest,
		"timeoutMs": positiveInteger(), "network": enum("deny"),
		"scopeKind":       enum("current-source", "pr-range", "full-history"),
		"requestedScope":  arrayOf(safePath, 0, 100000, true),
		"observedScope":   arrayOf(safePath, 0, 100000, true),
		"status":          enum("completed", "not-applicable", "error"),
		"diagnosticCodes": arrayOf(nonemptyString(), 0, 100000, true),
		"tempObservation": enum("best-effort-advisory"),
	}, "id", "protocolVersion", "executableSha256", "toolVersion", "argvDigest", "timeoutMs", "network", "requestedScope", "observedScope", "status", "diagnosticCodes", "tempObservation")
	comparison := strictObject(map[string]any{
		"policy":  enum("absolute-zero"),
		"active":  map[string]any{"type": "integer", "minimum": 0},
		"waived":  map[string]any{"type": "integer", "minimum": 0},
		"legacy":  constValue(0),
		"waivers": arrayOf(waiverReference(), 0, 100000, true),
	}, "policy", "active", "waived", "legacy", "waivers")
	run := strictObject(map[string]any{
		"kind": enum("security-guard/run"), "version": constValue(1), "runDigest": digest,
		"identity": identity, "inputs": inputs, "adapters": arrayOf(adapter, 1, 8, false),
		"findings": arrayOf(finding, 0, 100000, true), "comparison": comparison,
		"externalControls": arrayOf(externalControl(), 7, 7, true),
		"errors":           arrayOf(diagnostic, 0, 100000, true), "decision": decision(),
		"artifacts": map[string]any{"type": "array", "maxItems": 0},
	}, "kind", "version", "runDigest", "identity", "inputs", "adapters", "findings", "comparison", "externalControls", "errors", "decision", "artifacts")
	return run, runtimeIdentity
}

func errorSchemaDefinition(digest, runtimeIdentity, diagnostic map[string]any) map[string]any {
	identity := strictObject(map[string]any{
		"runtime":    map[string]any{"anyOf": []any{runtimeIdentity, constValue("unresolved")}},
		"repository": constValue("unresolved"), "policy": constValue("unresolved"),
		"subject": constValue("unresolved"),
	}, "runtime", "repository", "policy", "subject")
	return strictObject(map[string]any{
		"kind": enum("security-guard/error"), "version": constValue(1), "runDigest": digest,
		"command":  enum("doctor", "scan-fast", "scan-full", "scan-ci", "canary", "unknown"),
		"identity": identity, "externalControls": arrayOf(externalControl(), 7, 7, true),
		"errors": arrayOf(diagnostic, 1, 1, true), "decision": decision(),
	}, "kind", "version", "runDigest", "command", "identity", "externalControls", "errors", "decision")
}

func summarySchemaDefinition(digest map[string]any) map[string]any {
	digestOrUnresolved := map[string]any{
		"anyOf": []any{digest, constValue("unresolved")},
	}
	scope := strictObject(map[string]any{
		"count":  map[string]any{"type": "integer", "minimum": 0, "maximum": 1_000_000},
		"digest": digest,
	}, "count", "digest")
	subject := strictObject(map[string]any{
		"scope":          enum("repository-policy", "canary-fixtures", "staged", "full-ref", "unresolved"),
		"rootDigest":     digestOrUnresolved,
		"resolvedRef":    objectID(),
		"requestedScope": scope,
		"observedScope":  scope,
	}, "scope", "rootDigest", "requestedScope", "observedScope")
	version := map[string]any{
		"type": "string", "minLength": 1, "maxLength": 200,
		"pattern": `^[^\x00-\x1f\x7f/\\]*$`,
	}
	executable := strictObject(map[string]any{
		"id":      enum("security-guard", "git", "zizmor", "gitleaks"),
		"version": version, "executableSha256": map[string]any{
			"anyOf": []any{digest, constValue("unresolved")},
		},
		"trustSource": enum(
			"release-binary", "development-binary", "trusted-offline-lock",
			"platform-root-owned-measured", "explicit-digest", "test-injected",
			"unresolved",
		),
	}, "id", "version", "executableSha256", "trustSource")
	identity := strictObject(map[string]any{
		"guard": executable,
		"tools": arrayOf(executable, 0, 3, true),
	}, "guard", "tools")
	counts := strictObject(map[string]any{
		"findings": map[string]any{"type": "integer", "minimum": 0, "maximum": 1_000_000},
		"blocking": map[string]any{"type": "integer", "minimum": 0, "maximum": 1_000_000},
		"waived":   map[string]any{"type": "integer", "minimum": 0, "maximum": 1_000_000},
		"legacy":   map[string]any{"type": "integer", "minimum": 0, "maximum": 1_000_000},
		"errors":   map[string]any{"type": "integer", "minimum": 0, "maximum": 1_000_000},
	}, "findings", "blocking", "waived", "legacy", "errors")
	summaryFinding := strictObject(map[string]any{
		"ruleId": map[string]any{
			"type": "string", "minLength": 1, "maxLength": 128,
			"pattern": "^[a-z0-9][a-z0-9-]{0,127}$",
		},
		"fingerprint": digest,
		"disposition": enum("blocking", "waived"),
	}, "ruleId", "fingerprint", "disposition")
	diagnosticCode := map[string]any{
		"type": "string", "minLength": 1, "maxLength": 128,
		"pattern": "^[a-z0-9][a-z0-9-]{0,127}$",
	}
	ordered := func(items []any) map[string]any {
		return map[string]any{
			"type": "array", "prefixItems": items, "items": false, "minItems": len(items),
		}
	}
	canaryCases := ordered([]any{
		strictObject(map[string]any{
			"id": constValue("clean"), "outcome": constValue("accepted"),
		}, "id", "outcome"),
		strictObject(map[string]any{
			"id": constValue("known-bad"), "outcome": constValue("rejected"),
			"ruleId":      enum("dangerous-triggers", "harmless-security-canary", "security-guard-canary"),
			"fingerprint": digest,
		}, "id", "outcome", "ruleId", "fingerprint"),
		strictObject(map[string]any{
			"id": constValue("failure"), "outcome": constValue("error"),
			"errorCode": constValue("process-spawn-failed"),
		}, "id", "outcome", "errorCode"),
	})
	controlIDs := []string{
		"codeql", "dependabot", "dependency-review", "protected-environment",
		"provenance-attestation", "repository-ruleset", "secret-protection",
	}
	controls := make([]any, 0, len(controlIDs))
	for _, id := range controlIDs {
		controls = append(controls, strictObject(map[string]any{
			"id": constValue(id), "status": constValue("not-observed"),
		}, "id", "status"))
	}
	limitation := enum(
		"local-advisory-only",
		"no-authoritative-enforcement",
		"no-provider-authentication",
		"no-operating-system-sandbox",
		"external-controls-not-observed",
		"sarif-rerun-is-a-separate-observation",
	)
	summary := strictObject(map[string]any{
		"kind": enum("security-guard/summary"), "version": constValue(1),
		"command":   enum("doctor", "canary", "scan-fast", "scan-full", "unknown"),
		"authority": enum("local-advisory", "unavailable"),
		"decision":  enum("accepted", "accepted-with-waivers", "rejected", "error"),
		"exitCode":  enumInteger(0, 1, 2),
		"subject":   subject, "identity": identity, "counts": counts,
		"findings":    arrayOf(summaryFinding, 0, 128, true),
		"diagnostics": arrayOf(diagnosticCode, 0, 64, true),
		"truncated": strictObject(map[string]any{
			"findings":    map[string]any{"type": "boolean"},
			"diagnostics": map[string]any{"type": "boolean"},
		}, "findings", "diagnostics"),
		"limitations":      arrayOf(limitation, 6, 6, true),
		"externalControls": ordered(controls),
		"evidenceDigest":   digest, "runDigest": digest,
		"passed":           constValue(true),
		"candidateScanned": constValue(false),
		"cases":            canaryCases,
	}, "kind", "version", "command", "authority", "decision", "exitCode",
		"subject", "identity", "counts", "findings", "diagnostics", "truncated",
		"limitations", "externalControls", "evidenceDigest", "runDigest")
	matches := func(props map[string]any) map[string]any {
		return map[string]any{"properties": props}
	}
	summary["oneOf"] = []any{
		matches(map[string]any{
			"exitCode": constValue(0), "decision": enum("accepted", "accepted-with-waivers"),
			"authority": constValue("local-advisory"), "command": enum("doctor", "canary", "scan-fast", "scan-full"),
		}),
		matches(map[string]any{
			"exitCode": constValue(1), "decision": constValue("rejected"),
			"authority": constValue("local-advisory"), "command": enum("scan-fast", "scan-full"),
		}),
		matches(map[string]any{"exitCode": constValue(2), "decision": constValue("error")}),
	}
	summary["if"] = matches(map[string]any{"command": constValue("canary"), "exitCode": constValue(0)})
	summary["then"] = map[string]any{"required": []string{"passed", "candidateScanned", "cases"}}
	summary["else"] = matches(map[string]any{"passed": false, "candidateScanned": false, "cases": false})
	return summary
}

func sarifSchemaDefinition(digest, safePath map[string]any) map[string]any {
	rule := strictObject(map[string]any{
		"id":               nonemptyString(),
		"shortDescription": strictObject(map[string]any{"text": nonemptyString()}, "text"),
		"helpUri":          map[string]any{"type": "string"},
		"properties":       strictObject(map[string]any{"category": nonemptyString()}, "category"),
	}, "id", "shortDescription", "properties")
	location := strictObject(map[string]any{
		"physicalLocation": strictObject(map[string]any{
			"artifactLocation": strictObject(map[string]any{"uri": nonemptyString()}, "uri"),
			"region": strictObject(map[string]any{
				"startLine": positiveInteger(), "startColumn": positiveInteger(),
			}, "startLine", "startColumn"),
		}, "artifactLocation", "region"),
	}, "physicalLocation")
	suppression := strictObject(map[string]any{
		"kind": enum("external"), "status": enum("accepted"),
		"properties": strictObject(map[string]any{
			"waiverId":  waiverIdentifier(),
			"expiresAt": map[string]any{"type": "string", "format": "date-time"},
			"owner":     waiverIdentifier(),
		}, "waiverId", "expiresAt", "owner"),
	}, "kind", "status", "properties")
	result := strictObject(map[string]any{
		"ruleId": nonemptyString(), "level": enum("error", "warning", "note"),
		"message":             strictObject(map[string]any{"text": nonemptyString()}, "text"),
		"locations":           arrayOf(location, 1, 1024, false),
		"partialFingerprints": strictObject(map[string]any{"securityGuardFingerprint": digest}, "securityGuardFingerprint"),
		"properties": strictObject(map[string]any{
			"category": nonemptyString(), "comparisonState": enum("new"),
			"disposition": enum("blocking", "waived"),
		}, "category", "comparisonState", "disposition"),
		"suppressions": arrayOf(suppression, 1, 1, false),
	}, "ruleId", "level", "message", "locations", "partialFingerprints", "properties")
	notification := strictObject(map[string]any{
		"level":      enum("error"),
		"descriptor": strictObject(map[string]any{"id": nonemptyString()}, "id"),
		"message":    strictObject(map[string]any{"text": nonemptyString()}, "text"),
	}, "level", "descriptor", "message")
	invocationProperties := strictObject(map[string]any{
		"runDigest": digest, "decision": enum("accepted", "accepted-with-waivers", "rejected", "error"),
		"authority": enum("local-advisory", "unavailable"),
	}, "runDigest", "decision", "authority")
	counts := decision()["properties"].(map[string]any)["counts"]
	adapter := strictObject(map[string]any{
		"id": enum("zizmor", "gitleaks"), "protocolVersion": constValue(1),
		"executableSha256": map[string]any{"anyOf": []any{digest, constValue("unresolved")}},
		"toolVersion":      enum("1.32.0", "8.30.1"),
		"requestDigest":    digest, "argvDigest": digest,
		"timeoutMs": positiveInteger(), "network": enum("deny"),
		"scopeKind":      enum("current-source", "pr-range", "full-history"),
		"requestedScope": arrayOf(safePath, 0, 100000, true),
		"observedScope":  arrayOf(safePath, 0, 100000, true),
		"status":         enum("completed", "not-applicable", "error"),
		"diagnosticCodes": arrayOf(
			nonemptyString(), 0, 100000, true,
		),
		"tempObservation": enum("best-effort-advisory"),
	}, "id", "protocolVersion", "executableSha256", "toolVersion", "argvDigest",
		"timeoutMs", "network", "requestedScope", "observedScope", "status",
		"diagnosticCodes", "tempObservation")
	runProperties := strictObject(map[string]any{
		"runDigest": digest, "decision": enum("accepted", "accepted-with-waivers", "rejected", "error"),
		"authority":           enum("local-advisory", "unavailable"),
		"findingFingerprints": arrayOf(digest, 0, 100000, true),
		"waiverIds":           arrayOf(waiverIdentifier(), 0, 100000, true),
		"counts":              counts, "externalControls": arrayOf(externalControl(), 7, 7, true),
		"errorCodes": arrayOf(nonemptyString(), 0, 100000, true),
		"adapters":   arrayOf(adapter, 1, 8, false),
	}, "runDigest", "decision", "authority", "findingFingerprints", "waiverIds",
		"counts", "externalControls", "errorCodes")
	run := strictObject(map[string]any{
		"tool": strictObject(map[string]any{
			"driver": strictObject(map[string]any{
				"name": constValue("security-guard"), "version": nonemptyString(),
				"rules": arrayOf(rule, 0, 100000, true),
			}, "name", "version", "rules"),
		}, "driver"),
		"invocations": arrayOf(strictObject(map[string]any{
			"executionSuccessful":        map[string]any{"type": "boolean"},
			"toolExecutionNotifications": arrayOf(notification, 0, 100000, false),
			"properties":                 invocationProperties,
		}, "executionSuccessful", "toolExecutionNotifications", "properties"), 1, 1, false),
		"results": arrayOf(result, 0, 100000, false), "properties": runProperties,
	}, "tool", "invocations", "results", "properties")
	return strictObject(map[string]any{
		"version": enum("2.1.0"),
		"$schema": constValue("https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json"),
		"runs":    arrayOf(run, 1, 1, false),
	}, "version", "$schema", "runs")
}

func objectID() map[string]any {
	return map[string]any{"type": "string", "pattern": "^([a-f0-9]{40}|[a-f0-9]{64})$"}
}
