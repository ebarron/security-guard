package guard

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"path"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ebarron/security-guard/schemas"
	"golang.org/x/text/unicode/norm"
)

var publicMessages = map[string]string{
	"absolute-path-required":                  "A required path is not absolute.",
	"adapter-definition-mismatch":             "The trusted adapter definition is incompatible.",
	"adapter-policy-mismatch":                 "Trusted adapter policy bytes do not match their definition.",
	"aggregate-workflow-limit":                "Workflow input exceeds the aggregate byte limit.",
	"aggregate-source-limit":                  "Source input exceeds the aggregate byte limit.",
	"ancestry-unavailable":                    "Commit ancestry could not be determined.",
	"arg-limit-exceeded":                      "Adapter arguments exceed the trusted byte limit.",
	"authoritative-prerequisites-unavailable": "Authoritative CI is unavailable because provider-authenticated acquisition and an operating-system sandbox are not implemented.",
	"candidate-event-mismatch":                "Candidate identity does not match supplied event evidence.",
	"candidate-tree-unavailable":              "The exact candidate tree is unavailable.",
	"commit-mismatch":                         "A commit did not resolve to the exact supplied identity.",
	"config-event-mismatch":                   "Repository policy does not match supplied event evidence.",
	"concurrent-head-change":                  "Trusted HEAD changed while the exact-ref scan was evaluated.",
	"concurrent-index-change":                 "The original Git index changed while the staged snapshot was captured.",
	"concurrent-worktree-change":              "The worktree or object boundary changed while the staged snapshot was evaluated.",
	"duplicate-fingerprint":                   "Normalization produced duplicate finding fingerprints.",
	"duplicate-json-key":                      "A trusted JSON document contains a duplicate key.",
	"duplicate-normalized-key":                "JSON keys collide after Unicode normalization.",
	"duplicate-option":                        "An option was provided more than once.",
	"duplicate-path":                          "Git paths contain a duplicate or normalization collision.",
	"event-file-insecure":                     "Supplied event evidence has insecure file metadata.",
	"event-file-inside-repository":            "Supplied event evidence must be outside the repository.",
	"event-file-missing":                      "CI event evidence is unavailable.",
	"evidence-redaction-failed":               "Public evidence failed the final allowlist check.",
	"finding-limit-exceeded":                  "Adapter findings exceed the trusted limit.",
	"forbidden-env-override":                  "Security-guard environment executable overrides are forbidden.",
	"forbidden-git-environment":               "A Git invocation requested a forbidden environment override.",
	"forbidden-git-config-argument":           "A Git invocation requested a forbidden configuration override.",
	"forbidden-runtime-environment":           "A host variable that can alter process loading or Git behavior is forbidden.",
	"git-bootstrap-insecure":                  "The Git bootstrap executable failed trust checks.",
	"git-bootstrap-unsupported":               "This platform has no supported Git bootstrap path.",
	"git-digest-required":                     "Authoritative invocation requires the trusted Git SHA-256.",
	"git-metadata-boundary-changed":           "Repository Git metadata changed during evaluation.",
	"git-metadata-boundary-invalid":           "Repository Git metadata paths are unsafe or ambiguous.",
	"git-executable-config":                   "Repository-local Git configuration could execute a subprocess.",
	"git-object-closure-limit":                "The verified Git object closure exceeds its safety bound.",
	"git-object-format-mismatch":              "The repository object format is unsupported or mismatched.",
	"git-object-integrity":                    "Git object bytes do not match their claimed object identity.",
	"git-object-malformed":                    "A verified Git object has malformed structure.",
	"git-object-size-limit":                   "A Git object exceeds its trusted byte limit.",
	"git-object-unavailable":                  "A required Git object could not be read safely.",
	"git-output-invalid":                      "Git emitted incompatible machine output.",
	"git-replacement-metadata":                "Repository replacement, graft, or alternate object metadata is present.",
	"git-tree-malformed":                      "The exact candidate tree could not be parsed safely.",
	"head-unavailable":                        "HEAD is not an available commit.",
	"gitleaks-config-invalid":                 "The trusted Gitleaks configuration is incompatible.",
	"gitleaks-execution-failed":               "Gitleaks execution failed.",
	"gitleaks-exit-output-mismatch":           "Gitleaks exit status and machine output disagree.",
	"gitleaks-finding-invalid":                "Gitleaks emitted an incompatible finding.",
	"gitleaks-history-policy-invalid":         "The historical Gitleaks exception policy is invalid or expired.",
	"gitleaks-malformed-output":               "Gitleaks emitted malformed machine output.",
	"gitleaks-path-outside-subject":           "Gitleaks emitted a path outside the requested subject.",
	"gitleaks-redaction-failed":               "Gitleaks emitted unredacted secret evidence.",
	"gitleaks-scope-mismatch":                 "Gitleaks emitted a finding outside the requested history scope.",
	"index-copy-failed":                       "The Git index could not be copied to private storage.",
	"index-size-limit":                        "The Git index exceeds the trusted size limit.",
	"index-unmerged":                          "The Git index contains unresolved entries.",
	"index-write-failed":                      "The copied Git index could not be captured as an immutable tree.",
	"invalid-ci-identity":                     "CI scans require exact base, candidate, event, Git path, and Git digest identities.",
	"invalid-commit-id":                       "A commit identity is not a lowercase 40-character SHA-1.",
	"invalid-evaluation-time":                 "Evaluation time is not a canonical UTC instant.",
	"invalid-fast-scope":                      "Fast scans require exactly the staged index scope.",
	"invalid-full-identity":                   "Full scans require one exact lowercase commit in --ref.",
	"invalid-format":                          "Output format must be human, json, or sarif.",
	"invalid-json":                            "A trusted document is not valid JSON.",
	"invalid-tree-id":                         "Git returned an invalid tree identity.",
	"invalid-utf8":                            "Trusted input is not valid UTF-8.",
	"manifest-entry-limit":                    "Candidate changes exceed the trusted manifest entry limit.",
	"merge-base-ambiguous":                    "More than one merge base exists and virtual merge is unsupported.",
	"merge-base-unavailable":                  "A unique merge base is unavailable.",
	"missing-history":                         "Required commit history is unavailable.",
	"missing-option-value":                    "A command option is missing its value.",
	"non-finite-number":                       "Canonical JSON cannot contain non-finite numbers.",
	"non-nfc-path":                            "A Git path is not already Unicode NFC.",
	"partial-scope":                           "The adapter did not observe the exact requested scope.",
	"path-too-long":                           "A Git path exceeds the trusted byte limit.",
	"platform-not-locked":                     "The required tool is not locked for this platform.",
	"policy-path-mismatch":                    "The adapter definition path does not match trusted configuration.",
	"process-output-limit":                    "A required process exceeded its output limit.",
	"process-spawn-failed":                    "A required process could not be executed.",
	"process-temp-limit":                      "A required process exceeded its temporary-storage limit.",
	"process-timeout":                         "A required process exceeded its wall deadline.",
	"process-tree-not-clean":                  "A required process left a live descendant.",
	"repository-root-missing":                 "Repository root is unavailable.",
	"repository-root-unsafe":                  "Repository root is ambiguous or traverses a symbolic link.",
	"runtime-bundle-unavailable":              "Runtime release identity could not be resolved.",
	"sarif-conformance-failed":                "SARIF output failed offline conformance validation.",
	"schema-validation-failed":                "A trusted document failed strict schema validation.",
	"staged-blob-unavailable":                 "A staged blob is unavailable.",
	"staged-entry-unavailable":                "A staged object is unavailable.",
	"summary-exit-mismatch":                   "Summary decision does not agree with its process exit.",
	"summary-output-limit":                    "Summary output exceeds its fixed byte limit.",
	"summary-validation-failed":               "Summary output failed its fixed schema or semantic contract.",
	"source-count-limit":                      "Source input exceeds the trusted file-count limit.",
	"source-file-limit":                       "A source input exceeds the per-file byte limit.",
	"temp-entry-limit":                        "Temporary storage contains too many entries.",
	"tool-cache-insecure":                     "The tool cache failed ownership or permission checks.",
	"tool-checksum-mismatch":                  "The locked executable checksum does not match.",
	"tool-copy-mismatch":                      "The private executable copy failed verification.",
	"tool-missing":                            "The locked executable is not present.",
	"tool-not-locked":                         "A configured adapter has no matching locked tool.",
	"tool-lock-mismatch":                      "Configured adapters and locked tools do not match.",
	"tool-not-executable":                     "The locked executable metadata is unsafe.",
	"tool-path-escape":                        "The locked executable path escapes the tool cache.",
	"tool-root-missing":                       "The fixed tool cache is unavailable.",
	"tool-version-mismatch":                   "The locked executable reported an incompatible version.",
	"tree-unavailable":                        "A required Git tree is unavailable.",
	"trusted-blob-unavailable":                "A trusted Git blob is unavailable.",
	"trusted-file-unavailable":                "A trusted regular file is unavailable.",
	"unexpected-error":                        "An unexpected internal error occurred.",
	"unsafe-path":                             "A path is not a safe repository-relative NFC path.",
	"unsupported-command":                     "The command is not implemented by this prototype.",
	"unsupported-format":                      "The requested format is unsupported for this command.",
	"unsupported-option":                      "The option is not implemented by this prototype.",
	"unsupported-platform":                    "The current platform is not supported.",
	"unsupported-scan-mode":                   "The scan mode is not implemented by this prototype.",
	"unsupported-workflow-object":             "A workflow path is not a supported regular tracked file.",
	"unsupported-workflow-type":               "A workflow path is not a regular Git blob.",
	"unsupported-source-object":               "A source path has an unsupported Git object type.",
	"usage":                                   "Command usage is invalid.",
	"version-probe-failed":                    "The locked executable version probe failed.",
	"waiver-approval-unauthorized":            "A trusted waiver has no authorized approver.",
	"waiver-class-forbidden":                  "A trusted waiver targets a forbidden finding class.",
	"waiver-conflict":                         "Trusted waivers conflict for the same finding.",
	"waiver-content-invalid":                  "A trusted waiver contains unsafe or unbounded content.",
	"waiver-duplicate":                        "Trusted waivers contain a duplicate waiver identity.",
	"waiver-path-invalid":                     "A trusted waiver path or scope is invalid.",
	"waiver-policy-mismatch":                  "A trusted waiver does not bind the governing policy.",
	"waiver-repository-mismatch":              "A trusted waiver does not bind the configured repository.",
	"waiver-validity-invalid":                 "A trusted waiver has an invalid or overlong validity period.",
	"workflow-count-limit":                    "Workflow input exceeds the trusted file-count limit.",
	"workflow-file-limit":                     "A workflow input exceeds the per-file byte limit.",
	"working-diff-unavailable":                "The working-tree exclusion boundary is unavailable.",
	"working-tree-not-clean":                  "Exact-ref full scans require a clean index and worktree.",
	"working-tree-status-unavailable":         "The exact index and worktree state could not be verified.",
	"zizmor-execution-failed":                 "Zizmor execution failed.",
	"zizmor-exit-output-mismatch":             "Zizmor exit status and machine output disagree.",
	"zizmor-finding-invalid":                  "Zizmor emitted an incompatible finding.",
	"zizmor-ignore-observed":                  "Zizmor reported an ignored finding under no-ignore policy.",
	"zizmor-incompatible-output":              "Zizmor emitted an unsupported output contract.",
	"zizmor-location-invalid":                 "Zizmor emitted an invalid location.",
	"zizmor-malformed-output":                 "Zizmor emitted malformed machine output.",
	"zizmor-path-outside-subject":             "Zizmor emitted a path outside the subject.",
	"zizmor-primary-location-ambiguous":       "Zizmor emitted more than one primary finding location.",
	"zizmor-primary-location-missing":         "Zizmor emitted no primary finding location.",
	"zizmor-region-invalid":                   "Zizmor emitted an invalid source region.",
	"zizmor-rule-id-invalid":                  "Zizmor emitted an invalid rule identifier.",
	"zizmor-severity-invalid":                 "Zizmor emitted an unknown severity.",
	"zizmor-unrequested-path":                 "Zizmor emitted a finding outside requested scope.",
}

var secretLikePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(?:^|[^a-z0-9])gh[pousr]_[a-z0-9]{12,}`),
	regexp.MustCompile(`(?i)(?:^|[^a-z0-9])github_pat_[a-z0-9_]{12,}`),
	regexp.MustCompile(`(?i)(?:^|[^a-z0-9])bearer[ \t]+[a-z0-9._~+/=-]{10,}`),
	regexp.MustCompile(`(?:^|[^A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?:[^A-Z0-9]|$)`),
	regexp.MustCompile(`(?i)(?:^|[^a-z0-9])xox[baprs]-[a-z0-9-]{10,}`),
	regexp.MustCompile(`(?i)(?:^|[^a-z0-9])sk_(?:live|test)_[a-z0-9]{10,}`),
	regexp.MustCompile(`(?i)\b(?:api[_-]?(?:key|token)|access[_-]?token|secret[_-]?token|client[_-]?secret)\s*[:=]\s*["']?[a-z0-9._~+/=-]{8,}`),
	regexp.MustCompile(`(?i)-----BEGIN[ A-Z0-9_-]*PRIVATE KEY-----`),
	regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:[^A-Za-z0-9_-]|$)`),
}

var encodedTokenCandidatePattern = regexp.MustCompile(`[A-Za-z0-9+/_=-]{16,}`)

type GuardError struct {
	Kind string
	Code string
}

func (e *GuardError) Error() string {
	if message, ok := publicMessages[e.Code]; ok {
		return message
	}
	return "An unrecognized internal error occurred."
}

func fail(kind, code string) error { return &GuardError{Kind: kind, Code: code} }

func AsGuardError(err error) *GuardError {
	var target *GuardError
	if errors.As(err, &target) {
		return target
	}
	return &GuardError{Kind: "execution", Code: "unexpected-error"}
}

func ErrorRecord(err error) GuardErrorRecord {
	guardErr := AsGuardError(err)
	return GuardErrorRecord{
		ID:      "error:" + guardErr.Kind + ":" + guardErr.Code,
		Kind:    guardErr.Kind,
		Code:    guardErr.Code,
		Message: guardErr.Error(),
	}
}

func SHA256(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}

func DigestJSON(value any) (string, error) {
	data, err := CanonicalJSON(value)
	if err != nil {
		return "", err
	}
	return SHA256(data), nil
}

func ParseJSONStrict(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, fail("parser", "invalid-utf8")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	value, err := strictValue(decoder)
	if err != nil {
		var guardErr *GuardError
		if errors.As(err, &guardErr) {
			return nil, guardErr
		}
		return nil, fail("parser", "invalid-json")
	}
	if token, err := decoder.Token(); err != io.EOF || token != nil {
		return nil, fail("parser", "invalid-json")
	}
	return value, nil
}

func strictValue(decoder *json.Decoder) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	switch typed := token.(type) {
	case json.Delim:
		switch typed {
		case '{':
			object := map[string]any{}
			normalized := map[string]struct{}{}
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyToken.(string)
				if !ok {
					return nil, fail("parser", "invalid-json")
				}
				if _, exists := object[key]; exists {
					return nil, fail("parser", "duplicate-json-key")
				}
				nfc := norm.NFC.String(key)
				if _, exists := normalized[nfc]; exists {
					return nil, fail("parser", "duplicate-normalized-key")
				}
				normalized[nfc] = struct{}{}
				value, err := strictValue(decoder)
				if err != nil {
					return nil, err
				}
				object[key] = value
			}
			if end, err := decoder.Token(); err != nil || end != json.Delim('}') {
				return nil, fail("parser", "invalid-json")
			}
			return object, nil
		case '[':
			array := []any{}
			for decoder.More() {
				value, err := strictValue(decoder)
				if err != nil {
					return nil, err
				}
				array = append(array, value)
			}
			if end, err := decoder.Token(); err != nil || end != json.Delim(']') {
				return nil, fail("parser", "invalid-json")
			}
			return array, nil
		default:
			return nil, fail("parser", "invalid-json")
		}
	default:
		return token, nil
	}
}

func DecodeStrict[T any](data []byte) (T, error) {
	var zero T
	value, err := ParseJSONStrict(data)
	if err != nil {
		return zero, err
	}
	normalized, err := json.Marshal(value)
	if err != nil {
		return zero, fail("parser", "invalid-json")
	}
	decoder := json.NewDecoder(bytes.NewReader(normalized))
	decoder.DisallowUnknownFields()
	var output T
	if err := decoder.Decode(&output); err != nil {
		return zero, fail("config", "schema-validation-failed")
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return zero, fail("config", "schema-validation-failed")
	}
	return output, nil
}

func DecodeSchemaStrict[T any](schemaName string, data []byte) (T, error) {
	var zero T
	value, err := ParseJSONStrict(data)
	if err != nil {
		return zero, err
	}
	if err := schemas.Validate(schemaName, value); err != nil {
		return zero, fail("config", "schema-validation-failed")
	}
	return DecodeStrict[T](data)
}

func CanonicalJSON(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, fail("evidence", "unsupported-json-value")
	}
	parsed, err := ParseJSONStrict(raw)
	if err != nil {
		return nil, err
	}
	var output bytes.Buffer
	if err := writeCanonical(&output, parsed); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func writeCanonical(output *bytes.Buffer, value any) error {
	switch typed := value.(type) {
	case nil:
		output.WriteString("null")
	case bool:
		if typed {
			output.WriteString("true")
		} else {
			output.WriteString("false")
		}
	case string:
		encoded, _ := json.Marshal(norm.NFC.String(typed))
		output.Write(encoded)
	case json.Number:
		text := typed.String()
		if strings.ContainsAny(text, ".eE") {
			number, err := strconv.ParseFloat(text, 64)
			if err != nil || math.IsInf(number, 0) || math.IsNaN(number) {
				return fail("evidence", "non-finite-number")
			}
			output.WriteString(strconv.FormatFloat(number, 'g', -1, 64))
		} else {
			if _, err := strconv.ParseInt(text, 10, 64); err != nil {
				if _, unsignedErr := strconv.ParseUint(text, 10, 64); unsignedErr != nil {
					return fail("evidence", "non-finite-number")
				}
			}
			output.WriteString(text)
		}
	case []any:
		output.WriteByte('[')
		for index, entry := range typed {
			if index > 0 {
				output.WriteByte(',')
			}
			if err := writeCanonical(output, entry); err != nil {
				return err
			}
		}
		output.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(typed))
		original := map[string]string{}
		for key := range typed {
			nfc := norm.NFC.String(key)
			if _, exists := original[nfc]; exists {
				return fail("evidence", "duplicate-normalized-key")
			}
			original[nfc] = key
			keys = append(keys, nfc)
		}
		sort.Strings(keys)
		output.WriteByte('{')
		for index, key := range keys {
			if index > 0 {
				output.WriteByte(',')
			}
			encoded, _ := json.Marshal(key)
			output.Write(encoded)
			output.WriteByte(':')
			if err := writeCanonical(output, typed[original[key]]); err != nil {
				return err
			}
		}
		output.WriteByte('}')
	default:
		return fail("evidence", "unsupported-json-value")
	}
	return nil
}

func SafeRepositoryPath(value string) (string, error) {
	if !utf8.ValidString(value) {
		return "", fail("parser", "invalid-utf8")
	}
	if !norm.NFC.IsNormalString(value) {
		return "", fail("evidence", "non-nfc-path")
	}
	if len([]byte(value)) > 4096 {
		return "", fail("evidence", "path-too-long")
	}
	if value == "" || strings.ContainsRune(value, 0) || strings.Contains(value, "\\") ||
		strings.HasPrefix(value, "/") || (len(value) >= 3 && value[1] == ':' && value[2] == '/') {
		return "", fail("evidence", "unsafe-path")
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return "", fail("evidence", "unsafe-path")
		}
		for _, character := range segment {
			if character < 0x20 || character == 0x7f {
				return "", fail("evidence", "unsafe-path")
			}
		}
	}
	if path.Clean(value) != value {
		return "", fail("evidence", "unsafe-path")
	}
	return value, nil
}

func StableUnique(values []string) ([]string, error) {
	seen := map[string]struct{}{}
	output := make([]string, 0, len(values))
	for _, value := range values {
		if !norm.NFC.IsNormalString(value) {
			return nil, fail("evidence", "non-nfc-path")
		}
		if _, exists := seen[value]; exists {
			return nil, fail("evidence", "duplicate-path")
		}
		seen[value] = struct{}{}
		output = append(output, value)
	}
	sort.Strings(output)
	return output, nil
}

func validateAdapterResponse(response *AdapterResponse) error {
	return validateAdapterEvidence(response, false)
}

func validateAdapterEvidence(response *AdapterResponse, summaryOnly bool) error {
	if err := schemas.Validate("adapter-response", response); err != nil {
		return fail("evidence", "schema-validation-failed")
	}
	adapterID := response.Adapter["id"]
	if response.Adapter["version"] != "1" ||
		response.Tool["id"] != adapterID ||
		(adapterID != "zizmor" && adapterID != "gitleaks") {
		return fail("evidence", "schema-validation-failed")
	}
	if adapterID == "zizmor" {
		if response.Tool["version"] != ZizmorVersion || response.ScopeKind != "" {
			return fail("evidence", "schema-validation-failed")
		}
	} else if response.Tool["version"] != GitleaksVersion ||
		(response.ScopeKind != "current-source" &&
			response.ScopeKind != "pr-range" &&
			response.ScopeKind != "full-history") {
		return fail("evidence", "schema-validation-failed")
	}
	for index := range response.Findings {
		if err := schemas.Validate("finding", response.Findings[index]); err != nil {
			return fail("evidence", "schema-validation-failed")
		}
		if response.Findings[index].AdapterID != adapterID {
			return fail("evidence", "schema-validation-failed")
		}
	}
	if response.Status == "completed" || response.Status == "not-applicable" {
		if err := AssertScopeComplete(response.RequestedScope, response.ObservedScope); err != nil {
			return err
		}
	}
	if summaryOnly && adapterID == "gitleaks" && response.ScopeKind == "current-source" {
		projection := *response
		projection.RequestedScope = nil
		projection.ObservedScope = nil
		return assertNoSensitiveValue(&projection)
	}
	return assertNoSensitiveValue(response)
}

func AssertScopeComplete(requested, observed []string) error {
	expected, err := StableUnique(requested)
	if err != nil {
		return err
	}
	actual, err := StableUnique(observed)
	if err != nil {
		return err
	}
	if len(expected) != len(actual) {
		return fail("scope", "partial-scope")
	}
	for index := range expected {
		if expected[index] != actual[index] {
			return fail("scope", "partial-scope")
		}
	}
	return nil
}

func FinalizeRun(envelope *RunEnvelope) error {
	return finalizeRun(envelope, false)
}

func finalizeRun(envelope *RunEnvelope, summaryOnly bool) error {
	envelope.RunDigest = ""
	raw, err := json.Marshal(envelope)
	if err != nil {
		return fail("evidence", "schema-validation-failed")
	}
	parsed, err := ParseJSONStrict(raw)
	if err != nil {
		return err
	}
	object := parsed.(map[string]any)
	delete(object, "runDigest")
	canonical, err := CanonicalJSON(object)
	if err != nil {
		return err
	}
	envelope.RunDigest = SHA256(canonical)
	if err := schemas.Validate("run", envelope); err != nil {
		return fail("evidence", "schema-validation-failed")
	}
	if err := ValidateRun(envelope); err != nil {
		return err
	}
	if summaryOnly {
		return assertSummaryRunEvidence(envelope)
	}
	return AssertPublicEvidence(envelope)
}

// Only the additive summary can represent Gitleaks's current-source batch
// without releasing any of its paths. Keep the fully validated paths in the
// envelope and in all digests, but don't apply the public-value filter to
// these two lists and their identical input-scope mirror. Findings, manifests
// and other metadata still get the normal check. Raw renderers always check
// the unprojected envelope.
func assertSummaryRunEvidence(envelope *RunEnvelope) error {
	projection := *envelope
	projection.Adapters = append([]AdapterRecord(nil), envelope.Adapters...)
	for index := range projection.Adapters {
		adapter := &projection.Adapters[index]
		if adapter.ID == "gitleaks" && adapter.ScopeKind == "current-source" {
			if equalStrings(projection.Inputs.RequestedScope, adapter.RequestedScope) {
				projection.Inputs.RequestedScope = nil
			}
			adapter.RequestedScope = nil
			adapter.ObservedScope = nil
		}
	}
	return assertNoSensitiveValue(&projection)
}

func FinalizeError(envelope *ErrorEnvelope) error {
	envelope.RunDigest = ""
	raw, err := json.Marshal(envelope)
	if err != nil {
		return fail("evidence", "schema-validation-failed")
	}
	parsed, err := ParseJSONStrict(raw)
	if err != nil {
		return err
	}
	object := parsed.(map[string]any)
	delete(object, "runDigest")
	envelope.RunDigest, err = DigestJSON(object)
	if err != nil {
		return err
	}
	if err := schemas.Validate("error", envelope); err != nil {
		return fail("evidence", "schema-validation-failed")
	}
	if envelope.Kind != "security-guard/error" || envelope.Version != 1 ||
		envelope.Decision.Outcome != "error" || len(envelope.Errors) != 1 {
		return fail("evidence", "schema-validation-failed")
	}
	switch runtimeIdentity := envelope.Identity.Runtime.(type) {
	case string:
		if runtimeIdentity != "unresolved" {
			return fail("evidence", "schema-validation-failed")
		}
	case RuntimeIdentity:
		if err := validateRuntimeIdentity(runtimeIdentity, true); err != nil {
			return err
		}
	default:
		return fail("evidence", "schema-validation-failed")
	}
	return AssertPublicEvidence(envelope)
}

func ValidateRun(envelope *RunEnvelope) error {
	if envelope.Kind != "security-guard/run" || envelope.Version != 1 ||
		len(envelope.RunDigest) != 64 || envelope.Decision.Authority == "" ||
		len(envelope.Adapters) < 1 || len(envelope.Adapters) > 8 ||
		envelope.ExternalControls == nil ||
		envelope.Findings == nil || envelope.Errors == nil ||
		(envelope.Identity.Runtime.Git.ObjectFormat != "sha1" &&
			envelope.Identity.Runtime.Git.ObjectFormat != "sha256") {
		return fail("evidence", "schema-validation-failed")
	}
	adapterIDs := map[string]bool{}
	adapterRecords := map[string]AdapterRecord{}
	singleZizmorCompatibility := isSingleZizmorRecord(envelope.Adapters)
	for index, adapter := range envelope.Adapters {
		if adapterIDs[adapter.ID] ||
			(index > 0 && compareAdapterOrder(envelope.Adapters[index-1].ID, adapter.ID) >= 0) ||
			(adapter.ID != "zizmor" && adapter.ID != "gitleaks") ||
			adapter.ProtocolVersion != 1 ||
			(adapter.ExecutableSHA256 != "unresolved" && !requireHex(adapter.ExecutableSHA256, 64)) ||
			!requireHex(adapter.ArgvDigest, 64) ||
			(adapter.RequestDigest == "" && !singleZizmorCompatibility) ||
			(adapter.RequestDigest != "" && !requireHex(adapter.RequestDigest, 64)) ||
			(adapter.ScopeKind == "" && !singleZizmorCompatibility) {
			return fail("evidence", "schema-validation-failed")
		}
		adapterIDs[adapter.ID] = true
		adapterRecords[adapter.ID] = adapter
		if adapter.ScopeKind != "" {
			if adapter.ID == "zizmor" && adapter.ScopeKind != "current-source" {
				return fail("evidence", "schema-validation-failed")
			}
			if adapter.ID == "gitleaks" &&
				adapter.ScopeKind != "current-source" &&
				adapter.ScopeKind != "pr-range" &&
				adapter.ScopeKind != "full-history" {
				return fail("evidence", "schema-validation-failed")
			}
		}
		if adapter.Status == "completed" || adapter.Status == "not-applicable" {
			if err := AssertScopeComplete(adapter.RequestedScope, adapter.ObservedScope); err != nil {
				return err
			}
		}
	}
	paths := []string{}
	for _, file := range envelope.Identity.Policy.Files {
		paths = append(paths, file.Path)
	}
	for _, entry := range envelope.Inputs.ChangeManifest {
		paths = append(paths, entry.Path)
	}
	for _, entry := range envelope.Inputs.ExcludedScope {
		paths = append(paths, entry.Path)
	}
	paths = append(paths, envelope.Inputs.RequestedScope...)
	for _, adapter := range envelope.Adapters {
		paths = append(paths, adapter.RequestedScope...)
		paths = append(paths, adapter.ObservedScope...)
	}
	for _, finding := range envelope.Findings {
		if len(finding.Fingerprint) != 64 || len(finding.Locations) == 0 {
			return fail("evidence", "schema-validation-failed")
		}
		if finding.AdapterID != "security-guard" {
			adapter, exists := adapterRecords[finding.AdapterID]
			if !exists || adapter.ToolVersion != finding.AdapterVersion ||
				adapter.Status == "not-applicable" {
				return fail("evidence", "schema-validation-failed")
			}
		}
		if (finding.Disposition == "waived") != (finding.Waiver != nil) {
			return fail("evidence", "schema-validation-failed")
		}
		if finding.RuleEvidence != nil &&
			(!requireHex(finding.RuleEvidence.SemanticDigest, 64) ||
				finding.RuleEvidence.Kind == "") {
			return fail("evidence", "schema-validation-failed")
		}
		for _, location := range finding.Locations {
			paths = append(paths, location.Path)
		}
		paths = append(paths, finding.Scope...)
		if finding.AdapterID == "zizmor" {
			expected := "https://docs.zizmor.sh/audits/#" + finding.RuleID
			if finding.HelpURI == nil || *finding.HelpURI != expected {
				return fail("evidence", "schema-validation-failed")
			}
		} else if finding.AdapterID == "gitleaks" {
			if finding.HelpURI == nil ||
				*finding.HelpURI != "https://github.com/gitleaks/gitleaks#readme" ||
				finding.Category != "secret-scanning" ||
				finding.Waiver != nil || finding.Disposition == "waived" ||
				finding.RuleEvidence == nil ||
				finding.RuleEvidence.Kind != GitleaksEvidence {
				return fail("evidence", "schema-validation-failed")
			}
		} else if finding.AdapterID != "security-guard" {
			return fail("evidence", "schema-validation-failed")
		}
	}
	for _, path := range paths {
		if _, err := SafeRepositoryPath(path); err != nil {
			return err
		}
	}
	if err := validateRuntimeIdentity(envelope.Identity.Runtime, false); err != nil {
		return err
	}
	environmentNames, err := StableUnique(append([]string{}, envelope.Inputs.EnvironmentNames...))
	if err != nil || !equalStrings(environmentNames, envelope.Inputs.EnvironmentNames) {
		return fail("evidence", "schema-validation-failed")
	}
	allowedEnvironmentNames := map[string]bool{
		"GIT_ATTR_NOSYSTEM": true, "GIT_CONFIG_COUNT": true,
		"GIT_CONFIG_KEY_0": true, "GIT_CONFIG_KEY_1": true,
		"GIT_CONFIG_VALUE_0": true, "GIT_CONFIG_VALUE_1": true,
		"GIT_NO_LAZY_FETCH": true, "GIT_NO_REPLACE_OBJECTS": true,
		"GIT_OPTIONAL_LOCKS": true, "PATH": true,
	}
	for _, name := range environmentNames {
		if !allowedEnvironmentNames[name] {
			return fail("evidence", "schema-validation-failed")
		}
	}
	objectFormat := envelope.Identity.Runtime.Git.ObjectFormat
	if envelope.Identity.Repository.ObjectFormat != objectFormat ||
		!validObjectIDForFormat(envelope.Identity.Base, objectFormat) ||
		!validObjectIDForFormat(envelope.Identity.MergeBase, objectFormat) ||
		!validObjectIDForFormat(envelope.Identity.Candidate.Tree, objectFormat) ||
		!validObjectIDForFormat(envelope.Identity.Policy.SourceCommit, objectFormat) {
		return fail("evidence", "schema-validation-failed")
	}
	if envelope.Identity.Candidate.Commit != nil &&
		!validObjectIDForFormat(*envelope.Identity.Candidate.Commit, objectFormat) {
		return fail("evidence", "schema-validation-failed")
	}
	for _, file := range envelope.Identity.Policy.Files {
		if !validObjectIDForFormat(file.ObjectID, objectFormat) {
			return fail("evidence", "schema-validation-failed")
		}
	}
	for _, entry := range envelope.Inputs.ChangeManifest {
		for _, objectID := range []string{entry.OldObjectID, entry.NewObjectID} {
			if !validManifestObjectIDForFormat(objectID, objectFormat) {
				return fail("evidence", "schema-validation-failed")
			}
		}
	}
	waived := 0
	blocking := 0
	blockingReferences := make([]string, 0)
	waiverReferences := make([]WaiverReference, 0)
	for _, finding := range envelope.Findings {
		if finding.Disposition == "waived" {
			waived++
			waiverReferences = append(waiverReferences, *finding.Waiver)
		} else {
			blocking++
			blockingReferences = append(blockingReferences, finding.Fingerprint)
		}
	}
	for _, record := range envelope.Errors {
		blockingReferences = append(blockingReferences, record.ID)
	}
	sort.Strings(blockingReferences)
	sort.Slice(waiverReferences, func(i, j int) bool {
		return waiverReferences[i].ID < waiverReferences[j].ID
	})
	expectedOutcome := "accepted"
	if waived > 0 {
		expectedOutcome = "accepted-with-waivers"
	}
	if blocking > 0 {
		expectedOutcome = "rejected"
	}
	if len(envelope.Errors) > 0 {
		expectedOutcome = "error"
	}
	if envelope.Decision.Counts.Findings != len(envelope.Findings) ||
		envelope.Decision.Counts.Blocking != blocking ||
		envelope.Decision.Counts.Waived != waived ||
		envelope.Decision.Counts.Legacy != 0 ||
		envelope.Decision.Counts.Errors != len(envelope.Errors) ||
		envelope.Comparison.Active != blocking ||
		envelope.Comparison.Waived != waived ||
		envelope.Comparison.Legacy != 0 ||
		!reflect.DeepEqual(envelope.Comparison.Waivers, waiverReferences) ||
		!equalStrings(envelope.Decision.BlockingReferences, blockingReferences) ||
		envelope.Decision.Outcome != expectedOutcome {
		return fail("evidence", "schema-validation-failed")
	}
	return nil
}

func validateRuntimeIdentity(identity RuntimeIdentity, allowUnresolvedObjectFormat bool) error {
	if !strings.HasPrefix(identity.GoVersion, "go1.") || strings.ContainsAny(identity.GoVersion, "/\\\r\n\x00") ||
		identity.MainModule.Path != "github.com/ebarron/security-guard" ||
		(!allowUnresolvedObjectFormat &&
			identity.Git.ObjectFormat != "sha1" && identity.Git.ObjectFormat != "sha256") ||
		(identity.Git.ObjectFormat != "sha1" && identity.Git.ObjectFormat != "sha256" &&
			identity.Git.ObjectFormat != "unresolved") ||
		!strings.HasPrefix(identity.Git.Version, "git version ") ||
		len(identity.Git.Version) > 200 || strings.ContainsAny(identity.Git.Version, "/\\\r\n\x00") {
		return fail("evidence", "schema-validation-failed")
	}
	modules := append([]ModuleIdentity{identity.MainModule}, identity.Dependencies...)
	for _, module := range modules {
		if !safeModuleIdentity(module, false) {
			return fail("evidence", "schema-validation-failed")
		}
	}
	for _, setting := range identity.BuildSettings {
		if len(setting.Value) > 200 || strings.ContainsAny(setting.Value, "/\\\r\n\x00") {
			return fail("evidence", "schema-validation-failed")
		}
	}
	return nil
}

func safeModuleIdentity(module ModuleIdentity, replacement bool) bool {
	if module.Path == "" || len(module.Path) > 500 || strings.ContainsAny(module.Path, " \t\r\n\\\x00") ||
		strings.HasPrefix(module.Path, "/") || strings.Contains(module.Path, "..") {
		return false
	}
	if replacement && strings.HasPrefix(module.Path, "local-path-sha256:") {
		return requireHex(strings.TrimPrefix(module.Path, "local-path-sha256:"), 64) &&
			module.Version == "" && module.Sum == "" && module.Replacement == nil
	}
	if strings.Contains(module.Path, ":") || module.Replacement != nil && replacement {
		return false
	}
	if module.Replacement != nil && !safeModuleIdentity(*module.Replacement, true) {
		return false
	}
	return true
}

func AssertPublicEvidence(value any) error {
	switch typed := value.(type) {
	case *RunEnvelope:
		if err := schemas.Validate("run", typed); err != nil {
			return fail("evidence", "evidence-redaction-failed")
		}
	case *ErrorEnvelope:
		if err := schemas.Validate("error", typed); err != nil {
			return fail("evidence", "evidence-redaction-failed")
		}
	case *DoctorResult:
		expectedLimitations := []string{
			"local advisory only; no enforcement claim",
			"provider-authenticated event acquisition is not implemented",
			"process groups and resource bounds are not an operating-system sandbox",
			"detached-session escape requires an operating-system sandbox",
			"external server controls are not observed",
		}
		if typed.Kind != "security-guard/doctor" || typed.Version != 1 ||
			typed.Status != "ready" || typed.Authority != "local-advisory" ||
			!typed.ReadOnly || typed.Network != "deny" ||
			!validObjectID(typed.PolicySource) || allZero(typed.PolicySource) ||
			!requireHex(typed.PolicyDigest, 64) || !requireHex(typed.LockDigest, 64) ||
			(typed.Platform != "darwin/arm64" && typed.Platform != "darwin/amd64" &&
				typed.Platform != "linux/arm64" && typed.Platform != "linux/amd64") ||
			!equalStrings(typed.Limitations, expectedLimitations) ||
			!validExternalControls(typed.ExternalControls) {
			return fail("evidence", "evidence-redaction-failed")
		}
		tools := typed.Tools
		if typed.Tool != nil {
			if len(typed.Tools) != 0 {
				return fail("evidence", "evidence-redaction-failed")
			}
			tools = []map[string]string{typed.Tool}
		}
		if len(tools) < 1 || len(tools) > 8 {
			return fail("evidence", "evidence-redaction-failed")
		}
		for index, tool := range tools {
			if len(tool) != 3 || !requireHex(tool["executableSha256"], 64) ||
				(index > 0 && compareAdapterOrder(tools[index-1]["id"], tool["id"]) >= 0) {
				return fail("evidence", "evidence-redaction-failed")
			}
			switch tool["id"] {
			case "zizmor":
				if tool["version"] != ZizmorVersion {
					return fail("evidence", "evidence-redaction-failed")
				}
			case "gitleaks":
				if tool["version"] != GitleaksVersion {
					return fail("evidence", "evidence-redaction-failed")
				}
			default:
				return fail("evidence", "evidence-redaction-failed")
			}
		}
	case *CanaryResult:
		if typed.Kind != "security-guard/canary" || typed.Version != 1 ||
			!typed.Passed || typed.Authority != "local-advisory" ||
			typed.CandidateScanned || !validExternalControls(typed.ExternalControls) ||
			len(typed.Cases) < 3 || len(typed.Cases)%3 != 0 {
			return fail("evidence", "evidence-redaction-failed")
		}
		multi := len(typed.Cases) > 3
		for index := 0; index < len(typed.Cases); index += 3 {
			prefix := ""
			if multi {
				id, _, ok := strings.Cut(typed.Cases[index].ID, "/")
				if !ok || (id != "zizmor" && id != "gitleaks") {
					return fail("evidence", "evidence-redaction-failed")
				}
				prefix = id + "/"
			}
			clean, bad, failure := typed.Cases[index], typed.Cases[index+1], typed.Cases[index+2]
			if clean.ID != prefix+"clean" || clean.Outcome != "accepted" ||
				clean.RuleID != nil || clean.Fingerprint != nil || clean.ErrorCode != nil ||
				bad.ID != prefix+"known-bad" || bad.Outcome != "rejected" ||
				bad.RuleID == nil || !ruleIDPattern.MatchString(*bad.RuleID) ||
				bad.Fingerprint == nil || !requireHex(*bad.Fingerprint, 64) ||
				bad.ErrorCode != nil ||
				failure.ID != prefix+"failure" || failure.Outcome != "error" ||
				failure.RuleID != nil || failure.Fingerprint != nil ||
				failure.ErrorCode == nil || *failure.ErrorCode != "process-spawn-failed" {
				return fail("evidence", "evidence-redaction-failed")
			}
		}
	case map[string]any:
		if err := schemas.Validate("sarif-2.1.0-profile", typed); err != nil {
			return fail("evidence", "evidence-redaction-failed")
		}
	default:
		return fail("evidence", "evidence-redaction-failed")
	}
	return assertNoSensitiveValue(value)
}

func validExternalControls(controls []ExternalControl) bool {
	expected := []string{
		"codeql", "dependabot", "dependency-review", "protected-environment",
		"provenance-attestation", "repository-ruleset", "secret-protection",
	}
	if len(controls) != len(expected) {
		return false
	}
	for index, control := range controls {
		if control.ID != expected[index] || control.Status != "not-observed" {
			return false
		}
	}
	return true
}

func secretLikeString(value string) bool {
	return secretLikeStringDepth(value, 0)
}

func secretLikeStringDepth(value string, depth int) bool {
	for _, pattern := range secretLikePatterns {
		if pattern.MatchString(value) {
			return true
		}
	}
	if depth >= 2 || len(value) < 12 || len(value) > 8192 {
		return false
	}
	if decoded, err := url.QueryUnescape(value); err == nil && decoded != value &&
		secretLikeStringDepth(decoded, depth+1) {
		return true
	}
	candidates := append([]string{value}, encodedTokenCandidatePattern.FindAllString(value, -1)...)
	for _, candidate := range candidates {
		encodings := []*base64.Encoding{
			base64.StdEncoding, base64.RawStdEncoding,
			base64.URLEncoding, base64.RawURLEncoding,
		}
		for _, encoding := range encodings {
			decoded, err := encoding.DecodeString(candidate)
			if err == nil && len(decoded) != 0 && utf8.Valid(decoded) &&
				secretLikeStringDepth(string(decoded), depth+1) {
				return true
			}
		}
	}
	return false
}

func assertNoSensitiveValue(value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return fail("evidence", "evidence-redaction-failed")
	}
	parsed, err := ParseJSONStrict(raw)
	if err != nil {
		return fail("evidence", "evidence-redaction-failed")
	}
	var visit func(any, string) error
	visit = func(entry any, key string) error {
		switch typed := entry.(type) {
		case string:
			windowsAbsolute := len(typed) >= 3 &&
				((typed[0] >= 'A' && typed[0] <= 'Z') || (typed[0] >= 'a' && typed[0] <= 'z')) &&
				typed[1] == ':' && (typed[2] == '/' || typed[2] == '\\')
			lower := strings.ToLower(typed)
			if strings.ContainsRune(typed, 0) || strings.HasPrefix(typed, "/") || windowsAbsolute ||
				strings.HasPrefix(typed, `\\`) || strings.Contains(lower, "file://") ||
				strings.Contains(lower, "/private/tmp/") || strings.Contains(lower, "/var/folders/") ||
				strings.Contains(lower, "/users/") || strings.Contains(lower, "/tmp/") ||
				strings.Contains(typed, "SUPER_SECRET_MARKER") ||
				strings.Contains(typed, "SECURITY_GUARD_LEAK_CANARY") ||
				secretLikeString(typed) {
				return fail("evidence", "evidence-redaction-failed")
			}
		case []any:
			for _, child := range typed {
				if err := visit(child, ""); err != nil {
					return err
				}
			}
		case map[string]any:
			for childKey, child := range typed {
				if err := visit(child, childKey); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return visit(parsed, "")
}

func canonicalLine(value any) ([]byte, error) {
	data, err := CanonicalJSON(value)
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func requireHex(value string, size int) bool {
	if len(value) != size {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil && value == strings.ToLower(value)
}

func unexpected(format string, args ...any) error {
	_ = fmt.Sprintf(format, args...)
	return fail("execution", "unexpected-error")
}
