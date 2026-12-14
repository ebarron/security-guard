package guard

import (
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"sort"
	"strings"

	"github.com/ebarron/security-guard/schemas"
)

const sarifSchemaURI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json"

func RenderRun(envelope *RunEnvelope, format string) ([]byte, error) {
	if err := AssertPublicEvidence(envelope); err != nil {
		return nil, err
	}
	switch format {
	case "json":
		return canonicalLine(envelope)
	case "human":
		return renderHuman(envelope)
	case "sarif":
		sarif := runSARIF(envelope)
		if err := ValidateSARIF(sarif); err != nil {
			return nil, err
		}
		return canonicalLine(sarif)
	default:
		return nil, fail("config", "invalid-format")
	}
}

func renderHuman(envelope *RunEnvelope) ([]byte, error) {
	subject := envelope.Identity.Candidate.ContentDigest
	if envelope.Identity.Candidate.Commit != nil {
		subject = *envelope.Identity.Candidate.Commit
	}
	lines := []string{
		"security-guard prototype (local/advisory; not enforced)",
		"decision: " + envelope.Decision.Outcome,
		"authority: " + envelope.Decision.Authority,
		"subject: " + subject,
		"base: " + envelope.Identity.Base,
		"merge-base: " + envelope.Identity.MergeBase,
		"policy: " + envelope.Identity.Policy.PolicyDigest,
		"policy-source: " + envelope.Identity.Policy.SourceCommit,
	}
	for _, adapter := range envelope.Adapters {
		lines = append(lines, "tool: "+adapter.ID+" "+adapter.ToolVersion+" "+adapter.ExecutableSHA256)
	}
	if !isSingleZizmorRecord(envelope.Adapters) {
		for _, adapter := range envelope.Adapters {
			lines = append(lines, fmt.Sprintf(
				"adapter: %s status=%s scope-kind=%s requested=%s observed=%s request-digest=%s argv-digest=%s",
				adapter.ID, adapter.Status, adapter.ScopeKind,
				valueOr(adapter.RequestedScope, "(none)"),
				valueOr(adapter.ObservedScope, "(none)"),
				adapter.RequestDigest, adapter.ArgvDigest,
			))
		}
	}
	lines = append(lines,
		"scope: "+valueOr(envelope.Inputs.RequestedScope, "(not applicable)"),
		"excluded: "+excludedOr(envelope.Inputs.ExcludedScope),
		fmt.Sprintf(
			"counts: findings=%d blocking=%d waived=%d legacy=%d errors=%d",
			envelope.Decision.Counts.Findings, envelope.Decision.Counts.Blocking,
			envelope.Decision.Counts.Waived, envelope.Decision.Counts.Legacy,
			envelope.Decision.Counts.Errors,
		),
	)
	for _, finding := range envelope.Findings {
		lines = append(lines, fmt.Sprintf(
			"finding: %s %s %s %s %s",
			finding.Fingerprint, finding.RuleID, finding.Severity,
			finding.Disposition, finding.Locations[0].Path,
		))
	}
	for _, waiver := range envelope.Comparison.Waivers {
		lines = append(lines, fmt.Sprintf(
			"waiver: %s owner=%s expires=%s", waiver.ID, waiver.Owner, waiver.ExpiresAt,
		))
	}
	for _, record := range envelope.Errors {
		lines = append(lines, "error: "+record.ID+" "+record.Message)
	}
	for _, control := range envelope.ExternalControls {
		lines = append(lines, "external-control: "+control.ID+"="+control.Status)
	}
	lines = append(lines, "run-digest: "+envelope.RunDigest, "")
	output := []byte(strings.Join(lines, "\n"))
	if err := assertNoSensitiveValue(string(output)); err != nil {
		return nil, err
	}
	return output, nil
}

func RenderError(err error, command, format string, runtimeIdentity any) ([]byte, error) {
	envelope, err := buildErrorEnvelope(err, command, runtimeIdentity)
	if err != nil {
		return nil, err
	}
	record := envelope.Errors[0]
	switch format {
	case "json":
		return canonicalLine(envelope)
	case "human":
		lines := []string{
			"security-guard: error",
			"command: " + envelope.Command,
			"decision: error",
			"authority: unavailable",
			"error: " + record.ID + " " + record.Message,
		}
		for _, control := range envelope.ExternalControls {
			lines = append(lines, "external-control: "+control.ID+"="+control.Status)
		}
		lines = append(lines, "run-digest: "+envelope.RunDigest, "")
		output := []byte(strings.Join(lines, "\n"))
		if err := assertNoSensitiveValue(string(output)); err != nil {
			return nil, err
		}
		return output, nil
	case "sarif":
		sarif := errorSARIF(envelope)
		if err := ValidateSARIF(sarif); err != nil {
			return nil, err
		}
		return canonicalLine(sarif)
	default:
		return nil, fail("config", "invalid-format")
	}
}

func buildErrorEnvelope(err error, command string, runtimeIdentity any) (*ErrorEnvelope, error) {
	record := ErrorRecord(err)
	envelope := &ErrorEnvelope{
		Kind: "security-guard/error", Version: 1, Command: command,
		ExternalControls: externalControls(), Errors: []GuardErrorRecord{record},
		Decision: Decision{
			Outcome: "error", Authority: "unavailable",
			Counts:             DecisionCounts{Errors: 1},
			BlockingReferences: []string{record.ID},
		},
	}
	envelope.Identity.Runtime = runtimeIdentity
	envelope.Identity.Repository = "unresolved"
	envelope.Identity.Policy = "unresolved"
	envelope.Identity.Subject = "unresolved"
	if err := FinalizeError(envelope); err != nil {
		return nil, err
	}
	return envelope, nil
}

func runSARIF(envelope *RunEnvelope) map[string]any {
	rulesByID := map[string]Finding{}
	for _, finding := range envelope.Findings {
		if _, exists := rulesByID[finding.RuleID]; !exists {
			rulesByID[finding.RuleID] = finding
		}
	}
	ruleIDs := make([]string, 0, len(rulesByID))
	for id := range rulesByID {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)
	rules := []any{}
	for _, id := range ruleIDs {
		finding := rulesByID[id]
		rule := map[string]any{
			"id": id, "shortDescription": map[string]any{"text": finding.Title},
			"properties": map[string]any{"category": finding.Category},
		}
		if finding.HelpURI != nil {
			rule["helpUri"] = *finding.HelpURI
		}
		rules = append(rules, rule)
	}
	results := []any{}
	fingerprints := []string{}
	waiverIDs := []string{}
	for _, finding := range envelope.Findings {
		locations := []any{}
		for _, location := range finding.Locations {
			locations = append(locations, map[string]any{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]any{"uri": escapeSARIFPath(location.Path)},
					"region": map[string]any{
						"startLine": location.StartLine, "startColumn": location.StartColumn,
					},
				},
			})
		}
		result := map[string]any{
			"ruleId": finding.RuleID, "level": sarifLevel(finding.Severity),
			"message":   map[string]any{"text": finding.Message},
			"locations": locations,
			"partialFingerprints": map[string]any{
				"securityGuardFingerprint": finding.Fingerprint,
			},
			"properties": map[string]any{
				"category": finding.Category, "comparisonState": finding.ComparisonState,
				"disposition": finding.Disposition,
			},
		}
		if finding.Waiver != nil {
			result["suppressions"] = []any{map[string]any{
				"kind": "external", "status": "accepted",
				"properties": map[string]any{
					"waiverId":  finding.Waiver.ID,
					"expiresAt": finding.Waiver.ExpiresAt,
					"owner":     finding.Waiver.Owner,
				},
			}}
			waiverIDs = append(waiverIDs, finding.Waiver.ID)
		}
		results = append(results, result)
		fingerprints = append(fingerprints, finding.Fingerprint)
	}
	sort.Strings(waiverIDs)
	notifications := []any{}
	errorCodes := []string{}
	for _, record := range envelope.Errors {
		notifications = append(notifications, map[string]any{
			"level": "error", "descriptor": map[string]any{"id": record.Code},
			"message": map[string]any{"text": record.Message},
		})
		errorCodes = append(errorCodes, record.Code)
	}
	if isSingleZizmorRecord(envelope.Adapters) {
		return sarifLog(
			envelope.RunDigest, envelope.Decision, envelope.ExternalControls,
			rules, results, notifications, fingerprints, waiverIDs, errorCodes,
		)
	}
	return sarifLog(
		envelope.RunDigest, envelope.Decision, envelope.ExternalControls,
		rules, results, notifications, fingerprints, waiverIDs, errorCodes,
		envelope.Adapters,
	)
}

func errorSARIF(envelope *ErrorEnvelope) map[string]any {
	record := envelope.Errors[0]
	return sarifLog(
		envelope.RunDigest, envelope.Decision, envelope.ExternalControls,
		[]any{}, []any{},
		[]any{map[string]any{
			"level": "error", "descriptor": map[string]any{"id": record.Code},
			"message": map[string]any{"text": record.Message},
		}},
		[]string{}, []string{}, []string{record.Code},
	)
}

func sarifLog(
	runDigest string,
	decision Decision,
	controls []ExternalControl,
	rules, results, notifications []any,
	fingerprints, waiverIDs, errorCodes []string,
	adapterRecords ...[]AdapterRecord,
) map[string]any {
	controlValues := make([]any, len(controls))
	for index, control := range controls {
		controlValues[index] = map[string]any{"id": control.ID, "status": control.Status}
	}
	runProperties := map[string]any{
		"runDigest": runDigest, "decision": decision.Outcome,
		"authority": decision.Authority, "findingFingerprints": fingerprints,
		"waiverIds": waiverIDs,
		"counts":    decision.Counts, "externalControls": controlValues,
		"errorCodes": errorCodes,
	}
	if len(adapterRecords) == 1 {
		adapters := make([]any, 0, len(adapterRecords[0]))
		for _, adapter := range adapterRecords[0] {
			value := map[string]any{
				"id": adapter.ID, "protocolVersion": adapter.ProtocolVersion,
				"executableSha256": adapter.ExecutableSHA256,
				"toolVersion":      adapter.ToolVersion,
				"argvDigest":       adapter.ArgvDigest,
				"timeoutMs":        adapter.TimeoutMS,
				"network":          adapter.Network,
				"requestedScope":   adapter.RequestedScope,
				"observedScope":    adapter.ObservedScope,
				"status":           adapter.Status,
				"diagnosticCodes":  adapter.DiagnosticCodes,
				"tempObservation":  adapter.TempObservation,
			}
			if adapter.RequestDigest != "" {
				value["requestDigest"] = adapter.RequestDigest
			}
			if adapter.ScopeKind != "" {
				value["scopeKind"] = adapter.ScopeKind
			}
			adapters = append(adapters, value)
		}
		runProperties["adapters"] = adapters
	}
	return map[string]any{
		"version": "2.1.0", "$schema": sarifSchemaURI,
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name": "security-guard", "version": Version, "rules": rules,
			}},
			"invocations": []any{map[string]any{
				"executionSuccessful":        len(notifications) == 0,
				"toolExecutionNotifications": notifications,
				"properties": map[string]any{
					"runDigest": runDigest, "decision": decision.Outcome,
					"authority": decision.Authority,
				},
			}},
			"results":    results,
			"properties": runProperties,
		}},
	}
}

func ValidateSARIF(value map[string]any) error {
	invalid := func() error { return fail("rendering", "sarif-conformance-failed") }
	if err := schemas.Validate("sarif-2.1.0-profile", value); err != nil {
		return invalid()
	}
	if !exactKeys(value, []string{"version", "$schema", "runs"}, []string{"version", "$schema", "runs"}) ||
		value["version"] != "2.1.0" || value["$schema"] != sarifSchemaURI {
		return invalid()
	}
	runs, ok := anyArray(value["runs"])
	if !ok || len(runs) != 1 {
		return invalid()
	}
	run, ok := anyObject(runs[0])
	if !ok || !exactKeys(run, []string{"tool", "invocations", "results", "properties"}, []string{"tool", "invocations", "results", "properties"}) {
		return invalid()
	}
	tool, ok := anyObject(run["tool"])
	if !ok || !exactKeys(tool, []string{"driver"}, []string{"driver"}) {
		return invalid()
	}
	driver, ok := anyObject(tool["driver"])
	if !ok || !exactKeys(driver, []string{"name", "version", "rules"}, []string{"name", "version", "rules"}) ||
		driver["name"] != "security-guard" {
		return invalid()
	}
	if version, ok := driver["version"].(string); !ok || version == "" {
		return invalid()
	}
	rules, ok := anyArray(driver["rules"])
	if !ok {
		return invalid()
	}
	ruleIDs := map[string]bool{}
	for _, rawRule := range rules {
		rule, ok := anyObject(rawRule)
		if !ok || !exactKeys(rule,
			[]string{"id", "shortDescription", "helpUri", "properties"},
			[]string{"id", "shortDescription", "properties"}) {
			return invalid()
		}
		id, ok := rule["id"].(string)
		if !ok || id == "" || ruleIDs[id] {
			return invalid()
		}
		ruleIDs[id] = true
		description, ok := anyObject(rule["shortDescription"])
		if !ok || !exactKeys(description, []string{"text"}, []string{"text"}) {
			return invalid()
		}
		if text, ok := description["text"].(string); !ok || text == "" {
			return invalid()
		}
		if help, exists := rule["helpUri"]; exists {
			if value, ok := help.(string); !ok || !strings.HasPrefix(value, "https://") {
				return invalid()
			}
		}
	}
	invocations, ok := anyArray(run["invocations"])
	if !ok || len(invocations) != 1 {
		return invalid()
	}
	invocation, ok := anyObject(invocations[0])
	if !ok || !exactKeys(invocation,
		[]string{"executionSuccessful", "toolExecutionNotifications", "properties"},
		[]string{"executionSuccessful", "toolExecutionNotifications", "properties"}) {
		return invalid()
	}
	success, ok := invocation["executionSuccessful"].(bool)
	if !ok {
		return invalid()
	}
	notifications, ok := anyArray(invocation["toolExecutionNotifications"])
	if !ok || (success && len(notifications) != 0) || (!success && len(notifications) == 0) {
		return invalid()
	}
	notificationCodes := []string{}
	for _, rawNotification := range notifications {
		notification, ok := anyObject(rawNotification)
		if !ok || !exactKeys(notification,
			[]string{"level", "descriptor", "message"},
			[]string{"level", "descriptor", "message"}) || notification["level"] != "error" {
			return invalid()
		}
		descriptor, descriptorOK := anyObject(notification["descriptor"])
		message, messageOK := anyObject(notification["message"])
		if !descriptorOK || !messageOK ||
			!exactKeys(descriptor, []string{"id"}, []string{"id"}) ||
			!exactKeys(message, []string{"text"}, []string{"text"}) {
			return invalid()
		}
		code, codeOK := descriptor["id"].(string)
		text, textOK := message["text"].(string)
		if !codeOK || code == "" || !textOK || text == "" {
			return invalid()
		}
		notificationCodes = append(notificationCodes, code)
	}
	properties, ok := anyObject(run["properties"])
	if !ok || !exactKeys(properties,
		[]string{"runDigest", "decision", "authority", "findingFingerprints", "waiverIds", "counts", "externalControls", "errorCodes", "adapters"},
		[]string{"runDigest", "decision", "authority", "findingFingerprints", "waiverIds", "counts", "externalControls", "errorCodes"}) {
		return invalid()
	}
	digest, ok := properties["runDigest"].(string)
	if !ok || !requireHex(digest, 64) {
		return invalid()
	}
	invocationProperties, ok := anyObject(invocation["properties"])
	if !ok || !exactKeys(invocationProperties,
		[]string{"runDigest", "decision", "authority"},
		[]string{"runDigest", "decision", "authority"}) ||
		invocationProperties["runDigest"] != properties["runDigest"] ||
		invocationProperties["decision"] != properties["decision"] ||
		invocationProperties["authority"] != properties["authority"] {
		return invalid()
	}
	errorCodes, ok := stringSlice(properties["errorCodes"])
	if !ok || !equalStrings(errorCodes, notificationCodes) {
		return invalid()
	}
	if rawAdapters, exists := properties["adapters"]; exists {
		adapters, ok := anyArray(rawAdapters)
		if !ok || len(adapters) == 0 || len(adapters) > 8 {
			return invalid()
		}
		previous := ""
		for _, rawAdapter := range adapters {
			adapter, ok := anyObject(rawAdapter)
			if !ok || !exactKeys(
				adapter,
				[]string{
					"id", "protocolVersion", "executableSha256", "toolVersion",
					"requestDigest", "argvDigest", "timeoutMs", "network", "scopeKind",
					"requestedScope", "observedScope", "status", "diagnosticCodes",
					"tempObservation",
				},
				[]string{
					"id", "protocolVersion", "executableSha256", "toolVersion",
					"argvDigest", "timeoutMs", "network", "requestedScope",
					"observedScope", "status", "diagnosticCodes", "tempObservation",
				},
			) {
				return invalid()
			}
			id, idOK := adapter["id"].(string)
			if !idOK || (id != "zizmor" && id != "gitleaks") ||
				(previous != "" && compareAdapterOrder(previous, id) >= 0) {
				return invalid()
			}
			previous = id
		}
	}
	controls, ok := anyArray(properties["externalControls"])
	if !ok || len(controls) != 7 {
		return invalid()
	}
	controlIDs := map[string]bool{}
	for _, rawControl := range controls {
		control, ok := anyObject(rawControl)
		if !ok || !exactKeys(control, []string{"id", "status"}, []string{"id", "status"}) ||
			control["status"] != "not-observed" {
			return invalid()
		}
		id, ok := control["id"].(string)
		if !ok || id == "" || controlIDs[id] {
			return invalid()
		}
		controlIDs[id] = true
	}
	results, ok := anyArray(run["results"])
	fingerprints, fingerprintsOK := stringSlice(properties["findingFingerprints"])
	waiverIDs, waiverIDsOK := stringSlice(properties["waiverIds"])
	if !ok || !fingerprintsOK || !waiverIDsOK || len(results) != len(fingerprints) {
		return invalid()
	}
	sortedWaiverIDs := append([]string{}, waiverIDs...)
	sort.Strings(sortedWaiverIDs)
	if !equalStrings(waiverIDs, sortedWaiverIDs) {
		return invalid()
	}
	resultWaiverIDs := []string{}
	for index, raw := range results {
		result, ok := anyObject(raw)
		if !ok || !exactKeys(result,
			[]string{"ruleId", "level", "message", "locations", "partialFingerprints", "properties", "suppressions"},
			[]string{"ruleId", "level", "message", "locations", "partialFingerprints", "properties"}) {
			return invalid()
		}
		ruleID, ok := result["ruleId"].(string)
		if !ok || !ruleIDs[ruleID] {
			return invalid()
		}
		resultProperties, ok := anyObject(result["properties"])
		if !ok || !exactKeys(
			resultProperties,
			[]string{"category", "comparisonState", "disposition"},
			[]string{"category", "comparisonState", "disposition"},
		) {
			return invalid()
		}
		disposition, ok := resultProperties["disposition"].(string)
		if !ok || (disposition != "blocking" && disposition != "waived") {
			return invalid()
		}
		suppressions, hasSuppressions := result["suppressions"]
		if disposition == "waived" {
			rawSuppressions, ok := anyArray(suppressions)
			if !hasSuppressions || !ok || len(rawSuppressions) != 1 {
				return invalid()
			}
			suppression, ok := anyObject(rawSuppressions[0])
			if !ok || !exactKeys(
				suppression, []string{"kind", "status", "properties"},
				[]string{"kind", "status", "properties"},
			) || suppression["kind"] != "external" || suppression["status"] != "accepted" {
				return invalid()
			}
			suppressionProperties, ok := anyObject(suppression["properties"])
			if !ok || !exactKeys(
				suppressionProperties, []string{"waiverId", "expiresAt", "owner"},
				[]string{"waiverId", "expiresAt", "owner"},
			) {
				return invalid()
			}
			waiverID, ok := suppressionProperties["waiverId"].(string)
			if !ok || waiverID == "" {
				return invalid()
			}
			resultWaiverIDs = append(resultWaiverIDs, waiverID)
		} else if hasSuppressions {
			return invalid()
		}
		partial, ok := anyObject(result["partialFingerprints"])
		if !ok || !exactKeys(partial, []string{"securityGuardFingerprint"}, []string{"securityGuardFingerprint"}) ||
			partial["securityGuardFingerprint"] != fingerprints[index] ||
			!requireHex(fingerprints[index], 64) {
			return invalid()
		}
		locations, ok := anyArray(result["locations"])
		if !ok || len(locations) == 0 {
			return invalid()
		}
		for _, rawLocation := range locations {
			location, locationOK := anyObject(rawLocation)
			if !locationOK || !exactKeys(location, []string{"physicalLocation"}, []string{"physicalLocation"}) {
				return invalid()
			}
			physical, physicalOK := anyObject(location["physicalLocation"])
			if !physicalOK || !exactKeys(physical, []string{"artifactLocation", "region"}, []string{"artifactLocation", "region"}) {
				return invalid()
			}
			artifact, artifactOK := anyObject(physical["artifactLocation"])
			region, regionOK := anyObject(physical["region"])
			if !artifactOK || !regionOK ||
				!exactKeys(artifact, []string{"uri"}, []string{"uri"}) ||
				!exactKeys(region, []string{"startLine", "startColumn"}, []string{"startLine", "startColumn"}) {
				return invalid()
			}
			uri, ok := artifact["uri"].(string)
			if !ok || !safeSARIFURI(uri) || !positiveJSONInteger(region["startLine"]) ||
				!positiveJSONInteger(region["startColumn"]) {
				return invalid()
			}
		}
	}
	sort.Strings(resultWaiverIDs)
	if !equalStrings(resultWaiverIDs, waiverIDs) {
		return invalid()
	}
	return AssertPublicEvidence(value)
}

func anyObject(value any) (map[string]any, bool) {
	object, ok := value.(map[string]any)
	return object, ok
}

func anyArray(value any) ([]any, bool) {
	switch typed := value.(type) {
	case []any:
		return typed, true
	default:
		reflected := reflect.ValueOf(value)
		if !reflected.IsValid() || reflected.Kind() != reflect.Slice {
			return nil, false
		}
		output := make([]any, reflected.Len())
		for index := 0; index < reflected.Len(); index++ {
			output[index] = reflected.Index(index).Interface()
		}
		return output, true
	}
}

func stringSlice(value any) ([]string, bool) {
	switch typed := value.(type) {
	case []string:
		return typed, true
	case []any:
		output := make([]string, len(typed))
		for index, entry := range typed {
			var ok bool
			output[index], ok = entry.(string)
			if !ok {
				return nil, false
			}
		}
		return output, true
	default:
		return nil, false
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

func positiveJSONInteger(value any) bool {
	switch typed := value.(type) {
	case int:
		return typed > 0
	case json.Number:
		integer, err := typed.Int64()
		return err == nil && integer > 0
	default:
		return false
	}
}

func escapeSARIFPath(name string) string {
	const hexadecimal = "0123456789ABCDEF"
	var encoded strings.Builder
	encoded.Grow(len(name))
	for _, value := range []byte(name) {
		if value == '/' ||
			value >= 'a' && value <= 'z' ||
			value >= 'A' && value <= 'Z' ||
			value >= '0' && value <= '9' ||
			value == '-' || value == '.' || value == '_' || value == '~' {
			encoded.WriteByte(value)
			continue
		}
		encoded.WriteByte('%')
		encoded.WriteByte(hexadecimal[value>>4])
		encoded.WriteByte(hexadecimal[value&0x0f])
	}
	return encoded.String()
}

func safeSARIFURI(uri string) bool {
	lower := strings.ToLower(uri)
	if uri == "" || strings.HasPrefix(uri, "/") || strings.HasPrefix(uri, "//") ||
		strings.Contains(uri, "\\") || strings.HasPrefix(lower, "file:") {
		return false
	}
	parsed, err := url.Parse(uri)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	decoded, err := url.PathUnescape(uri)
	if err != nil {
		return false
	}
	_, err = SafeRepositoryPath(decoded)
	return err == nil && escapeSARIFPath(decoded) == uri
}

func sarifLevel(severity string) string {
	switch severity {
	case "critical", "high":
		return "error"
	case "medium", "low":
		return "warning"
	default:
		return "note"
	}
}

func valueOr(values []string, fallback string) string {
	if len(values) == 0 {
		return fallback
	}
	return strings.Join(values, ", ")
}

func excludedOr(values []ExcludedPath) string {
	if len(values) == 0 {
		return "(none)"
	}
	output := make([]string, len(values))
	for index, value := range values {
		output[index] = value.Reason + ":" + value.Path
	}
	return strings.Join(output, ", ")
}
