package guard

import (
	"context"
	"encoding/json"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	ruleIDPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,127}$`)
	zizmorBaseArgs = []string{
		"--offline", "--no-config", "--no-ignores", "--strict-collection",
		"--no-progress", "--color", "never", "--format", "json-v1",
		"--min-severity", "low", "--min-confidence", "medium",
	}
)

type ZizmorRun struct {
	Response   AdapterResponse
	ArgvDigest string
}

func zizmorRequestDigest(requestIdentity map[string]any, scope []string) (string, error) {
	request := map[string]any{}
	for key, value := range requestIdentity {
		request[key] = value
	}
	request["adapter"] = "zizmor"
	request["requestedScope"] = scope
	return DigestJSON(request)
}

func zizmorArgvDigest() (string, error) {
	argvModel := append(
		append([]any{}, stringsToAny(zizmorBaseArgs)...),
		map[string]string{"variable": "requestedScope"},
	)
	return DigestJSON(argvModel)
}

func RunZizmor(
	tool *VerifiedTool,
	definition AdapterDefinition,
	subjectRoot string,
	requested []string,
	limits AdapterLimits,
	requestIdentity map[string]any,
	runRoots ...*RunRoot,
) (*ZizmorRun, error) {
	if err := validateAdapterDefinition(definition); err != nil {
		return nil, err
	}
	scope := make([]string, 0, len(requested))
	for _, name := range requested {
		safe, err := SafeRepositoryPath(name)
		if err != nil {
			return nil, err
		}
		scope = append(scope, safe)
	}
	scope, err := StableUnique(scope)
	if err != nil {
		return nil, err
	}
	requestDigest, err := zizmorRequestDigest(requestIdentity, scope)
	if err != nil {
		return nil, err
	}
	argvDigest, err := zizmorArgvDigest()
	if err != nil {
		return nil, err
	}
	if len(scope) == 0 {
		run := &ZizmorRun{
			ArgvDigest: argvDigest,
			Response: AdapterResponse{
				Kind: "security-guard/adapter-response", Version: 1,
				RequestDigest: requestDigest,
				Adapter:       map[string]string{"id": "zizmor", "version": "1"},
				Tool: map[string]string{
					"id": "zizmor", "version": tool.Version, "executableSha256": tool.ExecutableSHA256,
				},
				Status: "not-applicable", RequestedScope: []string{}, ObservedScope: []string{},
				Findings: []Finding{}, Diagnostics: []GuardErrorRecord{{
					ID: "diagnostic:zizmor:no-workflow-changes", Kind: "scope",
					Code: "no-workflow-changes", Message: "No changed workflow files were applicable.",
				}},
			},
		}
		if err := validateAdapterResponse(&run.Response); err != nil {
			return nil, err
		}
		return run, nil
	}

	adapterContext, cancel := context.WithTimeout(context.Background(), time.Duration(limits.TimeoutMS)*time.Millisecond)
	defer cancel()
	findings := []Finding{}
	observed := []string{}
	outputBytes := 0
	argBytes := 0
	var runRoot *RunRoot
	if len(runRoots) != 0 {
		runRoot = runRoots[0]
	}
	for _, name := range scope {
		if adapterContext.Err() != nil {
			return nil, fail("execution", "process-timeout")
		}
		input := filepath.Join(subjectRoot, filepath.FromSlash(name))
		if !filepath.IsAbs(input) {
			return nil, fail("scope", "absolute-path-required")
		}
		argv := append(append([]string{}, zizmorBaseArgs...), input)
		for _, argument := range argv {
			argBytes += len(argument) + 1
		}
		if argBytes+len(tool.Executable) > limits.MaxArgBytes {
			return nil, fail("execution", "arg-limit-exceeded")
		}
		remaining := limits.MaxOutputBytes - outputBytes
		if remaining <= 0 {
			return nil, fail("execution", "process-output-limit")
		}
		result, err := RunProcess(adapterContext, tool.Executable, argv, subjectRoot, ProcessLimits{
			TerminationGrace:    time.Duration(limits.TerminationGraceMS) * time.Millisecond,
			MaxOutputBytes:      remaining,
			MaxTempBytes:        int64(limits.MaxTempBytes),
			MaxTempEntries:      limits.MaxTempEntries,
			MaxArgBytes:         limits.MaxArgBytes,
			TempParent:          runRootPath(runRoot),
			AggregateRoot:       runRootPath(runRoot),
			MaxAggregateBytes:   runRootLimit(runRoot),
			MaxAggregateEntries: runRootEntryLimit(runRoot),
		})
		if err != nil {
			return nil, err
		}
		outputBytes += len(result.Stdout) + len(result.Stderr)
		if result.Status != definition.Native.CleanExitCode &&
			result.Status != definition.Native.FindingExitCode {
			return nil, fail("execution", "zizmor-execution-failed")
		}
		native, err := ParseJSONStrict(result.Stdout)
		if err != nil {
			if AsGuardError(err).Code == "duplicate-json-key" {
				return nil, err
			}
			return nil, fail("parser", "zizmor-malformed-output")
		}
		array, ok := native.([]any)
		if !ok {
			return nil, fail("parser", "zizmor-incompatible-output")
		}
		if (result.Status == definition.Native.FindingExitCode && len(array) == 0) ||
			(result.Status == definition.Native.CleanExitCode && len(array) != 0) {
			return nil, fail("evidence", "zizmor-exit-output-mismatch")
		}
		for index, entry := range array {
			finding, err := normalizeZizmorFinding(entry, index, subjectRoot, name, tool.Version)
			if err != nil {
				return nil, err
			}
			findings = append(findings, finding)
			if len(findings) > limits.MaxFindings {
				return nil, fail("execution", "finding-limit-exceeded")
			}
		}
		observed = append(observed, name)
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Fingerprint == findings[j].Fingerprint {
			if findings[i].Locations[0].Path == findings[j].Locations[0].Path {
				return findings[i].RuleID < findings[j].RuleID
			}
			return findings[i].Locations[0].Path < findings[j].Locations[0].Path
		}
		return findings[i].Fingerprint < findings[j].Fingerprint
	})
	for index := 1; index < len(findings); index++ {
		if findings[index-1].Fingerprint == findings[index].Fingerprint {
			return nil, fail("evidence", "duplicate-fingerprint")
		}
	}
	if err := AssertScopeComplete(scope, observed); err != nil {
		return nil, err
	}
	run := &ZizmorRun{
		ArgvDigest: argvDigest,
		Response: AdapterResponse{
			Kind: "security-guard/adapter-response", Version: 1,
			RequestDigest: requestDigest,
			Adapter:       map[string]string{"id": "zizmor", "version": "1"},
			Tool: map[string]string{
				"id": "zizmor", "version": tool.Version, "executableSha256": tool.ExecutableSHA256,
			},
			Status: "completed", RequestedScope: scope, ObservedScope: observed,
			Findings: findings, Diagnostics: []GuardErrorRecord{},
		},
	}
	if err := validateAdapterResponse(&run.Response); err != nil {
		return nil, err
	}
	return run, nil
}

func normalizeZizmorFinding(value any, index int, subjectRoot, requestedPath, version string) (Finding, error) {
	_ = index
	object, ok := value.(map[string]any)
	if !ok || !exactKeys(object,
		[]string{"ident", "desc", "url", "determinations", "locations", "ignored", "fixes"},
		[]string{"ident", "desc", "url", "determinations", "locations", "ignored", "fixes"}) {
		return Finding{}, fail("parser", "zizmor-incompatible-output")
	}
	if _, ok := object["desc"].(string); !ok {
		return Finding{}, fail("parser", "zizmor-incompatible-output")
	}
	if _, ok := object["url"].(string); !ok {
		return Finding{}, fail("parser", "zizmor-incompatible-output")
	}
	if _, ok := object["fixes"].([]any); !ok {
		return Finding{}, fail("parser", "zizmor-incompatible-output")
	}
	ident, ok := object["ident"].(string)
	if !ok || !ruleIDPattern.MatchString(ident) {
		return Finding{}, fail("evidence", "zizmor-rule-id-invalid")
	}
	if _, ok := object["ignored"].(bool); !ok {
		return Finding{}, fail("parser", "zizmor-incompatible-output")
	}
	determinations, ok := object["determinations"].(map[string]any)
	if !ok || !exactKeys(determinations,
		[]string{"confidence", "severity", "persona"},
		[]string{"confidence", "severity", "persona"}) {
		return Finding{}, fail("parser", "zizmor-incompatible-output")
	}
	if _, ok := determinations["persona"].(string); !ok {
		return Finding{}, fail("parser", "zizmor-incompatible-output")
	}
	severityValue, ok := determinations["severity"].(string)
	if !ok {
		return Finding{}, fail("parser", "zizmor-finding-invalid")
	}
	severity, err := zizmorSeverity(severityValue)
	if err != nil {
		return Finding{}, err
	}
	confidence := "unknown"
	if value, ok := determinations["confidence"].(string); ok {
		switch strings.ToLower(value) {
		case "high", "medium", "low":
			confidence = strings.ToLower(value)
		}
	}
	locations, ok := object["locations"].([]any)
	if !ok || len(locations) == 0 {
		return Finding{}, fail("parser", "zizmor-location-invalid")
	}
	location, route, row, column, err := primaryZizmorLocation(locations)
	if err != nil {
		return Finding{}, err
	}
	rawPath, err := nestedString(location, "symbolic", "key", "Local", "verbatim_path")
	if err != nil || !filepath.IsAbs(rawPath) {
		return Finding{}, fail("parser", "zizmor-location-invalid")
	}
	relative, err := filepath.Rel(subjectRoot, rawPath)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) ||
		filepath.IsAbs(relative) {
		return Finding{}, fail("evidence", "zizmor-path-outside-subject")
	}
	safe, err := SafeRepositoryPath(filepath.ToSlash(relative))
	if err != nil {
		return Finding{}, err
	}
	if safe != requestedPath {
		return Finding{}, fail("scope", "zizmor-unrequested-path")
	}
	routeDigest, err := DigestJSON(route)
	if err != nil {
		return Finding{}, err
	}
	identity := map[string]any{"kind": "zizmor/source", "routeDigest": routeDigest}
	fingerprint, err := ZizmorFingerprint(ident, safe, routeDigest)
	if err != nil {
		return Finding{}, err
	}
	evidenceDigest, err := DigestJSON(map[string]any{"ruleId": ident, "path": safe, "routeDigest": routeDigest})
	if err != nil {
		return Finding{}, err
	}
	helpURL := "https://docs.zizmor.sh/audits/#" + ident
	var ruleEvidence *RuleEvidence
	if ident == "dangerous-triggers" {
		ruleEvidence = &RuleEvidence{
			Kind: DangerousTriggersEvidence, SemanticDigest: routeDigest,
		}
	}
	return Finding{
		Kind: "security-guard/finding", Version: 1, FingerprintVersion: 1,
		Fingerprint: fingerprint, AdapterID: "zizmor", AdapterVersion: version,
		RuleID: ident, Category: "workflow-analysis", Severity: severity,
		Confidence: confidence, Title: "zizmor rule " + ident,
		Message:   "Workflow analysis reported rule " + ident + ".",
		Locations: []FindingLocation{{Path: safe, StartLine: row + 1, StartColumn: column + 1}},
		Scope:     []string{safe}, Identity: identity,
		Evidence: map[string]string{
			"kind":   "redacted-normalized",
			"sha256": evidenceDigest,
		},
		HelpURI: &helpURL, RuleEvidence: ruleEvidence,
		ComparisonState: "new", Disposition: "blocking", Waiver: nil,
	}, nil
}

func primaryZizmorLocation(locations []any) (map[string]any, any, int, int, error) {
	var selected map[string]any
	var selectedIdentity map[string]any
	selectedRow, selectedColumn := 0, 0
	primaryCount := 0
	for _, raw := range locations {
		location, ok := raw.(map[string]any)
		if !ok || !exactKeys(location, []string{"symbolic", "concrete"}, []string{"symbolic", "concrete"}) {
			return nil, nil, 0, 0, fail("parser", "zizmor-incompatible-output")
		}
		identity, err := normalizeZizmorLocationShape(location)
		if err != nil {
			return nil, nil, 0, 0, err
		}
		row, column, err := zizmorLocationStart(location)
		if err != nil {
			return nil, nil, 0, 0, err
		}
		symbolic, ok := location["symbolic"].(map[string]any)
		if !ok || !exactKeys(symbolic,
			[]string{"key", "annotation", "route", "feature_kind", "kind"},
			[]string{"key", "annotation", "route", "feature_kind", "kind"}) {
			return nil, nil, 0, 0, fail("parser", "zizmor-incompatible-output")
		}
		if symbolic["kind"] == "Primary" {
			primaryCount++
			selected = location
			selectedIdentity = identity
			selectedRow = row
			selectedColumn = column
		}
	}
	if primaryCount == 0 {
		return nil, nil, 0, 0, fail("evidence", "zizmor-primary-location-missing")
	}
	if primaryCount != 1 {
		return nil, nil, 0, 0, fail("evidence", "zizmor-primary-location-ambiguous")
	}
	return selected, selectedIdentity, selectedRow, selectedColumn, nil
}

func zizmorLocationStart(location map[string]any) (int, int, error) {
	concrete, ok := location["concrete"].(map[string]any)
	if !ok || !exactKeys(concrete, []string{"location", "feature", "comments"}, []string{"location", "feature", "comments"}) {
		return 0, 0, fail("parser", "zizmor-incompatible-output")
	}
	sourceLocation, ok := concrete["location"].(map[string]any)
	if !ok || !exactKeys(sourceLocation,
		[]string{"start_point", "end_point", "offset_span"},
		[]string{"start_point", "end_point", "offset_span"}) {
		return 0, 0, fail("parser", "zizmor-incompatible-output")
	}
	point, ok := sourceLocation["start_point"].(map[string]any)
	if !ok || !exactKeys(point, []string{"row", "column"}, []string{"row", "column"}) {
		return 0, 0, fail("parser", "zizmor-region-invalid")
	}
	row, rowOK := jsonInteger(point["row"])
	column, columnOK := jsonInteger(point["column"])
	if !rowOK || !columnOK || row < 0 || column < 0 {
		return 0, 0, fail("parser", "zizmor-region-invalid")
	}
	return row, column, nil
}

func normalizeZizmorLocationShape(location map[string]any) (map[string]any, error) {
	symbolic, ok := location["symbolic"].(map[string]any)
	if !ok || !exactKeys(symbolic,
		[]string{"key", "annotation", "route", "feature_kind", "kind"},
		[]string{"key", "annotation", "route", "feature_kind", "kind"}) {
		return nil, fail("parser", "zizmor-incompatible-output")
	}
	key, ok := symbolic["key"].(map[string]any)
	if !ok || !exactKeys(key, []string{"Local"}, []string{"Local"}) {
		return nil, fail("parser", "zizmor-incompatible-output")
	}
	local, ok := key["Local"].(map[string]any)
	if !ok || !exactKeys(local, []string{"verbatim_path"}, []string{"verbatim_path"}) {
		return nil, fail("parser", "zizmor-incompatible-output")
	}
	if _, ok := local["verbatim_path"].(string); !ok {
		return nil, fail("parser", "zizmor-incompatible-output")
	}
	if annotation := symbolic["annotation"]; annotation != nil {
		text, ok := annotation.(string)
		if !ok || len(text) > 64*1024 {
			return nil, fail("parser", "zizmor-incompatible-output")
		}
	}
	kind, ok := symbolic["kind"].(string)
	if !ok || (kind != "Primary" && kind != "Related" && kind != "Hidden") {
		return nil, fail("parser", "zizmor-incompatible-output")
	}
	var normalizedFeature map[string]any
	switch feature := symbolic["feature_kind"].(type) {
	case string:
		if feature != "Normal" && feature != "KeyOnly" {
			return nil, fail("parser", "zizmor-incompatible-output")
		}
		normalizedFeature = map[string]any{"kind": feature}
	case map[string]any:
		if !exactKeys(feature, []string{"Subfeature"}, []string{"Subfeature"}) {
			return nil, fail("parser", "zizmor-incompatible-output")
		}
		subfeature, ok := feature["Subfeature"].(map[string]any)
		if !ok || !exactKeys(subfeature, []string{"after", "fragment"}, []string{"after", "fragment"}) {
			return nil, fail("parser", "zizmor-incompatible-output")
		}
		fragment, ok := subfeature["fragment"].(map[string]any)
		if !ok || !exactKeys(fragment, []string{"Raw"}, []string{"Raw"}) {
			return nil, fail("parser", "zizmor-incompatible-output")
		}
		raw, ok := fragment["Raw"].(string)
		if !ok || len(raw) > 64*1024 || strings.IndexByte(raw, 0) >= 0 {
			return nil, fail("parser", "zizmor-incompatible-output")
		}
		after, ok := boundedJSONInteger(subfeature["after"], 0, 1<<31-1)
		if !ok {
			return nil, fail("parser", "zizmor-incompatible-output")
		}
		normalizedFeature = map[string]any{"kind": "Subfeature", "after": after}
	default:
		return nil, fail("parser", "zizmor-incompatible-output")
	}
	route, ok := symbolic["route"].(map[string]any)
	if !ok || !exactKeys(route, []string{"route"}, []string{"route"}) {
		return nil, fail("parser", "zizmor-incompatible-output")
	}
	segments, ok := route["route"].([]any)
	if !ok {
		return nil, fail("parser", "zizmor-incompatible-output")
	}
	if len(segments) > 256 {
		return nil, fail("parser", "zizmor-incompatible-output")
	}
	normalizedSegments := make([]any, 0, len(segments))
	for _, segment := range segments {
		value, ok := segment.(map[string]any)
		if !ok || len(value) != 1 {
			return nil, fail("parser", "zizmor-incompatible-output")
		}
		if rawKey, exists := value["Key"]; exists {
			key, ok := rawKey.(string)
			if !ok || key == "" || len(key) > 4096 || strings.IndexByte(key, 0) >= 0 {
				return nil, fail("parser", "zizmor-incompatible-output")
			}
			normalizedSegments = append(normalizedSegments, map[string]any{"kind": "key", "value": key})
			continue
		}
		if rawIndex, exists := value["Index"]; exists {
			index, ok := boundedJSONInteger(rawIndex, 0, 1<<31-1)
			if !ok {
				return nil, fail("parser", "zizmor-incompatible-output")
			}
			normalizedSegments = append(normalizedSegments, map[string]any{"kind": "index", "value": index})
			continue
		}
		return nil, fail("parser", "zizmor-incompatible-output")
	}
	concrete, ok := location["concrete"].(map[string]any)
	if !ok || !exactKeys(concrete, []string{"location", "feature", "comments"}, []string{"location", "feature", "comments"}) {
		return nil, fail("parser", "zizmor-incompatible-output")
	}
	if feature, ok := concrete["feature"].(string); !ok || len(feature) > 1024*1024 {
		return nil, fail("parser", "zizmor-incompatible-output")
	}
	comments, ok := concrete["comments"].([]any)
	if !ok || len(comments) > 10000 {
		return nil, fail("parser", "zizmor-incompatible-output")
	}
	for _, comment := range comments {
		text, ok := comment.(string)
		if !ok || len(text) > 64*1024 {
			return nil, fail("parser", "zizmor-incompatible-output")
		}
	}
	sourceLocation, ok := concrete["location"].(map[string]any)
	if !ok || !exactKeys(sourceLocation,
		[]string{"start_point", "end_point", "offset_span"},
		[]string{"start_point", "end_point", "offset_span"}) {
		return nil, fail("parser", "zizmor-incompatible-output")
	}
	for _, pointName := range []string{"start_point", "end_point"} {
		point, ok := sourceLocation[pointName].(map[string]any)
		if !ok || !exactKeys(point, []string{"row", "column"}, []string{"row", "column"}) {
			return nil, fail("parser", "zizmor-incompatible-output")
		}
		row, rowOK := jsonInteger(point["row"])
		column, columnOK := jsonInteger(point["column"])
		if !rowOK || !columnOK || row < 0 || column < 0 {
			return nil, fail("parser", "zizmor-region-invalid")
		}
	}
	offset, ok := sourceLocation["offset_span"].(map[string]any)
	if !ok || !exactKeys(offset, []string{"start", "end"}, []string{"start", "end"}) {
		return nil, fail("parser", "zizmor-incompatible-output")
	}
	start, startOK := jsonInteger(offset["start"])
	end, endOK := jsonInteger(offset["end"])
	if !startOK || !endOK || start < 0 || end < start {
		return nil, fail("parser", "zizmor-region-invalid")
	}
	return map[string]any{
		"feature":  normalizedFeature,
		"segments": normalizedSegments,
	}, nil
}

func nestedString(value map[string]any, keys ...string) (string, error) {
	var current any = value
	for _, key := range keys {
		object, ok := current.(map[string]any)
		if !ok {
			return "", fail("parser", "zizmor-incompatible-output")
		}
		current, ok = object[key]
		if !ok {
			return "", fail("parser", "zizmor-incompatible-output")
		}
	}
	output, ok := current.(string)
	if !ok {
		return "", fail("parser", "zizmor-incompatible-output")
	}
	return output, nil
}

func exactKeys(value map[string]any, allowed, required []string) bool {
	allowedSet := map[string]bool{}
	for _, key := range allowed {
		allowedSet[key] = true
	}
	for key := range value {
		if !allowedSet[key] {
			return false
		}
	}
	for _, key := range required {
		if _, ok := value[key]; !ok {
			return false
		}
	}
	return true
}

func hasKey(value map[string]any, key string) bool {
	_, ok := value[key]
	return ok
}

func jsonInteger(value any) (int, bool) {
	return boundedJSONInteger(value, 0, int(^uint(0)>>1))
}

func boundedJSONInteger(value any, minimum, maximum int) (int, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	integer, err := strconv.Atoi(number.String())
	return integer, err == nil && integer >= minimum && integer <= maximum
}

func zizmorSeverity(value string) (string, error) {
	switch strings.ToLower(value) {
	case "high":
		return "high", nil
	case "medium":
		return "medium", nil
	case "low":
		return "low", nil
	case "informational":
		return "note", nil
	default:
		return "", fail("parser", "zizmor-severity-invalid")
	}
}

func ZizmorFingerprint(ruleID, path, routeDigest string) (string, error) {
	return DigestJSON(map[string]any{
		"fingerprintVersion": 1, "adapterNamespace": "zizmor",
		"adapterFingerprintMajor": 1, "ruleId": ruleID,
		"category": "workflow-analysis",
		"repositoryRelativePathOrArtifactIdentity": path,
		"semanticIdentity":                         map[string]any{"kind": "zizmor/source", "routeDigest": routeDigest},
	})
}

func stringsToAny(values []string) []any {
	output := make([]any, len(values))
	for index := range values {
		output[index] = values[index]
	}
	return output
}
