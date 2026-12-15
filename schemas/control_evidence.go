package schemas

const (
	ControlDirectHTTPSTLS13 = "direct-https-minimum-tls-1-3"
	ControlCookieOrigin     = "cookie-auth-mutation-origin"
)

func controlEvidenceSchemas() (input, audit map[string]any) {
	commit := map[string]any{"type": "string", "pattern": `^([0-9a-f]{40}|[0-9a-f]{64})$`}
	digest := map[string]any{"type": "string", "pattern": `^[a-f0-9]{64}$`}
	timestamp := map[string]any{
		"type": "string", "format": "date-time",
		"pattern": `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`,
	}
	result := enum("pass", "fail")
	input = strictObject(map[string]any{
		"kind": constValue("security-guard/control-evidence"), "version": constValue(1),
		"sourceCommit": commit, "suiteSha256": digest, "completedAt": timestamp,
		"scope": constValue("loopback"),
		"controls": arrayOf(strictObject(map[string]any{
			"id":     enum(ControlDirectHTTPSTLS13, ControlCookieOrigin),
			"result": result,
		}, "id", "result"), 1, 2, true),
	}, "kind", "version", "sourceCommit", "suiteSha256", "completedAt", "scope", "controls")
	notObserved := constValue("not-observed")
	controlRow := func(id string) map[string]any {
		return map[string]any{"oneOf": []any{
			strictObject(map[string]any{
				"id": constValue(id), "status": notObserved,
			}, "id", "status"),
			strictObject(map[string]any{
				"id": constValue(id), "status": constValue("reported-unverified"), "reportedResult": result,
			}, "id", "status", "reportedResult"),
		}}
	}
	rowStatus := func(status any) map[string]any {
		return map[string]any{"properties": map[string]any{"status": status}}
	}
	projection := strictObject(map[string]any{
		"provenance": constValue("unauthenticated"),
		"diagnostic": enum("none", "not-supplied", "subject-not-verified", "input-unreadable",
			"input-too-large", "invalid-evidence", "duplicate-control", "source-mismatch",
			"suite-mismatch", "stale-evidence", "future-evidence"),
		"report": strictObject(map[string]any{
			"sourceCommit": commit, "suiteSha256": digest, "completedAt": timestamp,
		}, "sourceCommit", "suiteSha256", "completedAt"),
		"loopback": map[string]any{
			"type": "array", "minItems": 2, "items": false,
			"prefixItems": []any{controlRow(ControlDirectHTTPSTLS13), controlRow(ControlCookieOrigin)},
		},
		"preproduction": notObserved, "deployed": notObserved, "ingressTls": notObserved,
		"certificateRenewal": notObserved, "externalFreshness": notObserved,
	}, "provenance", "diagnostic", "loopback", "preproduction", "deployed", "ingressTls",
		"certificateRenewal", "externalFreshness")
	projection["if"] = map[string]any{"properties": map[string]any{"diagnostic": constValue("none")}}
	projection["then"] = map[string]any{
		"required": []string{"report"},
		"properties": map[string]any{
			"loopback": map[string]any{"contains": rowStatus(constValue("reported-unverified"))},
		},
	}
	projection["else"] = map[string]any{
		"properties": map[string]any{
			"report":   false,
			"loopback": map[string]any{"items": rowStatus(notObserved)},
		},
	}
	audit = strictObject(map[string]any{
		"kind": constValue("security-guard/audit"), "version": constValue(1),
		"scan": map[string]any{
			"$ref":       Base + "/summary.schema.json",
			"properties": map[string]any{"command": constValue("scan-full")},
		},
		"controlEvidence": projection,
	}, "kind", "version", "scan", "controlEvidence")
	return input, audit
}
