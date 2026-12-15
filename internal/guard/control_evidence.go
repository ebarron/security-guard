package guard

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"syscall"
	"time"

	"github.com/ebarron/security-guard/schemas"
)

const (
	controlEvidenceMaxBytes = 4096
	controlEvidenceMaxAge   = 24 * time.Hour
	controlEvidenceFile     = "security-guard-control-evidence.json"
	notObserved             = "not-observed"
)

type controlReportIdentity struct {
	SourceCommit string `json:"sourceCommit"`
	SuiteSHA256  string `json:"suiteSha256"`
	CompletedAt  string `json:"completedAt"`
}

type suppliedControlEvidence struct {
	Kind    string `json:"kind"`
	Version int    `json:"version"`
	Scope   string `json:"scope"`
	controlReportIdentity
	Controls []struct {
		ID     string `json:"id"`
		Result string `json:"result"`
	} `json:"controls"`
}

type loopbackControl struct {
	ID             string `json:"id"`
	Status         string `json:"status"`
	ReportedResult string `json:"reportedResult,omitempty"`
}

type controlEvidenceProjection struct {
	Provenance         string                 `json:"provenance"`
	Diagnostic         string                 `json:"diagnostic"`
	Report             *controlReportIdentity `json:"report,omitempty"`
	Loopback           [2]loopbackControl     `json:"loopback"`
	Preproduction      string                 `json:"preproduction"`
	Deployed           string                 `json:"deployed"`
	IngressTLS         string                 `json:"ingressTls"`
	CertificateRenewal string                 `json:"certificateRenewal"`
	ExternalFreshness  string                 `json:"externalFreshness"`
}

func unavailableControls(diagnostic string) controlEvidenceProjection {
	return controlEvidenceProjection{
		Provenance: "unauthenticated", Diagnostic: diagnostic,
		Loopback: [2]loopbackControl{
			{ID: schemas.ControlDirectHTTPSTLS13, Status: notObserved},
			{ID: schemas.ControlCookieOrigin, Status: notObserved},
		},
		Preproduction: notObserved, Deployed: notObserved, IngressTLS: notObserved,
		CertificateRenewal: notObserved, ExternalFreshness: notObserved,
	}
}

// The location is fixed in the verified per-worktree Git directory, not in
// the scanned tree. Neither policy nor evidence can select another path.
func readControlEvidence(gitDir, ref, suite string, now time.Time) controlEvidenceProjection {
	root, err := os.OpenRoot(gitDir)
	if err != nil {
		return unavailableControls("input-unreadable")
	}
	defer root.Close()
	info, err := root.Lstat(controlEvidenceFile)
	if errors.Is(err, os.ErrNotExist) {
		return unavailableControls("not-supplied")
	}
	if err != nil || !info.Mode().IsRegular() {
		return unavailableControls("input-unreadable")
	}
	if info.Size() > controlEvidenceMaxBytes {
		return unavailableControls("input-too-large")
	}
	file, err := root.OpenFile(controlEvidenceFile, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return unavailableControls("input-unreadable")
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return unavailableControls("input-unreadable")
	}
	projection := projectControlEvidence(file, ref, suite, now)
	after, err := root.Lstat(controlEvidenceFile)
	if err != nil || !os.SameFile(after, opened) || after.Size() != opened.Size() ||
		!after.ModTime().Equal(opened.ModTime()) {
		return unavailableControls("input-unreadable")
	}
	return projection
}

func projectControlEvidence(input io.Reader, ref, suite string, now time.Time) controlEvidenceProjection {
	if input == nil {
		return unavailableControls("not-supplied")
	}
	data, err := io.ReadAll(io.LimitReader(input, controlEvidenceMaxBytes+1))
	if err != nil {
		return unavailableControls("input-unreadable")
	}
	if len(data) == 0 {
		return unavailableControls("not-supplied")
	}
	if len(data) > controlEvidenceMaxBytes {
		return unavailableControls("input-too-large")
	}
	evidence, err := DecodeSchemaStrict[suppliedControlEvidence]("control-evidence", data)
	if err != nil {
		return unavailableControls("invalid-evidence")
	}
	if evidence.SourceCommit != ref {
		return unavailableControls("source-mismatch")
	}
	if evidence.SuiteSHA256 != suite {
		return unavailableControls("suite-mismatch")
	}
	completedAt, err := time.Parse(time.RFC3339, evidence.CompletedAt)
	if err != nil || completedAt.Year() < 1 {
		return unavailableControls("invalid-evidence")
	}
	if completedAt.After(now) {
		return unavailableControls("future-evidence")
	}
	if completedAt.Before(now.Add(-controlEvidenceMaxAge)) {
		return unavailableControls("stale-evidence")
	}

	projected := unavailableControls("none")
	results := make(map[string]string, len(evidence.Controls))
	for _, control := range evidence.Controls {
		if _, exists := results[control.ID]; exists {
			return unavailableControls("duplicate-control")
		}
		results[control.ID] = control.Result
	}
	for i := range projected.Loopback {
		row := &projected.Loopback[i]
		if result, ok := results[row.ID]; ok {
			row.Status = "reported-unverified"
			row.ReportedResult = result
		}
	}
	projected.Report = &evidence.controlReportIdentity
	return projected
}

type auditReport struct {
	Kind            string                    `json:"kind"`
	Version         int                       `json:"version"`
	Scan            json.RawMessage           `json:"scan"`
	ControlEvidence controlEvidenceProjection `json:"controlEvidence"`
}

func renderAuditReport(scan []byte, controls controlEvidenceProjection) ([]byte, error) {
	report := auditReport{Kind: "security-guard/audit", Version: 1, Scan: scan, ControlEvidence: controls}
	data, err := json.Marshal(report)
	if err != nil || len(data)+1 > summaryMaxBytes+controlEvidenceMaxBytes {
		return nil, fail("execution", "evidence-redaction-failed")
	}
	return append(data, '\n'), nil
}
