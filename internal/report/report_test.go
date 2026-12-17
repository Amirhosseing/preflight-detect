package report

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amirhosseing/preflight-detect/internal/normalize"
	"github.com/Amirhosseing/preflight-detect/internal/rules"
	"github.com/Amirhosseing/preflight-detect/internal/schema"
)

func TestHTMLReportEscapesEvidence(t *testing.T) {
	rep := ScanReport{
		Schema:        "preflight-detect.report/v1",
		Version:       "test",
		FilesScanned:  1,
		EventsScanned: 1,
		Sessions:      1,
		RulesLoaded:   1,
		Findings: []rules.Finding{{
			RuleID:      "PD-999",
			Title:       "XSS <test>",
			Severity:    "high",
			Description: "desc",
			Evidence:    `<script>alert("x")</script>`,
			Tags:        []string{"<b>tag</b>"},
		}},
	}
	out, err := RenderScanHTML(rep)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, `<script>alert("x")</script>`) {
		t.Fatalf("HTML report contains unescaped evidence")
	}
	if !strings.Contains(out, "&lt;script&gt;alert") {
		t.Fatalf("escaped evidence missing from HTML report")
	}
	if !strings.Contains(out, "<!doctype html>") {
		t.Fatalf("doctype missing")
	}
}

func TestOCSFReportValid(t *testing.T) {
	rep := ScanReport{
		Version: "test", Findings: []rules.Finding{
			{
				RuleID: "PD-001", Title: "Pipe to shell", Severity: "critical", Description: "curl piped to shell",
				Evidence: "command: curl | bash", SessionID: "s1", Timestamp: "2026-12-16T10:00:00Z",
				Tags: []string{"execution"}, References: []string{"https://example.test/ref"},
				FalsePositives: []string{"install script"}, EventIDs: []string{"E-1"},
				MatchedEvents: []schema.Event{{"command.text": "curl | bash", "event.type": "command"}},
			},
			{RuleID: "PD-002", Title: "Low thing", Severity: "low", Description: "low", Evidence: "ev", Timestamp: "not-a-time"},
		},
	}
	out, err := RenderScanOCSF(rep)
	if err != nil {
		t.Fatal(err)
	}
	var events []struct {
		ClassUID    int    `json:"class_uid"`
		ClassName   string `json:"class_name"`
		CategoryUID int    `json:"category_uid"`
		ActivityID  int    `json:"activity_id"`
		TypeUID     int    `json:"type_uid"`
		Time        int64  `json:"time"`
		SeverityID  int    `json:"severity_id"`
		Severity    string `json:"severity"`
		StatusID    int    `json:"status_id"`
		Metadata    struct {
			Version string `json:"version"`
			Product struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"product"`
		} `json:"metadata"`
		FindingInfo struct {
			Title string `json:"title"`
			Desc  string `json:"desc"`
			UID   string `json:"uid"`
		} `json:"finding_info"`
		Evidences []struct {
			Data map[string]any `json:"data"`
		} `json:"evidences"`
		Unmapped map[string]any `json:"unmapped"`
	}
	if err := json.Unmarshal([]byte(out), &events); err != nil {
		t.Fatalf("invalid OCSF JSON: %v\n%s", err, out)
	}
	if len(events) != 2 {
		t.Fatalf("events = %d", len(events))
	}
	e := events[0]
	if e.ClassUID != 2004 || e.ClassName != "Detection Finding" || e.CategoryUID != 2 || e.ActivityID != 1 || e.TypeUID != 200401 {
		t.Errorf("OCSF header = %+v", e)
	}
	if e.SeverityID != 5 || e.Severity != "Critical" || e.StatusID != 1 || e.Time != 1797415200000 {
		t.Errorf("OCSF severity/time = %+v", e)
	}
	if e.Metadata.Version != "1.3.0" || e.Metadata.Product.Name != "Preflight Detect" || e.Metadata.Product.Version != "test" {
		t.Errorf("OCSF metadata = %+v", e.Metadata)
	}
	if e.FindingInfo.Title != "Pipe to shell" || e.FindingInfo.UID == "" || e.FindingInfo.Desc != "curl piped to shell" {
		t.Errorf("OCSF finding_info = %+v", e.FindingInfo)
	}
	if len(e.Evidences) != 1 || e.Evidences[0].Data["evidence"] != "command: curl | bash" || e.Evidences[0].Data["session_id"] != "s1" {
		t.Errorf("OCSF evidence = %+v", e.Evidences)
	}
	if e.Unmapped["rule_id"] != "PD-001" || e.Unmapped["source_timestamp"] != "2026-12-16T10:00:00Z" {
		t.Errorf("OCSF unmapped = %+v", e.Unmapped)
	}
	// Severity mapping, missing timestamp and deterministic UID.
	if events[1].SeverityID != 2 || events[1].Severity != "Low" || events[1].Time != 0 {
		t.Errorf("second event = %+v", events[1])
	}
	out2, _ := RenderScanOCSF(rep)
	if out != out2 {
		t.Error("OCSF output must be deterministic")
	}
	empty, err := RenderScanOCSF(ScanReport{Version: "test"})
	if err != nil || strings.TrimSpace(empty) != "[]" {
		t.Errorf("empty OCSF = %q, %v", empty, err)
	}
}

func TestSARIFReportValidJSON(t *testing.T) {
	rs, err := rules.LoadDir(filepath.Join("..", "..", "rules"))
	if err != nil {
		t.Fatal(err)
	}
	finding := rules.Finding{
		RuleID:        "PD-001",
		Title:         "test",
		Severity:      "high",
		Description:   "desc",
		Evidence:      "command: curl | bash",
		SessionID:     "s1",
		Timestamp:     "2026-12-16T10:00:00Z",
		MatchedEvents: []schema.Event{{"source.file": "trace.jsonl", "source.line": 4, "command.text": "curl | bash", "event.type": "command"}},
	}
	rep := BuildScan(rs, normalize.Result{}, []rules.Finding{finding}, "test")
	out, err := RenderScanSARIF(rs, rep)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if doc["version"] != "2.1.0" {
		t.Fatalf("SARIF version = %v", doc["version"])
	}
	if !strings.Contains(out, `"ruleId": "PD-001"`) {
		t.Fatalf("ruleId missing")
	}
}
