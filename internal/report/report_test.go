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
