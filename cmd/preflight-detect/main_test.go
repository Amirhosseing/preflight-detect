package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func repoPath(parts ...string) string {
	all := append([]string{"..", ".."}, parts...)
	return filepath.Join(all...)
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	code := run(args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func TestVersionAndHelp(t *testing.T) {
	code, out, _ := runCLI(t, "version")
	if code != 0 || !strings.Contains(out, "0.2.0") {
		t.Fatalf("version: code=%d out=%q", code, out)
	}
	code, out, _ = runCLI(t, "help")
	if code != 0 || !strings.Contains(out, "preflight-detect scan") {
		t.Fatalf("help: code=%d out=%q", code, out)
	}
	code, _, _ = runCLI(t, "nope")
	if code != exitError {
		t.Fatalf("unknown command code=%d", code)
	}
}

func TestRulesCommand(t *testing.T) {
	code, out, errOut := runCLI(t, "rules", "--rules", repoPath("rules"))
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "PD-001") || !strings.Contains(out, "25 rule(s)") {
		t.Errorf("unexpected rules output:\n%s", out)
	}
	code, out, _ = runCLI(t, "rules", "--rules", repoPath("rules"), "--json")
	if code != 0 {
		t.Fatalf("json rules code=%d", code)
	}
	var list []map[string]any
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		t.Fatalf("invalid rules JSON: %v", err)
	}
	if len(list) != 25 {
		t.Errorf("JSON rules = %d, want 25", len(list))
	}
}

func TestTestCommand(t *testing.T) {
	code, out, errOut := runCLI(t, "test", "--rules", repoPath("rules"), "--fixtures", repoPath("fixtures"))
	if code != 0 {
		t.Fatalf("code=%d stderr=%s\n%s", code, errOut, out)
	}
	if !strings.Contains(out, "All fixtures passed.") || !strings.Contains(out, "Fixtures: 18") {
		t.Errorf("unexpected test output:\n%s", out)
	}
	code, out, _ = runCLI(t, "test", "--rules", repoPath("rules"), "--fixtures", repoPath("fixtures"), "--out", "json", "--min-coverage", "100")
	if code != 0 {
		t.Fatalf("json test code=%d", code)
	}
	var rep map[string]any
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid test JSON: %v", err)
	}
	if rep["schema"] != "preflight-detect.replay/v1" {
		t.Errorf("schema = %v", rep["schema"])
	}
}

func TestScanCommandGateAndFormats(t *testing.T) {
	fixture := repoPath("fixtures", "attacks", "claude-download-exec.jsonl")
	code, out, errOut := runCLI(t, "scan", fixture, "--rules", repoPath("rules"), "--fail-on", "none")
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "PD-001") || !strings.Contains(out, "Findings: 3") {
		t.Errorf("unexpected scan output:\n%s", out)
	}
	// Default fail-on is high: attack findings must produce exit code 2.
	code, _, _ = runCLI(t, "scan", fixture, "--rules", repoPath("rules"))
	if code != exitFindings {
		t.Fatalf("gate exit = %d, want %d", code, exitFindings)
	}
	// JSON output and damage on benign input.
	benign := repoPath("fixtures", "benign", "claude-dev-workflow.jsonl")
	code, out, errOut = runCLI(t, "scan", "--rules", repoPath("rules"), "--out", "json", "--fail-on", "none", benign)
	if code != 0 {
		t.Fatalf("benign scan code=%d stderr=%s", code, errOut)
	}
	var rep struct {
		Findings []any `json:"findings"`
		Events   int   `json:"events_scanned"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid scan JSON: %v", err)
	}
	if len(rep.Findings) != 0 || rep.Events == 0 {
		t.Errorf("benign scan report: findings=%d events=%d", len(rep.Findings), rep.Events)
	}
	// SARIF, OCSF, HTML and Markdown renderers should succeed.
	for _, format := range []string{"sarif", "ocsf", "html", "markdown"} {
		code, out, errOut = runCLI(t, "scan", fixture, "--rules", repoPath("rules"), "--out", format, "--fail-on", "none")
		if code != 0 {
			t.Errorf("%s scan code=%d stderr=%s", format, code, errOut)
		}
		if format == "sarif" && !strings.Contains(out, `"version": "2.1.0"`) {
			t.Errorf("SARIF output missing version")
		}
		if format == "ocsf" {
			var events []map[string]any
			if err := json.Unmarshal([]byte(out), &events); err != nil || len(events) == 0 {
				t.Errorf("OCSF output invalid: err=%v len=%d", err, len(events))
			} else if events[0]["class_uid"].(float64) != 2004 {
				t.Errorf("OCSF class_uid = %v, want 2004", events[0]["class_uid"])
			}
		}
		if format == "html" && !strings.Contains(out, "<!doctype html>") {
			t.Errorf("HTML output missing doctype")
		}
	}
	// Output file should be created.
	outFile := filepath.Join(t.TempDir(), "report.html")
	code, _, errOut = runCLI(t, "scan", fixture, "--rules", repoPath("rules"), "--out", "html", "--fail-on", "none", "--output", outFile)
	if code != 0 {
		t.Fatalf("file output code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(readFile(t, outFile), "Preflight") {
		t.Errorf("HTML file not written correctly")
	}
}

func TestCoverageDoctorExplainConvert(t *testing.T) {
	code, out, errOut := runCLI(t, "coverage", "--rules", repoPath("rules"), "--fixtures", repoPath("fixtures"))
	if code != 0 || !strings.Contains(out, "25 / 25 (100.0%)") {
		t.Fatalf("coverage code=%d stderr=%s\n%s", code, errOut, out)
	}
	code, out, errOut = runCLI(t, "doctor", "--rules", repoPath("rules"), "--fixtures", repoPath("fixtures"))
	if code != 0 || !strings.Contains(out, "status:       OK") {
		t.Fatalf("doctor code=%d stderr=%s\n%s", code, errOut, out)
	}
	code, out, _ = runCLI(t, "explain", "PD-008", "--rules", repoPath("rules"))
	if code != 0 || !strings.Contains(out, "Sensitive file read followed by network egress") || !strings.Contains(out, "Sequence window") {
		t.Errorf("explain output:\n%s", out)
	}
	code, out, _ = runCLI(t, "convert", "--rules", repoPath("rules"), "--format", "kql", "--rule", "PD-001")
	if code != 0 || !strings.Contains(out, "AgentTelemetry") {
		t.Errorf("convert output:\n%s", out)
	}
	code, out, errOut = runCLI(t, "normalize", repoPath("fixtures", "attacks", "claude-download-exec.jsonl"), "--format", "claude")
	if code != 0 {
		t.Fatalf("normalize code=%d stderr=%s", code, errOut)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 5 {
		t.Errorf("normalize produced %d lines, want 5", len(lines))
	}
	for _, line := range lines {
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("normalize line is not JSON: %v", err)
		}
	}
}
