// Package report renders scan, replay and coverage results.
package report

import (
	"encoding/json"
	"strings"

	"github.com/Amirhosseing/preflight-detect/internal/normalize"
	"github.com/Amirhosseing/preflight-detect/internal/rules"
)

// ScanReport is the JSON document emitted by `scan --out json`.
type ScanReport struct {
	Schema          string          `json:"schema"`
	Tool            string          `json:"tool"`
	Version         string          `json:"version"`
	FilesScanned    int             `json:"files_scanned"`
	FilesUnreadable int             `json:"files_unreadable"`
	EventsScanned   int             `json:"events_scanned"`
	Sessions        int             `json:"sessions"`
	RulesLoaded     int             `json:"rules_loaded"`
	Redactions      int             `json:"redactions"`
	Findings        []rules.Finding `json:"findings"`
	Warnings        []string        `json:"warnings,omitempty"`
}

// BuildScan creates a ScanReport.
func BuildScan(rs *rules.RuleSet, nres normalize.Result, findings []rules.Finding, version string) ScanReport {
	sessions := map[string]bool{}
	for _, ev := range nres.Events {
		if sid := ev.SessionID(); sid != "" {
			sessions[sid] = true
		}
	}
	if findings == nil {
		findings = []rules.Finding{}
	}
	return ScanReport{
		Schema:          "preflight-detect.report/v1",
		Tool:            "preflight-detect",
		Version:         version,
		FilesScanned:    nres.FilesScanned,
		FilesUnreadable: nres.FilesUnreadable,
		EventsScanned:   len(nres.Events),
		Sessions:        len(sessions),
		RulesLoaded:     len(rs.Rules),
		Redactions:      nres.Redactions,
		Findings:        findings,
		Warnings:        nres.Warnings,
	}
}

// SeverityCounts returns counts by severity.
func (r ScanReport) SeverityCounts() map[string]int {
	counts := map[string]int{}
	for _, f := range r.Findings {
		counts[f.Severity]++
	}
	return counts
}

// RenderScanText renders a terminal-friendly scan report.
func RenderScanText(r ScanReport) string {
	var b strings.Builder
	b.WriteString("Preflight Detect " + r.Version + "\n")
	b.WriteString("──────────────────────────────────────────────────────────────────────\n")
	b.WriteString("Files scanned: " + itoa(r.FilesScanned) + "   Events: " + itoa(r.EventsScanned) + "   Sessions: " + itoa(r.Sessions) + "   Rules: " + itoa(r.RulesLoaded) + "\n")
	if r.Redactions > 0 {
		b.WriteString("Redactions applied: " + itoa(r.Redactions) + "\n")
	}
	counts := r.SeverityCounts()
	b.WriteString("Findings: " + itoa(len(r.Findings)) + "  (critical " + itoa(counts["critical"]) + ", high " + itoa(counts["high"]) + ", medium " + itoa(counts["medium"]) + ", low " + itoa(counts["low"]) + ", info " + itoa(counts["info"]) + ")\n")
	if len(r.Warnings) > 0 {
		b.WriteString("Warnings: " + itoa(len(r.Warnings)) + "\n")
		limit := len(r.Warnings)
		if limit > 5 {
			limit = 5
		}
		for _, w := range r.Warnings[:limit] {
			b.WriteString("  ! " + w + "\n")
		}
		if len(r.Warnings) > limit {
			b.WriteString("  ! … " + itoa(len(r.Warnings)-limit) + " more warning(s)\n")
		}
	}
	if len(r.Findings) == 0 {
		b.WriteString("\nNo findings.\n")
		return b.String()
	}
	b.WriteString("\n")
	for i, f := range r.Findings {
		b.WriteString("[" + strings.ToUpper(f.Severity) + "] " + f.RuleID + "  " + f.Title + "\n")
		if f.SessionID != "" || f.Timestamp != "" {
			b.WriteString("  session: " + f.SessionID + "   time: " + f.Timestamp + "\n")
		}
		b.WriteString("  evidence: " + f.Evidence + "\n")
		b.WriteString("  " + f.Description + "\n")
		if len(f.Tags) > 0 {
			b.WriteString("  tags: " + strings.Join(f.Tags, ", ") + "\n")
		}
		if i < len(r.Findings)-1 {
			b.WriteString("\n")
		}
	}
	return b.String()
}

// RenderScanJSON renders the JSON report.
func RenderScanJSON(r ScanReport) (string, error) {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

// RenderScanMarkdown renders a Markdown report suitable for a PR comment.
func RenderScanMarkdown(r ScanReport) string {
	var b strings.Builder
	b.WriteString("# Preflight Detect report\n\n")
	b.WriteString("| Metric | Value |\n|---|---:|\n")
	b.WriteString("| Files scanned | " + itoa(r.FilesScanned) + " |\n")
	b.WriteString("| Events analyzed | " + itoa(r.EventsScanned) + " |\n")
	b.WriteString("| Sessions | " + itoa(r.Sessions) + " |\n")
	b.WriteString("| Rules loaded | " + itoa(r.RulesLoaded) + " |\n")
	b.WriteString("| Findings | " + itoa(len(r.Findings)) + " |\n")
	if r.Redactions > 0 {
		b.WriteString("| Secret redactions | " + itoa(r.Redactions) + " |\n")
	}
	b.WriteString("\n")
	if len(r.Findings) == 0 {
		b.WriteString("No detections fired.\n")
		return b.String()
	}
	counts := r.SeverityCounts()
	b.WriteString("**Severity:** critical " + itoa(counts["critical"]) + " · high " + itoa(counts["high"]) + " · medium " + itoa(counts["medium"]) + " · low " + itoa(counts["low"]) + "\n\n")
	b.WriteString("| Severity | Rule | Title | Session | Evidence |\n|---|---|---|---|---|\n")
	for _, f := range r.Findings {
		b.WriteString("| " + mdCell(strings.ToUpper(f.Severity)) + " | " + mdCell(f.RuleID) + " | " + mdCell(f.Title) + " | " + mdCell(f.SessionID) + " | `" + strings.ReplaceAll(mdCell(f.Evidence), "`", "'") + "` |\n")
	}
	b.WriteString("\n")
	seen := map[string]bool{}
	for _, f := range r.Findings {
		if seen[f.RuleID] {
			continue
		}
		seen[f.RuleID] = true
		b.WriteString("### " + f.RuleID + " — " + f.Title + "\n\n")
		b.WriteString(f.Description + "\n\n")
		if len(f.Tags) > 0 {
			b.WriteString("**Tags:** " + strings.Join(f.Tags, ", ") + "\n\n")
		}
	}
	return b.String()
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func itoa(n int) string {
	return strings.TrimSpace(jsonNumber(n))
}

func jsonNumber(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// SortedSeverities returns severities in descending order that exist in counts.
func SortedSeverities(counts map[string]int) []string {
	order := []string{"critical", "high", "medium", "low", "info"}
	out := make([]string, 0, len(order))
	for _, s := range order {
		if counts[s] > 0 {
			out = append(out, s)
		}
	}
	return out
}
