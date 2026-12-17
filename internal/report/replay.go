package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Amirhosseing/preflight-detect/internal/coverage"
	"github.com/Amirhosseing/preflight-detect/internal/replay"
)

// RenderReplayText renders a terminal-friendly fixture report.
func RenderReplayText(rep replay.Report) string {
	var b strings.Builder
	b.WriteString("Preflight Detect fixture replay\n")
	b.WriteString("──────────────────────────────────────────────────────────────────────\n")
	fmt.Fprintf(&b, "Fixtures: %d   Passed: %d   Failed: %d   Events: %d   Findings: %d   Rules: %d\n\n", rep.Fixtures, rep.Passed, rep.Failed, rep.Events, rep.Findings, rep.RulesLoaded)
	for _, r := range rep.Results {
		status := "PASS"
		if !r.Passed {
			status = "FAIL"
		}
		fmt.Fprintf(&b, "[%s] %s  (%s, %d events, %d findings)\n", status, r.Path, r.Format, r.EventCount, r.Findings)
		if r.Description != "" {
			b.WriteString("       " + r.Description + "\n")
		}
		if r.Error != "" {
			b.WriteString("       error: " + r.Error + "\n")
		}
		if len(r.Missing) > 0 {
			b.WriteString("       missing: " + strings.Join(r.Missing, ", ") + "\n")
		}
		if len(r.Unexpected) > 0 {
			b.WriteString("       unexpected: " + strings.Join(r.Unexpected, ", ") + "\n")
		}
		for _, w := range r.Warnings {
			b.WriteString("       warning: " + w + "\n")
		}
	}
	if rep.Failed == 0 {
		b.WriteString("\nAll fixtures passed.\n")
	} else {
		fmt.Fprintf(&b, "\n%d fixture(s) failed.\n", rep.Failed)
	}
	return b.String()
}

// RenderReplayJSON renders replay results as JSON.
func RenderReplayJSON(rep replay.Report) (string, error) {
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

// RenderReplayMarkdown renders a fixture report for a PR comment or CI summary.
func RenderReplayMarkdown(rep replay.Report) string {
	var b strings.Builder
	b.WriteString("# Preflight Detect fixture replay\n\n")
	fmt.Fprintf(&b, "**%d / %d fixtures passed** · %d events · %d findings · %d rules\n\n", rep.Passed, rep.Fixtures, rep.Events, rep.Findings, rep.RulesLoaded)
	b.WriteString("| Status | Fixture | Format | Events | Findings | Missing / unexpected |\n|---|---|---|---:|---:|---|\n")
	for _, r := range rep.Results {
		status := "✅ PASS"
		if !r.Passed {
			status = "❌ FAIL"
		}
		detail := ""
		if r.Error != "" {
			detail = r.Error
		} else {
			if len(r.Missing) > 0 {
				detail += "missing: " + strings.Join(r.Missing, ", ") + " "
			}
			if len(r.Unexpected) > 0 {
				detail += "unexpected: " + strings.Join(r.Unexpected, ", ")
			}
		}
		fmt.Fprintf(&b, "| %s | `%s` | %s | %d | %d | %s |\n", status, r.Path, r.Format, r.EventCount, r.Findings, mdCell(detail))
	}
	b.WriteString("\n")
	for _, r := range rep.Results {
		if r.Passed {
			continue
		}
		fmt.Fprintf(&b, "### `%s`\n\n", r.Path)
		if r.Error != "" {
			fmt.Fprintf(&b, "- Error: %s\n", r.Error)
		}
		if len(r.Missing) > 0 {
			fmt.Fprintf(&b, "- Missing expected rules: %s\n", strings.Join(r.Missing, ", "))
		}
		if len(r.Unexpected) > 0 {
			fmt.Fprintf(&b, "- Unexpected rules: %s\n", strings.Join(r.Unexpected, ", "))
		}
		b.WriteString("\n")
	}
	return b.String()
}

// RenderCoverageText renders coverage as a terminal report.
func RenderCoverageText(c coverage.Report) string {
	var b strings.Builder
	b.WriteString("Preflight Detect coverage\n")
	b.WriteString("──────────────────────────────────────────────────────────────────────\n")
	fmt.Fprintf(&b, "Rule coverage: %d / %d (%.1f%%)   Fixtures passed: %d / %d   Events: %d\n\n", c.RulesTested, c.RulesTotal, c.CoveragePct, c.FixturesPassed, c.FixturesTotal, c.Events)
	b.WriteString("Severity coverage:\n")
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		if sc, ok := c.Severity[sev]; ok && sc.Total > 0 {
			fmt.Fprintf(&b, "  %-8s %d / %d (%.1f%%)\n", sev, sc.Tested, sc.Total, sc.Coverage)
		}
	}
	if len(c.Atlas) > 0 {
		b.WriteString("\nMITRE ATLAS techniques:\n")
		for _, t := range c.Atlas {
			fmt.Fprintf(&b, "  %-11s %-4s %d / %d  %s\n", t.ID, fmt.Sprintf("%.0f%%", t.Coverage), t.Tested, t.Total, t.Name)
		}
	}
	if len(c.Attack) > 0 {
		b.WriteString("\nMITRE ATT&CK techniques:\n")
		for _, t := range c.Attack {
			fmt.Fprintf(&b, "  %-11s %-4s %d / %d  %s\n", t.ID, fmt.Sprintf("%.0f%%", t.Coverage), t.Tested, t.Total, t.Name)
		}
	}
	if len(c.UntestedRuleIDs) > 0 {
		b.WriteString("\nUntested rules:\n  " + strings.Join(c.UntestedRuleIDs, ", ") + "\n")
	} else {
		b.WriteString("\nEvery rule is exercised by at least one fixture.\n")
	}
	return b.String()
}

// RenderCoverageJSON renders coverage as JSON.
func RenderCoverageJSON(c coverage.Report) (string, error) {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

// RenderCoverageMarkdown renders coverage as Markdown.
func RenderCoverageMarkdown(c coverage.Report) string {
	var b strings.Builder
	b.WriteString("# Preflight Detect coverage\n\n")
	fmt.Fprintf(&b, "**Rule coverage: %d / %d (%.1f%%)** · fixtures passed: %d / %d · events: %d\n\n", c.RulesTested, c.RulesTotal, c.CoveragePct, c.FixturesPassed, c.FixturesTotal, c.Events)
	b.WriteString("## Severity\n\n| Severity | Tested | Total | Coverage |\n|---|---:|---:|---:|\n")
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		if sc, ok := c.Severity[sev]; ok && sc.Total > 0 {
			fmt.Fprintf(&b, "| %s | %d | %d | %.1f%% |\n", sev, sc.Tested, sc.Total, sc.Coverage)
		}
	}
	if len(c.Atlas) > 0 {
		b.WriteString("\n## MITRE ATLAS\n\n| Technique | Name | Tested | Total | Coverage |\n|---|---|---:|---:|---:|\n")
		for _, t := range c.Atlas {
			fmt.Fprintf(&b, "| %s | %s | %d | %d | %.1f%% |\n", t.ID, mdCell(t.Name), t.Tested, t.Total, t.Coverage)
		}
	}
	if len(c.Attack) > 0 {
		b.WriteString("\n## MITRE ATT&CK\n\n| Technique | Name | Tested | Total | Coverage |\n|---|---|---:|---:|---:|\n")
		for _, t := range c.Attack {
			fmt.Fprintf(&b, "| %s | %s | %d | %d | %.1f%% |\n", t.ID, mdCell(t.Name), t.Tested, t.Total, t.Coverage)
		}
	}
	if len(c.UntestedRuleIDs) > 0 {
		b.WriteString("\n## Untested rules\n\n")
		for _, id := range c.UntestedRuleIDs {
			b.WriteString("- " + id + "\n")
		}
	} else {
		b.WriteString("\nEvery rule is exercised by at least one fixture.\n")
	}
	return b.String()
}

// SortedKeys returns sorted map keys (used by tests and stable output).
func SortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
