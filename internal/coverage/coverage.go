// Package coverage summarizes which rules, severities and MITRE techniques are
// exercised by the fixture suite.
package coverage

import (
	"math"
	"sort"
	"strings"

	"github.com/Amirhosseing/preflight-detect/internal/replay"
	"github.com/Amirhosseing/preflight-detect/internal/rules"
)

// RuleCoverage describes fixture coverage for one rule.
type RuleCoverage struct {
	RuleID      string   `json:"rule_id"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Tested      bool     `json:"tested"`
	TriggeredBy []string `json:"triggered_by,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

// Technique aggregates rules tagged with an ATT&CK or ATLAS technique.
type Technique struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Rules       []string `json:"rules"`
	TestedRules []string `json:"tested_rules,omitempty"`
	Total       int      `json:"total"`
	Tested      int      `json:"tested"`
	Coverage    float64  `json:"coverage_pct"`
}

// SeverityCoverage aggregates rule testing by severity.
type SeverityCoverage struct {
	Total    int     `json:"total"`
	Tested   int     `json:"tested"`
	Coverage float64 `json:"coverage_pct"`
}

// Report is the JSON-serializable coverage document.
type Report struct {
	Schema          string                      `json:"schema"`
	RulesTotal      int                         `json:"rules_total"`
	RulesTested     int                         `json:"rules_tested"`
	CoveragePct     float64                     `json:"coverage_pct"`
	FixturesTotal   int                         `json:"fixtures_total"`
	FixturesPassed  int                         `json:"fixtures_passed"`
	Events          int                         `json:"events"`
	Rules           []RuleCoverage              `json:"rules"`
	Attack          []Technique                 `json:"attack"`
	Atlas           []Technique                 `json:"atlas"`
	Severity        map[string]SeverityCoverage `json:"severity"`
	UntestedRuleIDs []string                    `json:"untested_rule_ids,omitempty"`
}

var atlasNames = map[string]string{
	"AML.T0010": "AI Supply Chain Compromise",
	"AML.T0011": "User Execution",
	"AML.T0025": "Exfiltration via Cyber Means",
	"AML.T0035": "AI Artifact Collection",
	"AML.T0050": "Command and Scripting Interpreter",
	"AML.T0051": "LLM Prompt Injection",
	"AML.T0053": "AI Agent Tool Invocation",
	"AML.T0054": "LLM Jailbreak",
	"AML.T0055": "Unsecured Credentials",
	"AML.T0056": "Extract LLM System Prompt",
	"AML.T0057": "LLM Data Leakage",
	"AML.T0072": "Reverse Shell",
	"AML.T0075": "Cloud Service Discovery",
	"AML.T0081": "Modify AI Agent Configuration",
	"AML.T0082": "RAG Credential Harvesting",
	"AML.T0083": "Credentials from AI Agent Configuration",
	"AML.T0084": "Discover AI Agent Configuration",
	"AML.T0086": "Exfiltration via AI Agent Tool Invocation",
	"AML.T0090": "OS Credential Dumping",
	"AML.T0092": "Manipulate User LLM Chat History",
	"AML.T0101": "Data Destruction via AI Agent Tool Invocation",
}

var attackNames = map[string]string{
	"T1003.001": "LSASS Memory",
	"T1003.008": "/etc/passwd and /etc/shadow",
	"T1027":     "Obfuscated Files or Information",
	"T1041":     "Exfiltration Over C2 Channel",
	"T1053.003": "Cron",
	"T1053.005": "Scheduled Task",
	"T1059.001": "PowerShell",
	"T1059.004": "Unix Shell",
	"T1070.003": "Clear Command History",
	"T1098.004": "SSH Authorized Keys",
	"T1105":     "Ingress Tool Transfer",
	"T1195.001": "Compromise Software Dependencies and Development Tools",
	"T1485":     "Data Destruction",
	"T1547.001": "Registry Run Keys / Startup Folder",
	"T1548":     "Abuse Elevation Control Mechanism",
	"T1552.001": "Credentials In Files",
	"T1552.005": "Cloud Instance Metadata API",
	"T1560.001": "Archive via Utility",
	"T1562.001": "Disable or Modify Tools",
	"T1567.002": "Exfiltration to Cloud Storage",
}

// Build computes coverage from rules and a replay report.
func Build(rs *rules.RuleSet, rep replay.Report) Report {
	r := Report{
		Schema:         "preflight-detect.coverage/v1",
		RulesTotal:     len(rs.Rules),
		FixturesTotal:  rep.Fixtures,
		FixturesPassed: rep.Passed,
		Events:         rep.Events,
		Severity:       map[string]SeverityCoverage{},
	}
	tested := map[string]bool{}
	for id, fixtures := range rep.TriggeredBy {
		if len(fixtures) > 0 {
			tested[id] = true
		}
	}
	attack := map[string]*Technique{}
	atlas := map[string]*Technique{}
	for _, rule := range rs.Rules {
		rc := RuleCoverage{
			RuleID:      rule.ID,
			Title:       rule.Title,
			Severity:    rule.Severity,
			Tested:      tested[rule.ID],
			TriggeredBy: rep.TriggeredBy[rule.ID],
			Tags:        append([]string(nil), rule.Tags...),
		}
		r.Rules = append(r.Rules, rc)
		sev := r.Severity[rule.Severity]
		sev.Total++
		if rc.Tested {
			r.RulesTested++
			sev.Tested++
		}
		r.Severity[rule.Severity] = sev
		if !rc.Tested {
			r.UntestedRuleIDs = append(r.UntestedRuleIDs, rule.ID)
		}
		for _, tag := range rule.Tags {
			lt := strings.ToLower(strings.TrimSpace(tag))
			switch {
			case strings.HasPrefix(lt, "attack."):
				id := strings.ToUpper(strings.TrimPrefix(lt, "attack."))
				// attack.execution etc. are tactic tags in Sigma, not techniques.
				if !isAttackTechnique(id) {
					continue
				}
				addTechnique(attack, id, attackNames[id], rule.ID, rc.Tested)
			case strings.HasPrefix(lt, "atlas."):
				id := strings.ToUpper(strings.TrimPrefix(lt, "atlas."))
				addTechnique(atlas, id, atlasNames[id], rule.ID, rc.Tested)
			}
		}
	}
	sort.Strings(r.UntestedRuleIDs)
	sort.Slice(r.Rules, func(i, j int) bool { return r.Rules[i].RuleID < r.Rules[j].RuleID })
	r.Attack = techniqueList(attack)
	r.Atlas = techniqueList(atlas)
	for sev, sc := range r.Severity {
		if sc.Total > 0 {
			sc.Coverage = pct(sc.Tested, sc.Total)
		}
		r.Severity[sev] = sc
	}
	if r.RulesTotal > 0 {
		r.CoveragePct = pct(r.RulesTested, r.RulesTotal)
	}
	return r
}

func isAttackTechnique(id string) bool {
	if len(id) < 5 || id[0] != 'T' {
		return false
	}
	for i := 1; i < len(id); i++ {
		if id[i] == '.' {
			continue
		}
		if id[i] < '0' || id[i] > '9' {
			return false
		}
	}
	return true
}

func addTechnique(m map[string]*Technique, id, name, ruleID string, isTested bool) {
	t, ok := m[id]
	if !ok {
		if name == "" {
			name = id
		}
		t = &Technique{ID: id, Name: name}
		m[id] = t
	}
	t.Rules = append(t.Rules, ruleID)
	t.Total++
	if isTested {
		t.TestedRules = append(t.TestedRules, ruleID)
		t.Tested++
	}
}

func techniqueList(m map[string]*Technique) []Technique {
	out := make([]Technique, 0, len(m))
	for _, t := range m {
		sort.Strings(t.Rules)
		sort.Strings(t.TestedRules)
		if t.Total > 0 {
			t.Coverage = pct(t.Tested, t.Total)
		}
		out = append(out, *t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func pct(part, total int) float64 {
	if total == 0 {
		return 0
	}
	return math.Round(float64(part)/float64(total)*1000) / 10
}
