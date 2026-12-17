package backend

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amirhosseing/preflight-detect/internal/rules"
)

func repoRules(t *testing.T) *rules.RuleSet {
	t.Helper()
	rs, err := rules.LoadDir(filepath.Join("..", "..", "rules"))
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func TestSigmaConversion(t *testing.T) {
	rs := repoRules(t)
	out, st, err := Convert(rs, "sigma", "")
	if err != nil {
		t.Fatal(err)
	}
	if st.Converted == 0 {
		t.Fatal("no rules converted")
	}
	if len(st.Skipped) == 0 {
		t.Fatal("expected sequence/negation rules to be skipped")
	}
	if !strings.Contains(out, "x-preflight-detect-rule: PD-019") {
		t.Errorf("sigma output missing PD-019")
	}
	if !strings.Contains(out, "condition: selection") {
		t.Errorf("sigma output missing condition")
	}
	if !strings.Contains(out, "skipped: PD-008") {
		t.Errorf("sigma output should list skipped sequence rule PD-008")
	}
}

func TestSingleRuleConversion(t *testing.T) {
	rs := repoRules(t)
	out, st, err := Convert(rs, "sigma", "PD-019")
	if err != nil {
		t.Fatal(err)
	}
	if st.Converted != 1 || len(st.Skipped) != 0 {
		t.Fatalf("stats = %+v", st)
	}
	if !strings.Contains(out, "Direct prompt injection in user prompt") {
		t.Errorf("missing rule title")
	}
	if _, _, err := Convert(rs, "sigma", "PD-999"); err == nil {
		t.Fatal("expected unknown rule error")
	}
}

func TestKQLAndSplunkConversion(t *testing.T) {
	rs := repoRules(t)
	kql, st, err := Convert(rs, "kql", "PD-001")
	if err != nil {
		t.Fatal(err)
	}
	if st.Converted != 1 || !strings.Contains(kql, "AgentTelemetry") || !strings.Contains(kql, "command_text matches regex") {
		t.Errorf("unexpected KQL output: %s", kql)
	}
	sp, st, err := Convert(rs, "splunk", "PD-012")
	if err != nil {
		t.Fatal(err)
	}
	if st.Converted != 1 || !strings.Contains(sp, "index=agent_telemetry") || !strings.Contains(sp, `match(file.path,`) {
		t.Errorf("unexpected Splunk output: %s", sp)
	}
	if _, _, err := Convert(rs, "not-a-backend", ""); err == nil {
		t.Fatal("expected unsupported backend error")
	}
}
