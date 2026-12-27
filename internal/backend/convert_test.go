package backend

import (
	"bytes"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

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

// parseSigmaDocs decodes every YAML document in a Sigma stream, including the
// leading comment block.
func parseSigmaDocs(t *testing.T, out string) []map[string]any {
	t.Helper()
	dec := yaml.NewDecoder(bytes.NewReader([]byte(out)))
	var docs []map[string]any
	for {
		var doc map[string]any
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("sigma output is not valid YAML: %v\n%s", err, out)
		}
		if len(doc) == 0 {
			continue
		}
		docs = append(docs, doc)
	}
	return docs
}

func TestEveryBuiltinRuleConvertsToSigma(t *testing.T) {
	rs := repoRules(t)
	out, st, err := Convert(rs, "sigma", "")
	if err != nil {
		t.Fatal(err)
	}
	if st.Converted != len(rs.Rules) {
		t.Fatalf("converted %d of %d rules (skipped %+v)", st.Converted, len(rs.Rules), st.Skipped)
	}
	if len(st.Skipped) != 0 {
		t.Fatalf("unexpected skipped rules: %+v", st.Skipped)
	}
	docs := parseSigmaDocs(t, out)
	byNative := map[string][]map[string]any{}
	ids := map[string]bool{}
	for _, doc := range docs {
		id, _ := doc["id"].(string)
		if id == "" {
			t.Fatalf("sigma document without id: %v", doc)
		}
		if ids[id] {
			t.Fatalf("duplicate sigma document id %s", id)
		}
		ids[id] = true
		if status, _ := doc["status"].(string); status != "experimental" {
			t.Errorf("sigma document %v status = %q, want experimental", doc["title"], status)
		}
		native, _ := doc["x-preflight-detect-rule"].(string)
		if native == "" {
			t.Fatalf("sigma document missing x-preflight-detect-rule: %v", doc)
		}
		byNative[native] = append(byNative[native], doc)
	}
	for _, rule := range rs.Rules {
		ruleDocs := byNative[rule.ID]
		if len(ruleDocs) == 0 {
			t.Errorf("%s missing from sigma output", rule.ID)
			continue
		}
		if rule.Detection.Mode() == "sequence" {
			// stages + correlation
			if len(ruleDocs) != len(rule.Detection.Sequence)+1 {
				t.Errorf("%s: got %d sigma docs, want %d", rule.ID, len(ruleDocs), len(rule.Detection.Sequence)+1)
			}
			corr := ruleDocs[len(ruleDocs)-1]
			c, ok := corr["correlation"].(map[string]any)
			if !ok {
				t.Errorf("%s: correlation document missing correlation block", rule.ID)
				continue
			}
			if c["type"] != "temporal_ordered" || c["timespan"] != "15m" {
				t.Errorf("%s: unexpected correlation %v", rule.ID, c)
			}
			if _, hasLogsource := corr["logsource"]; hasLogsource {
				t.Errorf("%s: correlation rule must not carry logsource", rule.ID)
			}
			refs, _ := c["rules"].([]any)
			if len(refs) != len(rule.Detection.Sequence) {
				t.Errorf("%s: correlation rules = %v", rule.ID, c["rules"])
			}
			for i, ref := range refs {
				if ref != ruleDocs[i]["id"] {
					t.Errorf("%s: correlation rule %d does not reference stage document id", rule.ID, i)
				}
			}
			for i, stage := range ruleDocs[:len(ruleDocs)-1] {
				det, ok := stage["detection"].(map[string]any)
				if !ok || det["condition"] == nil {
					t.Errorf("%s stage %d missing detection", rule.ID, i)
				}
				if _, ok := stage["logsource"].(map[string]any); !ok {
					t.Errorf("%s stage %d missing logsource", rule.ID, i)
				}
			}
			continue
		}
		if len(ruleDocs) != 1 {
			t.Errorf("%s: got %d sigma docs, want 1", rule.ID, len(ruleDocs))
			continue
		}
		doc := ruleDocs[0]
		for _, key := range []string{"title", "id", "status", "description", "logsource", "detection", "level", "tags"} {
			if _, ok := doc[key]; !ok {
				t.Errorf("%s: sigma doc missing %q", rule.ID, key)
			}
		}
		ls, _ := doc["logsource"].(map[string]any)
		if ls["product"] == nil || ls["category"] == nil {
			t.Errorf("%s: logsource missing product/category: %v", rule.ID, ls)
		}
	}
	if len(docs) != len(rs.Rules)+4 {
		t.Errorf("sigma docs = %d, want %d rules + 2 extra stage docs for the two sequence rules", len(docs), len(rs.Rules))
	}
}

func TestSigmaNegatedConditionsBecomeFilters(t *testing.T) {
	rs := repoRules(t)
	for _, id := range []string{"PD-005", "PD-021", "PD-025"} {
		out, st, err := Convert(rs, "sigma", id)
		if err != nil {
			t.Fatal(err)
		}
		if st.Converted != 1 || len(st.Skipped) != 0 {
			t.Fatalf("%s: stats %+v", id, st)
		}
		docs := parseSigmaDocs(t, out)
		if len(docs) != 1 {
			t.Fatalf("%s: docs = %d", id, len(docs))
		}
		det, _ := docs[0]["detection"].(map[string]any)
		cond, _ := det["condition"].(string)
		if !strings.Contains(cond, "not filter") {
			t.Errorf("%s: condition %q should exclude the negated filter selection", id, cond)
		}
		if det["filter"] == nil && det["filter_0"] == nil {
			t.Errorf("%s: missing filter selection: %v", id, det)
		}
	}
	out, _, _ := Convert(rs, "sigma", "PD-021")
	if !strings.Contains(out, "|re") || !strings.Contains(out, "not filter") {
		t.Errorf("PD-021 sigma output should keep the positive regex and the negated filter:\n%s", out)
	}
}

func TestSigmaSequenceStageModifiers(t *testing.T) {
	rs := repoRules(t)
	out, st, err := Convert(rs, "sigma", "PD-008")
	if err != nil {
		t.Fatal(err)
	}
	if st.Converted != 1 {
		t.Fatalf("stats = %+v", st)
	}
	for _, want := range []string{"file_path|re", "network_direction", "egress", "correlation:", "temporal_ordered", "group-by:", "event_session_id", "timespan: 15m", "stage 1 of 2", "stage 2 of 2"} {
		if !strings.Contains(out, want) {
			t.Errorf("PD-008 sigma output missing %q:\n%s", want, out)
		}
	}
}

func TestSigmaSingleRuleConversion(t *testing.T) {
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
	if !strings.Contains(out, "prompt_text|re") {
		t.Errorf("missing regex modifier:\n%s", out)
	}
	if _, _, err := Convert(rs, "sigma", "PD-999"); err == nil {
		t.Fatal("expected unknown rule error")
	}
}

func TestConversionIsDeterministic(t *testing.T) {
	rs := repoRules(t)
	for _, format := range Formats {
		a, stA, err := Convert(rs, format, "")
		if err != nil {
			t.Fatal(err)
		}
		b, stB, err := Convert(rs, format, "")
		if err != nil {
			t.Fatal(err)
		}
		if a != b {
			t.Errorf("%s output is not deterministic", format)
		}
		if stA.Converted != len(rs.Rules) || stB.Converted != len(rs.Rules) {
			t.Errorf("%s converted %d/%d, want %d", format, stA.Converted, stB.Converted, len(rs.Rules))
		}
		if len(stA.Skipped) != 0 {
			t.Errorf("%s skipped: %+v", format, stA.Skipped)
		}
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
	if !strings.Contains(kql, "// column map") || !strings.Contains(kql, "command.text -> command_text") {
		t.Errorf("KQL output missing column mapping comment:\n%s", kql)
	}
	sp, st, err := Convert(rs, "splunk", "PD-012")
	if err != nil {
		t.Fatal(err)
	}
	if st.Converted != 1 || !strings.Contains(sp, "search index=agent_telemetry") || !strings.Contains(sp, `match(file.path,`) {
		t.Errorf("unexpected Splunk output: %s", sp)
	}
	if _, _, err := Convert(rs, "not-a-backend", ""); err == nil {
		t.Fatal("expected unsupported backend error")
	}
}

func TestKQLAndSplunkSequenceConversion(t *testing.T) {
	rs := repoRules(t)
	kql, st, err := Convert(rs, "kql", "PD-008")
	if err != nil {
		t.Fatal(err)
	}
	if st.Converted != 1 {
		t.Fatalf("KQL PD-008 stats = %+v", st)
	}
	for _, want := range []string{"let stage_0 =", "let stage_1 =", "| join kind=inner stage_1 on event_session_id", "ts_1 - ts_0 <= 15m", "within 15m"} {
		if !strings.Contains(kql, want) {
			t.Errorf("KQL sequence output missing %q:\n%s", want, kql)
		}
	}
	sp, st, err := Convert(rs, "splunk", "PD-008")
	if err != nil {
		t.Fatal(err)
	}
	if st.Converted != 1 {
		t.Fatalf("Splunk PD-008 stats = %+v", st)
	}
	for _, want := range []string{"search index=agent_telemetry", "| transaction event.session_id maxspan=15m startswith=", "endswith=", "stage 1 condition", "stage 2 condition"} {
		if !strings.Contains(sp, want) {
			t.Errorf("Splunk sequence output missing %q:\n%s", want, sp)
		}
	}
}

func TestKQLAndSplunkEveryBuiltinRule(t *testing.T) {
	rs := repoRules(t)
	for _, format := range []string{"kql", "splunk"} {
		out, st, err := Convert(rs, format, "")
		if err != nil {
			t.Fatal(err)
		}
		if st.Converted != len(rs.Rules) || len(st.Skipped) != 0 {
			t.Errorf("%s: converted %d/%d skipped %+v", format, st.Converted, len(rs.Rules), st.Skipped)
		}
		for _, rule := range rs.Rules {
			if !strings.Contains(out, rule.ID) {
				t.Errorf("%s output missing %s", format, rule.ID)
			}
		}
	}
}

func TestConvertRulePerFile(t *testing.T) {
	rs := repoRules(t)
	for _, format := range Formats {
		for _, rule := range rs.Rules {
			out, err := ConvertRule(rule, format)
			if err != nil {
				t.Fatalf("%s %s: %v", format, rule.ID, err)
			}
			if !strings.Contains(out, rule.ID) {
				t.Errorf("%s %s output missing rule id", format, rule.ID)
			}
			if format == "sigma" {
				docs := parseSigmaDocs(t, out)
				if len(docs) == 0 {
					t.Errorf("%s sigma per-file output has no YAML docs", rule.ID)
				}
			}
		}
	}
	if _, err := ConvertRule(rs.Rules[0], "xml"); err == nil {
		t.Fatal("expected unsupported format error")
	}
}

func TestUnsupportedOperatorIsSkipped(t *testing.T) {
	rule := rules.Rule{
		ID: "TEST-1", Title: "t", Description: "d", Severity: rules.SeverityLow, Status: "experimental",
		Detection: rules.Detection{Match: map[string]any{"x": map[string]any{"bogus_op": "v"}}},
	}
	for _, format := range Formats {
		st := Stats{Format: format}
		switch format {
		case "sigma":
			_, st, _ = toSigma([]rules.Rule{rule}, &st, true)
		case "kql":
			toKQL([]rules.Rule{rule}, &st, true)
		case "splunk":
			toSplunk([]rules.Rule{rule}, &st, true)
		}
		if st.Converted != 0 || len(st.Skipped) != 1 {
			t.Errorf("%s: unsupported operator should be skipped, got %+v", format, st)
		}
	}
}

func TestOperatorMappingCoverage(t *testing.T) {
	// Each operator uses its own field name because Sigma selection maps are
	// keyed by field+modifier and cannot hold two values for one key.
	cond := map[string]any{
		"eq": map[string]any{"equals": "a"}, "ne": map[string]any{"not_equals": "c"}, "ex": map[string]any{"exists": true},
		"in": map[string]any{"in": []any{"i1", "i2"}}, "nin": map[string]any{"not_in": []any{"n1"}},
		"gt": map[string]any{"gt": 1.0}, "gte": map[string]any{"gte": 2.0}, "lt": map[string]any{"lt": 3.0}, "lte": map[string]any{"lte": 4.0},
		"eqs": map[string]any{"equals_sensitive": "b"}, "ct": map[string]any{"contains": "d"}, "nct": map[string]any{"not_contains": "e"},
		"ca": map[string]any{"contains_any": []any{"x", "y"}}, "sw": map[string]any{"startswith": "p"}, "ew": map[string]any{"endswith": "s"},
		"re": map[string]any{"regex": "^r$"}, "nre": map[string]any{"not_regex": "^n$"},
		"cidr": map[string]any{"cidr": "10.0.0.0/8"}, "ncd": map[string]any{"not_cidr": "192.168.0.0/16"},
	}
	if _, _, err := sigmaMapsForMatch(cond); err != nil {
		t.Errorf("sigma mapping rejected supported operators: %v", err)
	}
	if _, ok := kqlMatch(cond); !ok {
		t.Errorf("kql mapping rejected supported operators")
	}
	if _, ok := splunkMatch(cond); !ok {
		t.Errorf("splunk mapping rejected supported operators")
	}
}
