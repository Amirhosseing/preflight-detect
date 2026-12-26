package schemacheck

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Amirhosseing/preflight-detect/internal/normalize"
	"github.com/Amirhosseing/preflight-detect/internal/report"
	"github.com/Amirhosseing/preflight-detect/internal/rules"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func schemaBytes(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "schemas", "preflight-detect.report.v1.schema.json"))
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	return b
}

func TestCommittedExampleMatchesSchema(t *testing.T) {
	path := filepath.Join(repoRoot(t), "schemas", "examples", "claude-credential-exfil.report.json")
	doc, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read example: %v", err)
	}
	if err := Validate(schemaBytes(t), doc); err != nil {
		t.Fatalf("committed example does not match schema: %v", err)
	}
	var parsed report.ScanReport
	if err := json.Unmarshal(doc, &parsed); err != nil {
		t.Fatalf("example is not a scan report: %v", err)
	}
	if parsed.Schema != "preflight-detect.report/v1" || parsed.Tool != "preflight-detect" || len(parsed.Findings) == 0 {
		t.Fatalf("unexpected example contents: schema=%q tool=%q findings=%d", parsed.Schema, parsed.Tool, len(parsed.Findings))
	}
}

func TestFreshScanReportsMatchSchema(t *testing.T) {
	root := repoRoot(t)
	rs, err := rules.LoadDir(filepath.Join(root, "rules"))
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	schema := schemaBytes(t)

	var fixtures []string
	for _, dir := range []string{"attacks", "benign"} {
		entries, err := os.ReadDir(filepath.Join(root, "fixtures", dir))
		if err != nil {
			t.Fatalf("read fixtures/%s: %v", dir, err)
		}
		for _, entry := range entries {
			name := entry.Name()
			if !entry.IsDir() && (strings.HasSuffix(name, ".jsonl") || strings.HasSuffix(name, ".json")) {
				fixtures = append(fixtures, filepath.Join(root, "fixtures", dir, name))
			}
		}
	}
	if len(fixtures) < 15 {
		t.Fatalf("found only %d fixture files", len(fixtures))
	}
	for _, fixture := range fixtures {
		t.Run(filepath.Base(fixture), func(t *testing.T) {
			opt := normalize.DefaultOptions()
			opt.Format = normalize.FormatAuto
			nres, err := normalize.NormalizePaths([]string{fixture}, opt)
			if err != nil {
				t.Fatalf("normalize: %v", err)
			}
			rep := report.BuildScan(rs, nres, rs.Evaluate(nres.Events), "0.4.1")
			out, err := report.RenderScanJSON(rep)
			if err != nil {
				t.Fatalf("render: %v", err)
			}
			if err := Validate(schema, []byte(out)); err != nil {
				t.Fatalf("generated report does not match schema: %v", err)
			}
		})
	}

	// A clean scan emits an empty findings array and no warnings key.
	empty := report.BuildScan(rs, normalize.Result{}, nil, "0.4.1")
	out, err := report.RenderScanJSON(empty)
	if err != nil {
		t.Fatalf("render empty: %v", err)
	}
	if !strings.Contains(out, `"findings": []`) {
		t.Fatalf("empty report must contain an empty findings array:\n%s", out)
	}
	if err := Validate(schema, []byte(out)); err != nil {
		t.Fatalf("empty report does not match schema: %v", err)
	}
}

func TestValidatorKeywords(t *testing.T) {
	cases := []struct {
		name    string
		schema  string
		doc     string
		wantErr bool
	}{
		{"object valid", `{"type":"object","required":["a"],"properties":{"a":{"type":"string"}},"additionalProperties":false}`, `{"a":"x"}`, false},
		{"object missing required", `{"type":"object","required":["a"],"properties":{"a":{"type":"string"}}}`, `{}`, true},
		{"object wrong property type", `{"type":"object","properties":{"a":{"type":"string"}}}`, `{"a":1}`, true},
		{"object additional property rejected", `{"type":"object","properties":{"a":{"type":"string"}},"additionalProperties":false}`, `{"a":"x","b":2}`, true},
		{"object additional property allowed by default", `{"type":"object","properties":{"a":{"type":"string"}}}`, `{"a":"x","b":2}`, false},
		{"type union null", `{"type":["string","null"]}`, `null`, false},
		{"type union string", `{"type":["string","null"]}`, `"s"`, false},
		{"type union mismatch", `{"type":["string","null"]}`, `3`, true},
		{"integer accepts whole number", `{"type":"integer"}`, `4`, false},
		{"integer rejects fraction", `{"type":"integer"}`, `4.5`, true},
		{"number accepts fraction", `{"type":"number"}`, `4.5`, false},
		{"boolean rejects string", `{"type":"boolean"}`, `"true"`, true},
		{"array items", `{"type":"array","items":{"type":"integer","minimum":1}}`, `[1,2,3]`, false},
		{"array item invalid", `{"type":"array","items":{"type":"integer","minimum":1}}`, `[1,0,3]`, true},
		{"enum valid", `{"enum":["critical","high"]}`, `"high"`, false},
		{"enum invalid", `{"enum":["critical","high"]}`, `"urgent"`, true},
		{"const valid", `{"const":"preflight-detect.report/v1"}`, `"preflight-detect.report/v1"`, false},
		{"const invalid", `{"const":"preflight-detect.report/v1"}`, `"preflight-detect.report/v2"`, true},
		{"pattern valid", `{"type":"string","pattern":"^PD-[0-9]{3}$"}`, `"PD-008"`, false},
		{"pattern invalid", `{"type":"string","pattern":"^PD-[0-9]{3}$"}`, `"pd-8"`, true},
		{"minLength valid", `{"type":"string","minLength":2}`, `"ab"`, false},
		{"minLength invalid", `{"type":"string","minLength":2}`, `"a"`, true},
		{"minimum and maximum valid", `{"type":"integer","minimum":0,"maximum":5}`, `5`, false},
		{"minimum violated", `{"type":"integer","minimum":0,"maximum":5}`, `-1`, true},
		{"maximum violated", `{"type":"integer","minimum":0,"maximum":5}`, `6`, true},
		{"anyOf valid", `{"anyOf":[{"type":"string"},{"type":"integer"}]}`, `3`, false},
		{"anyOf invalid", `{"anyOf":[{"type":"string"},{"type":"integer"}]}`, `true`, true},
		{"oneOf valid", `{"oneOf":[{"type":"string","pattern":"^a"},{"type":"string","pattern":"^b"}]}`, `"abc"`, false},
		{"oneOf no match", `{"oneOf":[{"type":"string","pattern":"^a"},{"type":"string","pattern":"^b"}]}`, `"c"`, true},
		{"oneOf multiple matches", `{"oneOf":[{"type":"string"},{"type":"string","pattern":"^a"}]}`, `"a"`, true},
		{"$defs and local $ref valid", `{"$defs":{"item":{"type":"object","required":["id"],"properties":{"id":{"type":"integer","minimum":1}}}},"type":"array","items":{"$ref":"#/$defs/item"}}`, `[{"id":1}]`, false},
		{"$defs and local $ref invalid", `{"$defs":{"item":{"type":"object","required":["id"],"properties":{"id":{"type":"integer","minimum":1}}}},"type":"array","items":{"$ref":"#/$defs/item"}}`, `[{"id":0}]`, true},
		{"boolean schema false rejects", `{"properties":{"x":false}}`, `{"x":1}`, true},
		{"boolean schema true accepts", `{"properties":{"x":true}}`, `{"x":1}`, false},
		{"unknown keyword ignored", `{"type":"object","x-custom":{"anything":true}}`, `{"a":1}`, false},
		{"invalid schema ref", `{"$ref":"#/$defs/missing"}`, `1`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := Validate([]byte(tc.schema), []byte(tc.doc))
			if tc.wantErr && err == nil {
				t.Fatalf("expected validation error for %s against %s", tc.doc, tc.schema)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected validation error: %v", err)
			}
		})
	}
}

func TestSchemaRejectsMutatedReports(t *testing.T) {
	example, err := os.ReadFile(filepath.Join(repoRoot(t), "schemas", "examples", "claude-credential-exfil.report.json"))
	if err != nil {
		t.Fatalf("read example: %v", err)
	}
	schema := schemaBytes(t)
	mutate := func(t *testing.T, change func(doc map[string]any)) []byte {
		t.Helper()
		var doc map[string]any
		if err := json.Unmarshal(example, &doc); err != nil {
			t.Fatalf("decode example: %v", err)
		}
		change(doc)
		out, err := json.Marshal(doc)
		if err != nil {
			t.Fatalf("encode mutated example: %v", err)
		}
		return out
	}
	firstFinding := func(doc map[string]any) map[string]any {
		return doc["findings"].([]any)[0].(map[string]any)
	}

	invalid := []struct {
		name   string
		change func(doc map[string]any)
	}{
		{"wrong schema id", func(d map[string]any) { d["schema"] = "preflight-detect.report/v2" }},
		{"wrong tool", func(d map[string]any) { d["tool"] = "other-tool" }},
		{"negative count", func(d map[string]any) { d["sessions"] = -1 }},
		{"fractional count", func(d map[string]any) { d["files_scanned"] = 1.5 }},
		{"findings not array", func(d map[string]any) { d["findings"] = "none" }},
		{"missing findings", func(d map[string]any) { delete(d, "findings") }},
		{"invalid severity", func(d map[string]any) { firstFinding(d)["severity"] = "urgent" }},
		{"missing evidence", func(d map[string]any) { delete(firstFinding(d), "evidence") }},
		{"missing rule id", func(d map[string]any) { delete(firstFinding(d), "rule_id") }},
		{"malformed rule id", func(d map[string]any) { firstFinding(d)["rule_id"] = "not a rule id!" }},
		{"malformed timestamp", func(d map[string]any) { firstFinding(d)["timestamp"] = "yesterday" }},
		{"event wrong schema", func(d map[string]any) {
			events := firstFinding(d)["events"].([]any)
			events[0].(map[string]any)["schema"] = "other/v1"
		}},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if err := Validate(schema, mutate(t, tc.change)); err == nil {
				t.Fatal("expected schema validation error")
			}
		})
	}

	// Forward compatibility: additive unknown fields remain valid.
	additive := mutate(t, func(d map[string]any) {
		d["future_top_level"] = map[string]any{"ok": true}
		firstFinding(d)["future_finding_field"] = 42
		events := firstFinding(d)["events"].([]any)
		events[0].(map[string]any)["attributes.custom"] = "kept"
	})
	if err := Validate(schema, additive); err != nil {
		t.Fatalf("additive fields must remain valid: %v", err)
	}
}
