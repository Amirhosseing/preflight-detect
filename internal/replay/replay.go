// Package replay runs fixtures against rules and compares expected with actual
// rule IDs. It is the test harness behind `preflight-detect test` and
// `preflight-detect coverage`.
package replay

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Amirhosseing/preflight-detect/internal/normalize"
	"github.com/Amirhosseing/preflight-detect/internal/rules"
)

const ManifestSchema = "preflight-detect/fixtures/v1"

// Manifest lists fixtures and the exact set of rule IDs each should trigger.
type Manifest struct {
	Schema   string    `yaml:"schema"`
	Fixtures []Fixture `yaml:"fixtures"`
}

// Fixture is one telemetry trace with expected findings.
type Fixture struct {
	Path        string   `yaml:"path"`
	Format      string   `yaml:"format,omitempty"`
	Description string   `yaml:"description,omitempty"`
	Expect      []string `yaml:"expect,omitempty"`
}

// FixtureResult is the outcome for one fixture.
type FixtureResult struct {
	Path        string   `json:"path"`
	Format      string   `json:"format"`
	Description string   `json:"description,omitempty"`
	Passed      bool     `json:"passed"`
	Expected    []string `json:"expected"`
	Actual      []string `json:"actual"`
	Missing     []string `json:"missing,omitempty"`
	Unexpected  []string `json:"unexpected,omitempty"`
	EventCount  int      `json:"events"`
	Findings    int      `json:"findings"`
	Redactions  int      `json:"redactions,omitempty"`
	Warnings    []string `json:"warnings,omitempty"`
	Error       string   `json:"error,omitempty"`
}

// Report aggregates every fixture result.
type Report struct {
	Schema      string              `json:"schema"`
	RulesLoaded int                 `json:"rules_loaded"`
	Fixtures    int                 `json:"fixtures"`
	Passed      int                 `json:"passed"`
	Failed      int                 `json:"failed"`
	Events      int                 `json:"events"`
	Findings    int                 `json:"findings"`
	Redactions  int                 `json:"redactions"`
	Results     []FixtureResult     `json:"results"`
	TriggeredBy map[string][]string `json:"triggered_by,omitempty"`
}

var validFormats = map[string]bool{
	"": true, "auto": true, "claude": true, "codex": true, "opencode": true, "generic": true,
}

// LoadManifest reads <dir>/manifest.yaml.
func LoadManifest(dir string) (Manifest, error) {
	path := filepath.Join(dir, "manifest.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		return Manifest{}, err
	}
	var m Manifest
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		if errors.Is(err, io.EOF) {
			return Manifest{}, fmt.Errorf("%s: manifest is empty", filepath.ToSlash(path))
		}
		return Manifest{}, fmt.Errorf("%s: %w", filepath.ToSlash(path), err)
	}
	if m.Schema != ManifestSchema {
		return Manifest{}, fmt.Errorf("%s: schema must be %q, got %q", filepath.ToSlash(path), ManifestSchema, m.Schema)
	}
	if len(m.Fixtures) == 0 {
		return Manifest{}, fmt.Errorf("%s: no fixtures listed", filepath.ToSlash(path))
	}
	for i, f := range m.Fixtures {
		if strings.TrimSpace(f.Path) == "" {
			return Manifest{}, fmt.Errorf("%s: fixture %d has no path", filepath.ToSlash(path), i)
		}
		if !validFormats[strings.ToLower(f.Format)] {
			return Manifest{}, fmt.Errorf("%s: fixture %s has unknown format %q", filepath.ToSlash(path), f.Path, f.Format)
		}
	}
	return m, nil
}

func uniqueSorted(ids []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.ToUpper(strings.TrimSpace(id))
		if id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

func diffSets(expected, actual []string) (missing, unexpected []string) {
	exp := map[string]bool{}
	act := map[string]bool{}
	for _, id := range expected {
		exp[id] = true
	}
	for _, id := range actual {
		act[id] = true
	}
	for _, id := range expected {
		if !act[id] {
			missing = append(missing, id)
		}
	}
	for _, id := range actual {
		if !exp[id] {
			unexpected = append(unexpected, id)
		}
	}
	sort.Strings(missing)
	sort.Strings(unexpected)
	return
}

// Run executes every fixture under dir against rs.
func Run(rs *rules.RuleSet, dir string, opt normalize.Options) (Report, error) {
	m, err := LoadManifest(dir)
	if err != nil {
		return Report{}, err
	}
	rep := Report{
		Schema:      "preflight-detect.replay/v1",
		RulesLoaded: len(rs.Rules),
		Fixtures:    len(m.Fixtures),
		TriggeredBy: map[string][]string{},
	}
	for _, fx := range m.Fixtures {
		res := runFixture(rs, dir, fx, opt)
		rep.Results = append(rep.Results, res)
		rep.Events += res.EventCount
		rep.Findings += res.Findings
		rep.Redactions += res.Redactions
		if res.Passed {
			rep.Passed++
		} else {
			rep.Failed++
		}
		for _, id := range res.Actual {
			rep.TriggeredBy[id] = append(rep.TriggeredBy[id], fx.Path)
		}
	}
	for id := range rep.TriggeredBy {
		rep.TriggeredBy[id] = uniqueSorted(rep.TriggeredBy[id])
	}
	return rep, nil
}

func runFixture(rs *rules.RuleSet, dir string, fx Fixture, opt normalize.Options) FixtureResult {
	expected := uniqueSorted(append([]string(nil), fx.Expect...))
	res := FixtureResult{
		Path:        fx.Path,
		Format:      fx.Format,
		Description: fx.Description,
		Expected:    expected,
		Actual:      []string{},
	}
	abs := fx.Path
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(dir, filepath.FromSlash(fx.Path))
	}
	fmtName := strings.ToLower(strings.TrimSpace(fx.Format))
	if fmtName == "" {
		fmtName = normalize.FormatAuto
	}
	fxOpt := opt
	fxOpt.Format = fmtName
	doc, err := normalize.ParseFile(abs, fxOpt)
	if err != nil {
		res.Error = err.Error()
		res.Missing = expected
		return res
	}
	res.Format = doc.Format
	res.EventCount = len(doc.Events)
	res.Redactions = doc.Redactions
	res.Warnings = doc.Warnings
	findings := rs.Evaluate(doc.Events)
	res.Findings = len(findings)
	var ids []string
	for _, f := range findings {
		ids = append(ids, f.RuleID)
	}
	res.Actual = uniqueSorted(ids)
	res.Missing, res.Unexpected = diffSets(res.Expected, res.Actual)
	res.Passed = len(res.Missing) == 0 && len(res.Unexpected) == 0 && res.Error == ""
	return res
}
