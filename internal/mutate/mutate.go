// Package mutate performs deterministic, bounded mutation testing of
// fixtures against a rule set. It verifies that corrupted telemetry never
// panics or destabilizes evaluation, and that whitespace-only changes never
// turn detections into false "clean" results or add false positives.
package mutate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Amirhosseing/preflight-detect/internal/normalize"
	"github.com/Amirhosseing/preflight-detect/internal/replay"
	"github.com/Amirhosseing/preflight-detect/internal/rules"
)

const (
	// ReportSchema identifies JSON mutate reports.
	ReportSchema = "preflight-detect.mutate/v1"
	// DefaultSeed makes runs reproducible.
	DefaultSeed int64 = 1
	// DefaultCases is the number of mutated inputs per fixture.
	DefaultCases = 32
	// MaxCases bounds CLI work.
	MaxCases = 10000
	// MaxMutationBytes caps growth of one mutated fixture.
	maxGrowth = 4096
)

// Options controls a mutation run.
type Options struct {
	Seed  int64
	Cases int
}

// Failure records one mutation case that violated an invariant.
type Failure struct {
	Fixture string `json:"fixture"`
	Case    int    `json:"case"`
	Kind    string `json:"kind"`
	Detail  string `json:"detail"`
}

// FixtureReport summarizes one fixture.
type FixtureReport struct {
	Path            string   `json:"path"`
	BaselineRules   []string `json:"baseline_rules"`
	ExpectedRules   []string `json:"expected_rules"`
	BaselinePassed  bool     `json:"baseline_passed"`
	Cases           int      `json:"cases"`
	Crashes         int      `json:"crashes"`
	Unstable        int      `json:"unstable"`
	Errors          int      `json:"errors"`
	HarmlessChecked int      `json:"harmless_checked"`
	Regressions     int      `json:"regressions"`
	Failures        []string `json:"failures,omitempty"`
}

// Report aggregates a mutation run.
type Report struct {
	Schema          string          `json:"schema"`
	Seed            int64           `json:"seed"`
	Fixtures        int             `json:"fixtures"`
	Cases           int             `json:"cases"`
	Crashes         int             `json:"crashes"`
	Unstable        int             `json:"unstable"`
	Errors          int             `json:"errors"`
	HarmlessChecked int             `json:"harmless_checked"`
	Regressions     int             `json:"regressions"`
	BaselineFailed  int             `json:"baseline_failed"`
	Passed          bool            `json:"passed"`
	Results         []FixtureReport `json:"results"`
}

type evalOutcome struct {
	RuleIDs      []string
	EventsJSON   string
	FindingsJSON string
	Panic        string
	Err          string
}

func evaluate(rs *rules.RuleSet, data []byte, path string, opt normalize.Options) (out evalOutcome) {
	defer func() {
		if r := recover(); r != nil {
			out.Panic = fmt.Sprint(r)
		}
	}()
	doc, err := normalize.ParseBytes(data, path, opt)
	if err != nil {
		out.Err = err.Error()
		return out
	}
	var evBuf bytes.Buffer
	for _, ev := range doc.Events {
		line, err := json.Marshal(ev)
		if err != nil {
			out.Err = "marshal event: " + err.Error()
			return out
		}
		evBuf.Write(line)
		evBuf.WriteByte('\n')
	}
	findings := rs.Evaluate(doc.Events)
	ids := make([]string, 0, len(findings))
	seen := map[string]bool{}
	for _, f := range findings {
		if !seen[f.RuleID] {
			seen[f.RuleID] = true
			ids = append(ids, f.RuleID)
		}
	}
	sort.Strings(ids)
	fb, err := json.Marshal(findings)
	if err != nil {
		out.Err = "marshal findings: " + err.Error()
		return out
	}
	out.RuleIDs = ids
	out.EventsJSON = evBuf.String()
	out.FindingsJSON = string(fb)
	return out
}

func normalizeFailure(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 240 {
		s = s[:240] + "…"
	}
	return s
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// mutateCase returns a deterministic mutation of data for kind. Kinds 0-3
// corrupt or restructure input; kinds 4-5 are semantic no-ops (whitespace or
// blank lines) that must preserve findings.
func mutateCase(r *rand.Rand, kind int, data []byte) []byte {
	switch kind % 6 {
	case 0: // bounded random byte corruption
		b := append([]byte(nil), data...)
		if len(b) == 0 {
			return b
		}
		n := 1 + r.Intn(4)
		for i := 0; i < n; i++ {
			pos := r.Intn(len(b))
			b[pos] = byte(r.Intn(256))
		}
		return b
	case 1: // truncation to a random prefix
		if len(data) == 0 {
			return append([]byte(nil), data...)
		}
		cut := r.Intn(len(data) + 1)
		return append([]byte(nil), data[:cut]...)
	case 2: // line-level delete, duplicate or corrupt
		return mutateLines(r, data)
	case 3: // insert bounded random bytes
		pos := 0
		if len(data) > 0 {
			pos = r.Intn(len(data) + 1)
		}
		const alphabet = "{}\"[]:, \n\t\x00\xffabc0123"
		n := 1 + r.Intn(8)
		ins := make([]byte, n)
		for i := range ins {
			ins[i] = alphabet[r.Intn(len(alphabet))]
		}
		b := make([]byte, 0, len(data)+n)
		b = append(b, data[:pos]...)
		b = append(b, ins...)
		b = append(b, data[pos:]...)
		return b
	case 4: // harmless surrounding whitespace
		b := make([]byte, 0, len(data)+12)
		b = append(b, '\n', ' ', '\t', '\n')
		b = append(b, data...)
		b = append(b, '\n', ' ', '\r', '\n')
		return b
	default: // harmless blank line inserted at a line boundary
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			return append(append([]byte(nil), data...), '\n', '\t', '\n')
		}
		b := make([]byte, 0, len(data)+2)
		b = append(b, data[:idx+1]...)
		b = append(b, '\n')
		b = append(b, data[idx+1:]...)
		return b
	}
}

func mutateLines(r *rand.Rand, data []byte) []byte {
	lines := strings.Split(string(data), "\n")
	if len(lines) == 0 {
		return append([]byte(nil), data...)
	}
	switch r.Intn(3) {
	case 0: // delete one line
		if len(lines) > 1 {
			i := r.Intn(len(lines))
			lines = append(lines[:i], lines[i+1:]...)
		}
	case 1: // duplicate one line, bounded
		if len(data)+len(lines[r.Intn(len(lines))])+1 <= len(data)+maxGrowth {
			i := r.Intn(len(lines))
			dup := append([]string(nil), lines[:i+1]...)
			dup = append(dup, lines[i])
			dup = append(dup, lines[i+1:]...)
			lines = dup
		}
	default: // corrupt a random line
		i := r.Intn(len(lines))
		line := []byte(lines[i])
		if len(line) > 0 {
			line[r.Intn(len(line))] = byte(r.Intn(256))
		}
		lines[i] = string(line)
	}
	return []byte(strings.Join(lines, "\n"))
}

// Run executes bounded deterministic mutations for every fixture in dir.
func Run(rs *rules.RuleSet, dir string, opt normalize.Options, mopt Options) (Report, error) {
	if rs == nil {
		return Report{}, fmt.Errorf("mutate: nil rule set")
	}
	if mopt.Cases == 0 {
		mopt.Cases = DefaultCases
	}
	if mopt.Cases < 0 || mopt.Cases > MaxCases {
		return Report{}, fmt.Errorf("mutate: cases must be between 1 and %d", MaxCases)
	}
	manifest, err := replay.LoadManifest(dir)
	if err != nil {
		return Report{}, err
	}
	rep := Report{Schema: ReportSchema, Seed: mopt.Seed, Passed: true}
	for fi, fx := range manifest.Fixtures {
		res, err := runFixture(rs, dir, fi, fx, opt, mopt)
		if err != nil {
			return Report{}, err
		}
		rep.Results = append(rep.Results, res)
		rep.Fixtures++
		rep.Cases += res.Cases
		rep.Crashes += res.Crashes
		rep.Unstable += res.Unstable
		rep.Errors += res.Errors
		rep.HarmlessChecked += res.HarmlessChecked
		rep.Regressions += res.Regressions
		if !res.BaselinePassed {
			rep.BaselineFailed++
		}
	}
	rep.Passed = rep.Crashes == 0 && rep.Unstable == 0 && rep.Errors == 0 && rep.Regressions == 0 && rep.BaselineFailed == 0
	return rep, nil
}

func runFixture(rs *rules.RuleSet, dir string, fi int, fx replay.Fixture, opt normalize.Options, mopt Options) (FixtureReport, error) {
	abs := fx.Path
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(dir, filepath.FromSlash(fx.Path))
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return FixtureReport{}, err
	}
	expected := make([]string, 0, len(fx.Expect))
	for _, id := range fx.Expect {
		expected = append(expected, strings.ToUpper(strings.TrimSpace(id)))
	}
	sort.Strings(expected)

	fxOpt := opt
	format := strings.ToLower(strings.TrimSpace(fx.Format))
	if format == "" {
		format = normalize.FormatAuto
	}
	fxOpt.Format = format
	base := evaluate(rs, data, fx.Path, fxOpt)
	res := FixtureReport{
		Path:           fx.Path,
		BaselineRules:  base.RuleIDs,
		ExpectedRules:  expected,
		BaselinePassed: base.Panic == "" && base.Err == "" && equalStrings(base.RuleIDs, expected),
	}
	if !res.BaselinePassed {
		detail := fmt.Sprintf("expected %v, got %v", expected, base.RuleIDs)
		if base.Panic != "" {
			detail = "baseline panic: " + normalizeFailure(base.Panic)
		} else if base.Err != "" {
			detail = "baseline error: " + normalizeFailure(base.Err)
		}
		res.Failures = append(res.Failures, "[-1] baseline: "+detail)
	}
	for i := 0; i < mopt.Cases; i++ {
		res.Cases++
		kind := i % 6
		rng := rand.New(rand.NewSource(mopt.Seed*1_000_003 + int64(fi)*7919 + int64(i)*104729))
		mutated := mutateCase(rng, kind, data)
		if len(mutated) > len(data)+maxGrowth {
			return FixtureReport{}, fmt.Errorf("mutate: internal error: mutation grew fixture by more than %d bytes", maxGrowth)
		}
		first := evaluate(rs, mutated, fx.Path, fxOpt)
		if first.Panic != "" {
			res.Crashes++
			res.Failures = append(res.Failures, fmt.Sprintf("[%d] panic: %s", i, normalizeFailure(first.Panic)))
			continue
		}
		if first.Err != "" {
			res.Errors++
			res.Failures = append(res.Failures, fmt.Sprintf("[%d] error: %s", i, normalizeFailure(first.Err)))
			continue
		}
		second := evaluate(rs, mutated, fx.Path, fxOpt)
		if second.Panic != "" || second.Err != "" ||
			first.EventsJSON != second.EventsJSON || first.FindingsJSON != second.FindingsJSON || !equalStrings(first.RuleIDs, second.RuleIDs) {
			res.Unstable++
			res.Failures = append(res.Failures, fmt.Sprintf("[%d] nondeterministic output", i))
			continue
		}
		if kind == 4 || kind == 5 {
			res.HarmlessChecked++
			if !equalStrings(first.RuleIDs, base.RuleIDs) {
				res.Regressions++
				res.Failures = append(res.Failures, fmt.Sprintf("[%d] harmless mutation changed rules: %v -> %v", i, base.RuleIDs, first.RuleIDs))
			}
		}
	}
	if len(res.Failures) > 20 {
		res.Failures = append(res.Failures[:20], fmt.Sprintf("… %d more failure(s)", len(res.Failures)-20))
	}
	return res, nil
}

// RenderText renders a terminal summary of the mutation report.
func RenderText(rep Report) string {
	var b strings.Builder
	status := "OK"
	if !rep.Passed {
		status = "FAIL"
	}
	fmt.Fprintf(&b, "Mutation test: %d fixture(s), %d mutated case(s), seed %d\n", rep.Fixtures, rep.Cases, rep.Seed)
	fmt.Fprintf(&b, "  crashes %d · nondeterministic %d · errors %d · harmless checks %d · regressions %d · baseline mismatches %d\n",
		rep.Crashes, rep.Unstable, rep.Errors, rep.HarmlessChecked, rep.Regressions, rep.BaselineFailed)
	for _, r := range rep.Results {
		for _, f := range r.Failures {
			fmt.Fprintf(&b, "  ! %s %s\n", r.Path, f)
		}
	}
	fmt.Fprintf(&b, "Status: %s\n", status)
	return b.String()
}
