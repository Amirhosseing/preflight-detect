// Command preflight-detect is an offline detection-as-code toolkit for AI agent
// and MCP telemetry.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/Amirhosseing/preflight-detect/internal/backend"
	"github.com/Amirhosseing/preflight-detect/internal/coverage"
	"github.com/Amirhosseing/preflight-detect/internal/ingest"
	"github.com/Amirhosseing/preflight-detect/internal/mutate"
	"github.com/Amirhosseing/preflight-detect/internal/normalize"
	"github.com/Amirhosseing/preflight-detect/internal/replay"
	"github.com/Amirhosseing/preflight-detect/internal/report"
	"github.com/Amirhosseing/preflight-detect/internal/rules"
	"github.com/Amirhosseing/preflight-detect/internal/scaffold"
	"github.com/Amirhosseing/preflight-detect/internal/version"
)

const (
	exitOK       = 0
	exitError    = 1
	exitFindings = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stdout)
		return exitOK
	}
	cmd := strings.ToLower(args[0])
	rest := args[1:]
	switch cmd {
	case "help", "--help", "-h":
		usage(stdout)
		return exitOK
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, version.String())
		return exitOK
	case "scan":
		return cmdScan(rest, stdout, stderr)
	case "test":
		return cmdTest(rest, stdout, stderr)
	case "coverage":
		return cmdCoverage(rest, stdout, stderr)
	case "rules":
		return cmdRules(rest, stdout, stderr)
	case "explain":
		return cmdExplain(rest, stdout, stderr)
	case "convert":
		return cmdConvert(rest, stdout, stderr)
	case "normalize":
		return cmdNormalize(rest, stdout, stderr)
	case "doctor":
		return cmdDoctor(rest, stdout, stderr)
	case "serve":
		return cmdServe(rest, stdout, stderr)
	case "init":
		return cmdInit(rest, stdout, stderr)
	case "mutate":
		return cmdMutate(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "preflight-detect: unknown command %q\n\n", args[0])
		usage(stderr)
		return exitError
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `preflight-detect — offline, testable detections for AI agents and MCP

Usage:
  preflight-detect <command> [flags] [arguments]

Commands:
  scan       Scan Claude Code, Codex, OpenCode or generic agent telemetry
  test       Replay fixtures and verify expected detections
  coverage   Report rule, severity and MITRE technique coverage from fixtures
  rules      List loaded detection rules
  explain    Explain one rule and its detection logic
  convert    Convert rules to Sigma, KQL or Splunk SPL
  normalize  Convert telemetry into canonical JSONL
  doctor     Validate rules, fixtures and the local setup
  serve      Run the opt-in live OTLP JSON receiver on loopback
  init       Scaffold a starter project with a rule and fixtures
  mutate     Run deterministic bounded mutation tests over fixtures
  version    Print version information

Common flags:
  --rules DIR     Directory containing detection YAML files
                  (default: $PREFLIGHT_DETECT_RULES, ./rules, or next to the binary)

Examples:
  preflight-detect scan ./traces --out markdown --output report.md
  preflight-detect scan ./traces --out sarif --fail-on high
  preflight-detect test --fixtures fixtures
  preflight-detect coverage --fixtures fixtures --out markdown
  preflight-detect rules
  preflight-detect explain PD-008
  preflight-detect convert --format sigma --rule PD-019
  preflight-detect normalize ./trace.jsonl
  preflight-detect serve --rules rules --out-dir out
  preflight-detect init ./my-detections
  preflight-detect mutate --rules rules --fixtures fixtures --seed 1 --cases 32

Exit codes:
  0  success
  1  usage/runtime error, failed fixtures, failed mutation run, or coverage below threshold
  2  scan findings met the --fail-on threshold (or serve saw qualifying findings before shutdown)
`)
}

// ---------- helpers ----------

func defaultDir(name, envName string) string {
	if envName != "" {
		if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
			return v
		}
	}
	candidates := []string{name}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(dir, name),
			filepath.Join(dir, "..", name),
			filepath.Join(dir, "..", "..", name),
		)
	}
	candidates = append(candidates, filepath.Join("..", name))
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && info.IsDir() {
			return c
		}
	}
	return name
}

func writeOutput(path, content string, stdout io.Writer) error {
	if path == "" || path == "-" {
		_, err := io.WriteString(stdout, content)
		return err
	}
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, []byte(content), 0o644)
}

func loadRules(dir string) (*rules.RuleSet, error) {
	rs, err := rules.LoadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("load rules from %s: %w", dir, err)
	}
	return rs, nil
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

// parseCommand parses flags and positionals in any order (e.g.
// `scan ./traces --out json` or `scan --out json ./traces`). The standard flag
// package stops at the first positional, which is surprising for a CLI whose
// main arguments are file paths.
func parseCommand(fs *flag.FlagSet, args []string) ([]string, int, error) {
	var flagArgs, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagArgs = append(flagArgs, a)
			if strings.Contains(a, "=") {
				continue
			}
			name := strings.TrimLeft(a, "-")
			f := fs.Lookup(name)
			if f == nil {
				continue
			}
			if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
				continue
			}
			if i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		positional = append(positional, a)
	}
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, exitOK, err
		}
		return nil, exitError, err
	}
	return positional, -1, nil
}

func fail(stderr io.Writer, err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	fmt.Fprintf(stderr, "preflight-detect: %v\n", err)
	return exitError
}

// ---------- scan ----------

func cmdScan(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("scan", stderr)
	rulesDir := fs.String("rules", defaultDir("rules", "PREFLIGHT_DETECT_RULES"), "rules directory")
	format := fs.String("format", normalize.FormatAuto, "input format: auto, claude, codex, opencode, generic, agentir, otlp")
	outFmt := fs.String("out", "text", "output format: text, json, sarif, ocsf, markdown, html")
	output := fs.String("output", "", "write report to file instead of stdout")
	failOn := fs.String("fail-on", rules.SeverityHigh, "exit 2 if findings meet this severity: critical, high, medium, low, info, none")
	noRedact := fs.Bool("no-redact", false, "disable secret redaction (not recommended)")
	maxFileBytes := fs.Int64("max-file-bytes", 64*1024*1024, "skip files larger than this many bytes")
	maxTextBytes := fs.Int("max-text-bytes", 8*1024, "maximum bytes retained per text field")
	agentOverride := fs.String("agent", "", "override the agent.name field on all events")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: preflight-detect scan [flags] <file-or-directory> [...]")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	paths := positional
	if len(paths) == 0 {
		fs.Usage()
		return exitError
	}
	if !validSeverity(*failOn) {
		return fail(stderr, fmt.Errorf("invalid --fail-on %q", *failOn))
	}
	outFmtLower := strings.ToLower(*outFmt)
	switch outFmtLower {
	case "text", "json", "sarif", "ocsf", "markdown", "md", "html":
	default:
		return fail(stderr, fmt.Errorf("invalid --out %q (want text, json, sarif, ocsf, markdown or html)", *outFmt))
	}

	rs, err := loadRules(*rulesDir)
	if err != nil {
		return fail(stderr, err)
	}
	opt := normalize.DefaultOptions()
	opt.Format = strings.ToLower(*format)
	opt.Agent = *agentOverride
	opt.Redact = !*noRedact
	opt.MaxFileBytes = *maxFileBytes
	opt.MaxTextBytes = *maxTextBytes
	nres, err := normalize.NormalizePaths(paths, opt)
	if err != nil {
		return fail(stderr, err)
	}
	findings := rs.Evaluate(nres.Events)
	scanRep := report.BuildScan(rs, nres, findings, version.Version)

	var content string
	switch outFmtLower {
	case "text":
		content = report.RenderScanText(scanRep)
	case "json":
		content, err = report.RenderScanJSON(scanRep)
	case "sarif":
		content, err = report.RenderScanSARIF(rs, scanRep)
	case "ocsf":
		content, err = report.RenderScanOCSF(scanRep)
	case "markdown", "md":
		content = report.RenderScanMarkdown(scanRep)
	case "html":
		content, err = report.RenderScanHTML(scanRep)
	}
	if err != nil {
		return fail(stderr, err)
	}
	if err := writeOutput(*output, content, stdout); err != nil {
		return fail(stderr, err)
	}

	if *output != "" {
		fmt.Fprintf(stderr, "preflight-detect: scanned %d file(s), %d event(s), %d finding(s); report written to %s\n", nres.FilesScanned, len(nres.Events), len(findings), *output)
	}
	for _, f := range findings {
		if rules.MeetsThreshold(f.Severity, *failOn) {
			return exitFindings
		}
	}
	return exitOK
}

func validSeverity(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "high", "medium", "low", "info", "none", "":
		return true
	default:
		return false
	}
}

// ---------- test ----------

func cmdTest(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("test", stderr)
	rulesDir := fs.String("rules", defaultDir("rules", "PREFLIGHT_DETECT_RULES"), "rules directory")
	fixturesDir := fs.String("fixtures", defaultDir("fixtures", "PREFLIGHT_DETECT_FIXTURES"), "fixtures directory")
	outFmt := fs.String("out", "text", "output format: text, json, markdown")
	output := fs.String("output", "", "write report to file instead of stdout")
	minCoverage := fs.Float64("min-coverage", 0, "fail if rule coverage percentage is below this value")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: preflight-detect test [flags]")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) > 0 {
		return fail(stderr, fmt.Errorf("test takes no positional arguments (got %q)", positional[0]))
	}
	rs, err := loadRules(*rulesDir)
	if err != nil {
		return fail(stderr, err)
	}
	opt := normalize.DefaultOptions()
	rep, err := replay.Run(rs, *fixturesDir, opt)
	if err != nil {
		return fail(stderr, err)
	}
	cov := coverage.Build(rs, rep)
	var content string
	switch strings.ToLower(*outFmt) {
	case "text":
		content = report.RenderReplayText(rep)
	case "json":
		content, err = report.RenderReplayJSON(rep)
	case "markdown", "md":
		content = report.RenderReplayMarkdown(rep)
	default:
		return fail(stderr, fmt.Errorf("invalid --out %q (want text, json or markdown)", *outFmt))
	}
	if err != nil {
		return fail(stderr, err)
	}
	if err := writeOutput(*output, content, stdout); err != nil {
		return fail(stderr, err)
	}
	if topicOutput(*output) {
		fmt.Fprintf(stderr, "preflight-detect: %d/%d fixtures passed; rule coverage %.1f%%\n", rep.Passed, rep.Fixtures, cov.CoveragePct)
	}
	if rep.Failed > 0 {
		return exitError
	}
	if *minCoverage > 0 && cov.CoveragePct < *minCoverage {
		fmt.Fprintf(stderr, "preflight-detect: coverage %.1f%% is below --min-coverage %.1f%%\n", cov.CoveragePct, *minCoverage)
		return exitError
	}
	return exitOK
}

func topicOutput(output string) bool { return output != "" && output != "-" }

// ---------- coverage ----------

func cmdCoverage(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("coverage", stderr)
	rulesDir := fs.String("rules", defaultDir("rules", "PREFLIGHT_DETECT_RULES"), "rules directory")
	fixturesDir := fs.String("fixtures", defaultDir("fixtures", "PREFLIGHT_DETECT_FIXTURES"), "fixtures directory")
	outFmt := fs.String("out", "text", "output format: text, json, markdown")
	output := fs.String("output", "", "write report to file instead of stdout")
	minCoverage := fs.Float64("min-coverage", 0, "exit 1 if rule coverage is below this value")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: preflight-detect coverage [flags]")
		fs.PrintDefaults()
	}
	if _, code, err := parseCommand(fs, args); err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	rs, err := loadRules(*rulesDir)
	if err != nil {
		return fail(stderr, err)
	}
	rep, err := replay.Run(rs, *fixturesDir, normalize.DefaultOptions())
	if err != nil {
		return fail(stderr, err)
	}
	cov := coverage.Build(rs, rep)
	var content string
	switch strings.ToLower(*outFmt) {
	case "text":
		content = report.RenderCoverageText(cov)
	case "json":
		content, err = report.RenderCoverageJSON(cov)
	case "markdown", "md":
		content = report.RenderCoverageMarkdown(cov)
	default:
		return fail(stderr, fmt.Errorf("invalid --out %q (want text, json or markdown)", *outFmt))
	}
	if err != nil {
		return fail(stderr, err)
	}
	if err := writeOutput(*output, content, stdout); err != nil {
		return fail(stderr, err)
	}
	if *minCoverage > 0 && cov.CoveragePct < *minCoverage {
		fmt.Fprintf(stderr, "preflight-detect: coverage %.1f%% is below --min-coverage %.1f%%\n", cov.CoveragePct, *minCoverage)
		return exitError
	}
	return exitOK
}

// ---------- rules ----------

type ruleSummary struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Severity string   `json:"severity"`
	Status   string   `json:"status"`
	Mode     string   `json:"mode"`
	Tags     []string `json:"tags,omitempty"`
	Source   string   `json:"source,omitempty"`
}

func cmdRules(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("rules", stderr)
	rulesDir := fs.String("rules", defaultDir("rules", "PREFLIGHT_DETECT_RULES"), "rules directory")
	asJSON := fs.Bool("json", false, "emit JSON")
	output := fs.String("output", "", "write output to file")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: preflight-detect rules [flags]")
		fs.PrintDefaults()
	}
	if _, code, err := parseCommand(fs, args); err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	rs, err := loadRules(*rulesDir)
	if err != nil {
		return fail(stderr, err)
	}
	if *asJSON {
		out := make([]ruleSummary, 0, len(rs.Rules))
		for _, r := range rs.Rules {
			out = append(out, ruleSummary{ID: r.ID, Title: r.Title, Severity: r.Severity, Status: r.Status, Mode: r.Detection.Mode(), Tags: r.Tags, Source: r.Source})
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		if err := writeOutput(*output, string(b)+"\n", stdout); err != nil {
			return fail(stderr, err)
		}
		return exitOK
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%-7s %-8s %-12s %-9s %s\n", "ID", "SEVERITY", "STATUS", "MODE", "TITLE")
	for _, r := range rs.Rules {
		fmt.Fprintf(&b, "%-7s %-8s %-12s %-9s %s\n", r.ID, r.Severity, r.Status, r.Detection.Mode(), r.Title)
	}
	fmt.Fprintf(&b, "\n%d rule(s) from %s\n", len(rs.Rules), *rulesDir)
	if err := writeOutput(*output, b.String(), stdout); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

// ---------- explain ----------

func cmdExplain(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("explain", stderr)
	rulesDir := fs.String("rules", defaultDir("rules", "PREFLIGHT_DETECT_RULES"), "rules directory")
	asJSON := fs.Bool("json", false, "emit JSON")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: preflight-detect explain [flags] <rule-id>")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) != 1 {
		fs.Usage()
		return exitError
	}
	rs, err := loadRules(*rulesDir)
	if err != nil {
		return fail(stderr, err)
	}
	rule, ok := rs.Get(positional[0])
	if !ok {
		return fail(stderr, fmt.Errorf("unknown rule %q", positional[0]))
	}
	if *asJSON {
		b, _ := json.MarshalIndent(rule, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return exitOK
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s — %s\n", rule.ID, rule.Title)
	fmt.Fprintf(&b, "Severity: %s   Status: %s   Mode: %s\n", rule.Severity, rule.Status, rule.Detection.Mode())
	fmt.Fprintf(&b, "Source: %s\n\n%s\n\n", rule.Source, rule.Description)
	if len(rule.Tags) > 0 {
		fmt.Fprintf(&b, "Tags: %s\n", strings.Join(rule.Tags, ", "))
	}
	if len(rule.LogSource) > 0 {
		keys := make([]string, 0, len(rule.LogSource))
		for k := range rule.LogSource {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var parts []string
		for _, k := range keys {
			parts = append(parts, k+"="+rule.LogSource[k])
		}
		fmt.Fprintf(&b, "Logsource: %s\n", strings.Join(parts, " "))
	}
	if len(rule.Detection.Sequence) > 0 {
		fmt.Fprintf(&b, "Sequence window: %s   Group by: %s\n", rule.Detection.Within, strings.Join(rule.Detection.GroupBy, ", "))
	}
	fmt.Fprintf(&b, "\nDetection:\n")
	det, _ := json.MarshalIndent(rule.Detection, "", "  ")
	b.Write(det)
	b.WriteString("\n")
	if len(rule.FalsePositives) > 0 {
		fmt.Fprintf(&b, "\nPossible benign causes:\n")
		for _, fp := range rule.FalsePositives {
			fmt.Fprintf(&b, "  - %s\n", fp)
		}
	}
	if len(rule.References) > 0 {
		fmt.Fprintf(&b, "\nReferences:\n")
		for _, ref := range rule.References {
			fmt.Fprintf(&b, "  - %s\n", ref)
		}
	}
	fmt.Fprint(stdout, b.String())
	return exitOK
}

// ---------- convert ----------

func cmdConvert(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("convert", stderr)
	rulesDir := fs.String("rules", defaultDir("rules", "PREFLIGHT_DETECT_RULES"), "rules directory")
	format := fs.String("format", "", "backend format: sigma, kql or splunk")
	ruleID := fs.String("rule", "", "convert only one rule ID")
	output := fs.String("output", "", "write converted output to file")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: preflight-detect convert --format sigma|kql|splunk [flags]")
		fs.PrintDefaults()
	}
	if _, code, err := parseCommand(fs, args); err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if *format == "" {
		return fail(stderr, fmt.Errorf("--format is required (sigma, kql or splunk)"))
	}
	rs, err := loadRules(*rulesDir)
	if err != nil {
		return fail(stderr, err)
	}
	content, stats, err := backend.Convert(rs, *format, *ruleID)
	if err != nil {
		return fail(stderr, err)
	}
	if err := writeOutput(*output, content, stdout); err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stderr, "preflight-detect: converted %d rule(s), skipped %d for %s\n", stats.Converted, len(stats.Skipped), stats.Format)
	for _, s := range stats.Skipped {
		fmt.Fprintf(stderr, "  skipped %s: %s\n", s.ID, s.Reason)
	}
	return exitOK
}

// ---------- normalize ----------

func cmdNormalize(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("normalize", stderr)
	format := fs.String("format", normalize.FormatAuto, "input format: auto, claude, codex, opencode, generic, agentir, otlp")
	output := fs.String("output", "", "write JSONL to file instead of stdout")
	noRedact := fs.Bool("no-redact", false, "disable secret redaction (not recommended)")
	maxFileBytes := fs.Int64("max-file-bytes", 64*1024*1024, "skip files larger than this many bytes")
	maxTextBytes := fs.Int("max-text-bytes", 8*1024, "maximum bytes retained per text field")
	agentOverride := fs.String("agent", "", "override agent.name")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: preflight-detect normalize [flags] <file-or-directory> [...]")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) == 0 {
		fs.Usage()
		return exitError
	}
	opt := normalize.DefaultOptions()
	opt.Format = strings.ToLower(*format)
	opt.Redact = !*noRedact
	opt.MaxFileBytes = *maxFileBytes
	opt.MaxTextBytes = *maxTextBytes
	opt.Agent = *agentOverride
	nres, err := normalize.NormalizePaths(positional, opt)
	if err != nil {
		return fail(stderr, err)
	}
	var b strings.Builder
	for _, ev := range nres.Events {
		line, err := json.Marshal(ev)
		if err != nil {
			return fail(stderr, err)
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	if err := writeOutput(*output, b.String(), stdout); err != nil {
		return fail(stderr, err)
	}
	for _, w := range nres.Warnings {
		fmt.Fprintf(stderr, "warning: %s\n", w)
	}
	if *output != "" {
		fmt.Fprintf(stderr, "preflight-detect: normalized %d file(s) into %d event(s); redactions: %d\n", nres.FilesScanned, len(nres.Events), nres.Redactions)
	}
	return exitOK
}

// ---------- doctor ----------

func cmdDoctor(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("doctor", stderr)
	rulesDir := fs.String("rules", defaultDir("rules", "PREFLIGHT_DETECT_RULES"), "rules directory")
	fixturesDir := fs.String("fixtures", defaultDir("fixtures", "PREFLIGHT_DETECT_FIXTURES"), "fixtures directory")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: preflight-detect doctor [flags]")
		fs.PrintDefaults()
	}
	if _, code, err := parseCommand(fs, args); err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	rs, err := loadRules(*rulesDir)
	if err != nil {
		fmt.Fprintf(stdout, "FAIL rules: %v\n", err)
		return exitError
	}
	rep, err := replay.Run(rs, *fixturesDir, normalize.DefaultOptions())
	if err != nil {
		fmt.Fprintf(stdout, "FAIL fixtures: %v\n", err)
		return exitError
	}
	cov := coverage.Build(rs, rep)
	sevCounts := map[string]int{}
	modeCounts := map[string]int{}
	for _, r := range rs.Rules {
		sevCounts[r.Severity]++
		modeCounts[r.Detection.Mode()]++
	}
	fmt.Fprintf(stdout, "rules dir:    %s\n", *rulesDir)
	fmt.Fprintf(stdout, "fixtures dir: %s\n", *fixturesDir)
	fmt.Fprintf(stdout, "rules:        %d (critical %d, high %d, medium %d, low %d, info %d)\n", len(rs.Rules), sevCounts["critical"], sevCounts["high"], sevCounts["medium"], sevCounts["low"], sevCounts["info"])
	fmt.Fprintf(stdout, "modes:        match %d, any_of %d, sequence %d\n", modeCounts["match"], modeCounts["any_of"], modeCounts["sequence"])
	fmt.Fprintf(stdout, "fixtures:     %d (%d passed, %d failed)\n", rep.Fixtures, rep.Passed, rep.Failed)
	fmt.Fprintf(stdout, "coverage:     %.1f%% (%d/%d rules exercised)\n", cov.CoveragePct, cov.RulesTested, cov.RulesTotal)
	for _, id := range cov.UntestedRuleIDs {
		fmt.Fprintf(stdout, "untested:     %s\n", id)
	}
	for _, r := range rep.Results {
		if !r.Passed {
			fmt.Fprintf(stdout, "failed:       %s (missing=%v unexpected=%v error=%s)\n", r.Path, r.Missing, r.Unexpected, r.Error)
		}
	}
	if rep.Failed > 0 {
		fmt.Fprintln(stdout, "status:       FAIL")
		return exitError
	}
	fmt.Fprintln(stdout, "status:       OK")
	return exitOK
}

// ---------- serve ----------

func cmdServe(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("serve", stderr)
	listen := fs.String("listen", ingest.DefaultListen, "TCP listen address (loopback only unless a bearer token is configured)")
	rulesDir := fs.String("rules", defaultDir("rules", "PREFLIGHT_DETECT_RULES"), "rules directory")
	outDir := fs.String("out-dir", "", "append events.jsonl and findings.jsonl to this directory (optional)")
	tokenFile := fs.String("token-file", "", "file containing a bearer token (or set PREFLIGHT_DETECT_TOKEN; required for non-loopback)")
	maxBody := fs.Int64("max-body-bytes", ingest.DefaultMaxBodyBytes, "maximum OTLP JSON request body in bytes")
	maxText := fs.Int("max-text-bytes", ingest.DefaultMaxTextBytes, "maximum bytes retained per text field")
	stateful := fs.Bool("stateful", true, "correlate sequence rules across requests with a bounded event buffer")
	stateBuffer := fs.Int("state-buffer", ingest.DefaultStateBuffer, "maximum events retained for cross-request correlation")
	retention := fs.Duration("retention", ingest.DefaultRetention, "drop buffered events older than this relative to the newest timestamp")
	failOn := fs.String("fail-on", rules.SeverityHigh, "exit 2 at shutdown if any finding met this severity: critical, high, medium, low, info, none")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: preflight-detect serve [flags]")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) > 0 {
		return fail(stderr, fmt.Errorf("serve takes no positional arguments (got %q)", positional[0]))
	}
	if !validSeverity(*failOn) {
		return fail(stderr, fmt.Errorf("invalid --fail-on %q", *failOn))
	}
	token := strings.TrimSpace(os.Getenv("PREFLIGHT_DETECT_TOKEN"))
	if *tokenFile != "" {
		b, err := os.ReadFile(*tokenFile)
		if err != nil {
			return fail(stderr, fmt.Errorf("read token file: %w", err))
		}
		token = strings.TrimSpace(string(b))
		if token == "" {
			return fail(stderr, fmt.Errorf("token file %s is empty", *tokenFile))
		}
	}
	rs, err := loadRules(*rulesDir)
	if err != nil {
		return fail(stderr, err)
	}
	cfg := ingest.Config{
		Listen:       *listen,
		Token:        token,
		OutDir:       *outDir,
		MaxBodyBytes: *maxBody,
		MaxTextBytes: *maxText,
		FailOn:       *failOn,
		Stateful:     *stateful,
		StateBuffer:  *stateBuffer,
		Retention:    *retention,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	stats, err := ingest.Serve(ctx, cfg, rs, stderr)
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stderr, "preflight-detect: served %d request(s), %d event(s), %d finding(s), %d rejected\n", stats.Requests, stats.Events, stats.Findings, stats.Rejected)
	if stats.ThresholdMet {
		return exitFindings
	}
	return exitOK
}

// ---------- init ----------

func cmdInit(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("init", stderr)
	force := fs.Bool("force", false, "overwrite existing starter files")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: preflight-detect init [flags] [dir]")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) > 1 {
		return fail(stderr, fmt.Errorf("init takes at most one directory argument (got %d)", len(positional)))
	}
	dir := "."
	if len(positional) == 1 {
		dir = positional[0]
	}
	res, err := scaffold.Init(dir, *force)
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "Initialized Preflight Detect starter project in %s\n", res.Dir)
	for _, f := range res.Files {
		fmt.Fprintf(stdout, "  created %s\n", filepath.Join(res.Dir, filepath.FromSlash(f)))
	}
	rulesPath := filepath.Join(res.Dir, "rules")
	fixturesPath := filepath.Join(res.Dir, "fixtures")
	fmt.Fprintf(stdout, "\nNext steps:\n")
	fmt.Fprintf(stdout, "  preflight-detect test --rules %s --fixtures %s\n", rulesPath, fixturesPath)
	fmt.Fprintf(stdout, "  preflight-detect scan %s --rules %s --fail-on high\n", filepath.Join(fixturesPath, "attacks"), rulesPath)
	fmt.Fprintf(stdout, "  preflight-detect serve --rules %s --out-dir out --fail-on high\n", rulesPath)
	return exitOK
}

// ---------- mutate ----------

func cmdMutate(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("mutate", stderr)
	rulesDir := fs.String("rules", defaultDir("rules", "PREFLIGHT_DETECT_RULES"), "rules directory")
	fixturesDir := fs.String("fixtures", defaultDir("fixtures", "PREFLIGHT_DETECT_FIXTURES"), "fixtures directory")
	seed := fs.Int64("seed", mutate.DefaultSeed, "PRNG seed for reproducible mutations")
	cases := fs.Int("cases", mutate.DefaultCases, "mutated inputs per fixture")
	outFmt := fs.String("out", "text", "output format: text or json")
	output := fs.String("output", "", "write report to file instead of stdout")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: preflight-detect mutate [flags]")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) > 0 {
		return fail(stderr, fmt.Errorf("mutate takes no positional arguments (got %q)", positional[0]))
	}
	if *cases < 1 || *cases > mutate.MaxCases {
		return fail(stderr, fmt.Errorf("--cases must be between 1 and %d", mutate.MaxCases))
	}
	var format string
	switch strings.ToLower(*outFmt) {
	case "text":
		format = "text"
	case "json":
		format = "json"
	default:
		return fail(stderr, fmt.Errorf("invalid --out %q (want text or json)", *outFmt))
	}
	rs, err := loadRules(*rulesDir)
	if err != nil {
		return fail(stderr, err)
	}
	rep, err := mutate.Run(rs, *fixturesDir, normalize.DefaultOptions(), mutate.Options{Seed: *seed, Cases: *cases})
	if err != nil {
		return fail(stderr, err)
	}
	var content string
	if format == "json" {
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return fail(stderr, err)
		}
		content = string(b) + "\n"
	} else {
		content = mutate.RenderText(rep)
	}
	if err := writeOutput(*output, content, stdout); err != nil {
		return fail(stderr, err)
	}
	if !rep.Passed {
		return exitError
	}
	return exitOK
}
