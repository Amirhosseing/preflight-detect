package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestConvertCommandToFlagAndOutFile(t *testing.T) {
	// --to sigma for one rule to stdout
	code, out, errOut := runCLI(t, "convert", "--rules", repoPath("rules"), "--to", "sigma", "--rule", "PD-019")
	if code != 0 {
		t.Fatalf("convert --to sigma code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "x-preflight-detect-rule: PD-019") || !strings.Contains(out, "status: experimental") {
		t.Errorf("unexpected sigma output:\n%s", out)
	}
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(out[strings.Index(out, "---")+3:]), &doc); err != nil {
		t.Fatalf("sigma output is not valid YAML: %v\n%s", err, out)
	}
	for _, key := range []string{"title", "id", "status", "description", "logsource", "detection", "level", "tags"} {
		if _, ok := doc[key]; !ok {
			t.Errorf("sigma document missing %q", key)
		}
	}

	// --out FILE writes one stream with every rule converted.
	outFile := filepath.Join(t.TempDir(), "all.yml")
	code, _, errOut = runCLI(t, "convert", "--rules", repoPath("rules"), "--to", "sigma", "--out", outFile)
	if code != 0 {
		t.Fatalf("convert --out file code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(errOut, "converted 25 rule(s), skipped 0 for sigma") {
		t.Errorf("unexpected convert summary: %s", errOut)
	}
	data, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	// Every rule appears, including the sequence rules (as correlation docs).
	for _, id := range []string{"PD-001", "PD-008", "PD-009", "PD-021", "PD-025"} {
		if !strings.Contains(string(data), "x-preflight-detect-rule: "+id) {
			t.Errorf("sigma stream missing %s", id)
		}
	}
	if !strings.Contains(string(data), "temporal_ordered") {
		t.Errorf("sigma stream missing correlation documents")
	}

	// --out DIR writes one file per rule for each backend.
	for _, tc := range []struct {
		format string
		ext    string
		marker string
	}{
		{"kql", ".kql", "AgentTelemetry"},
		{"splunk", ".spl", "search index=agent_telemetry"},
	} {
		dir := filepath.Join(t.TempDir(), "converted-"+tc.format)
		code, _, errOut = runCLI(t, "convert", "--rules", repoPath("rules"), "--to", tc.format, "--out", dir)
		if code != 0 {
			t.Fatalf("convert %s --out dir code=%d stderr=%s", tc.format, code, errOut)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 25 {
			t.Errorf("%s dir has %d files, want 25", tc.format, len(entries))
		}
		for _, id := range []string{"PD-001", "PD-008", "PD-025"} {
			b, err := os.ReadFile(filepath.Join(dir, id+tc.ext))
			if err != nil {
				t.Errorf("%s dir missing %s%s: %v", tc.format, id, tc.ext, err)
				continue
			}
			if !strings.Contains(string(b), tc.marker) || !strings.Contains(string(b), id) {
				t.Errorf("%s%s unexpected content:\n%s", id, tc.ext, b)
			}
		}
	}
	// Sigma per-rule directory: sequence rules produce multi-document YAML.
	sigmaDir := filepath.Join(t.TempDir(), "converted-sigma")
	code, _, errOut = runCLI(t, "convert", "--rules", repoPath("rules"), "--to", "sigma", "--out", sigmaDir)
	if code != 0 {
		t.Fatalf("convert sigma --out dir code=%d stderr=%s", code, errOut)
	}
	entries, _ := os.ReadDir(sigmaDir)
	if len(entries) != 25 {
		t.Errorf("sigma dir has %d files, want 25", len(entries))
	}
	seqData, err := os.ReadFile(filepath.Join(sigmaDir, "PD-008.yml"))
	if err != nil {
		t.Fatal(err)
	}
	dec := yaml.NewDecoder(strings.NewReader(string(seqData)))
	docs := 0
	for {
		var d map[string]any
		if err := dec.Decode(&d); err != nil {
			break
		}
		if len(d) > 0 {
			docs++
		}
	}
	if docs != 3 {
		t.Errorf("PD-008.yml has %d YAML docs, want 3 (2 stages + correlation)", docs)
	}

	// Trailing separator forces directory output even without an extension.
	trailing := filepath.Join(t.TempDir(), "kql-out") + string(os.PathSeparator)
	code, _, errOut = runCLI(t, "convert", "--rules", repoPath("rules"), "--to", "kql", "--out", trailing)
	if code != 0 {
		t.Fatalf("convert trailing-sep dir code=%d stderr=%s", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(trailing, "PD-001.kql")); err != nil {
		t.Errorf("trailing-separator dir missing PD-001.kql: %v", err)
	}
}

func TestConvertCommandErrors(t *testing.T) {
	cases := [][]string{
		{"convert", "--rules", repoPath("rules")},                                      // missing --to
		{"convert", "--rules", repoPath("rules"), "--to", "xml"},                       // unsupported
		{"convert", "--rules", repoPath("rules"), "--to", "sigma", "--rule", "PD-999"}, // unknown rule
		{"convert", "--rules", repoPath("rules"), "--to", "kql", "--rule", "PD-999", "--out", "x.kql"},
		{"convert", "--rules", repoPath("rules"), "--to", "sigma", "positional-arg"}, // positional
	}
	for _, args := range cases {
		code, _, _ := runCLI(t, args...)
		if code != exitError {
			t.Errorf("%v exit=%d, want %d", args, code, exitError)
		}
	}
}

func TestServeCommandNewFlagValidation(t *testing.T) {
	t.Setenv("PREFLIGHT_DETECT_TOKEN", "")
	// gRPC fails closed with a clear message.
	code, _, errOut := runCLI(t, "serve", "--rules", repoPath("rules"), "--grpc-listen", "127.0.0.1:4317")
	if code != exitError || !strings.Contains(errOut, "gRPC transport requires the optional grpc build") {
		t.Errorf("serve --grpc-listen code=%d stderr=%s", code, errOut)
	}
	// TLS requires both cert and key.
	code, _, errOut = runCLI(t, "serve", "--rules", repoPath("rules"), "--tls-cert", "cert.pem")
	if code != exitError || !strings.Contains(errOut, "tls-key") {
		t.Errorf("serve --tls-cert without key code=%d stderr=%s", code, errOut)
	}
	code, _, errOut = runCLI(t, "serve", "--rules", repoPath("rules"), "--tls-key", "key.pem")
	if code != exitError || !strings.Contains(errOut, "tls-cert") {
		t.Errorf("serve --tls-key without cert code=%d stderr=%s", code, errOut)
	}
	// Nonexistent TLS files fail at startup.
	code, _, _ = runCLI(t, "serve", "--rules", repoPath("rules"), "--tls-cert", filepath.Join(t.TempDir(), "nope.pem"), "--tls-key", filepath.Join(t.TempDir(), "nope.key"))
	if code != exitError {
		t.Errorf("serve missing TLS files code=%d, want 1", code)
	}
	// Negative rate limit, zero tail interval and zero body limit fail fast.
	for _, args := range [][]string{
		{"serve", "--rules", repoPath("rules"), "--rate-limit", "-1"},
		{"serve", "--rules", repoPath("rules"), "--tail-interval", "0s"},
		{"serve", "--rules", repoPath("rules"), "--max-body-bytes", "0"},
	} {
		if code, _, _ := runCLI(t, args...); code != exitError {
			t.Errorf("%v exit=%d, want 1", args, code)
		}
	}
}

func TestServeHelpListsNewFlags(t *testing.T) {
	code, _, errOut := runCLI(t, "serve", "--help")
	if code != exitOK {
		t.Fatalf("serve --help code=%d", code)
	}
	for _, flag := range []string{"-tls-cert", "-tls-key", "-rate-limit", "-tail", "-tail-interval", "-grpc-listen"} {
		if !strings.Contains(errOut, flag) {
			t.Errorf("serve --help missing %s", flag)
		}
	}
	code, out, _ := runCLI(t, "help")
	if code != exitOK {
		t.Fatalf("help code=%d", code)
	}
	if !strings.Contains(out, "convert --to sigma") || !strings.Contains(out, "serve --rules rules --tail") {
		t.Errorf("usage missing new convert/serve examples:\n%s", out)
	}
}
