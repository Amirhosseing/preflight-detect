package replay_test

import (
	"path/filepath"
	"testing"

	"github.com/Amirhosseing/preflight-detect/internal/coverage"
	"github.com/Amirhosseing/preflight-detect/internal/normalize"
	"github.com/Amirhosseing/preflight-detect/internal/replay"
	"github.com/Amirhosseing/preflight-detect/internal/rules"
)

func TestRepoFixturesPass(t *testing.T) {
	rs, err := rules.LoadDir(filepath.Join("..", "..", "rules"))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := replay.Run(rs, filepath.Join("..", "..", "fixtures"), normalize.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	if rep.Failed != 0 {
		for _, r := range rep.Results {
			if !r.Passed {
				t.Errorf("fixture %s failed: missing=%v unexpected=%v error=%s", r.Path, r.Missing, r.Unexpected, r.Error)
			}
		}
		t.Fatalf("%d/%d fixtures failed", rep.Failed, rep.Fixtures)
	}
	if rep.Fixtures < 15 {
		t.Errorf("expected at least 15 fixtures, got %d", rep.Fixtures)
	}
	cov := coverage.Build(rs, rep)
	if cov.RulesTested != cov.RulesTotal {
		t.Errorf("coverage %d/%d; untested=%v", cov.RulesTested, cov.RulesTotal, cov.UntestedRuleIDs)
	}
	for _, atk := range cov.Attack {
		if atk.ID == "EXECUTION" {
			t.Errorf("tactic tag leaked into ATT&CK technique coverage")
		}
	}
}

func TestManifestStrictFields(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "manifest.yaml"), "schema: preflight-detect/fixtures/v1\nfixtures:\n  - path: missing.jsonl\n    typo: true\n")
	if _, err := replay.LoadManifest(dir); err == nil {
		t.Fatal("expected strict manifest decoding error")
	}
}
