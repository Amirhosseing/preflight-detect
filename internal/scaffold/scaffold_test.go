package scaffold

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitCreatesStarterProject(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "starter")
	res, err := Init(dir, false)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if len(res.Files) != len(starterFiles) {
		t.Fatalf("files=%d want %d", len(res.Files), len(starterFiles))
	}
	for _, rel := range res.Files {
		info, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel)))
		if err != nil || info.IsDir() || info.Size() == 0 {
			t.Errorf("starter file %s missing or empty: %v", rel, err)
		}
	}
	readme, err := os.ReadFile(filepath.Join(dir, "README.md"))
	if err != nil || !strings.Contains(string(readme), "preflight-detect test") {
		t.Errorf("README missing usage: err=%v", err)
	}
}

func TestInitRefusesOverwriteUnlessForced(t *testing.T) {
	dir := t.TempDir()
	rulePath := filepath.Join(dir, "rules", "LOCAL-001-download-pipe-shell.yaml")
	if err := os.MkdirAll(filepath.Dir(rulePath), 0o755); err != nil {
		t.Fatal(err)
	}
	const custom = "custom: rule\n"
	if err := os.WriteFile(rulePath, []byte(custom), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(dir, false); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("Init without force err = %v, want overwrite refusal", err)
	}
	// A refused init must not create any other starter files.
	if _, err := os.Stat(filepath.Join(dir, "README.md")); !os.IsNotExist(err) {
		t.Errorf("partial scaffold written despite refusal")
	}
	if b, _ := os.ReadFile(rulePath); string(b) != custom {
		t.Errorf("existing file was modified by refused init")
	}
	if _, err := Init(dir, true); err != nil {
		t.Fatalf("Init --force: %v", err)
	}
	if b, _ := os.ReadFile(rulePath); string(b) == custom {
		t.Errorf("force did not overwrite existing file")
	}
	if _, err := os.Stat(filepath.Join(dir, "README.md")); err != nil {
		t.Errorf("force did not write remaining files: %v", err)
	}
}

func TestInitRejectsFileTarget(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(file, true); err == nil {
		t.Fatalf("Init on a file should fail")
	}
}

func TestInitDefaultDir(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })
	res, err := Init("", false)
	if err != nil {
		t.Fatalf("Init(\"\"): %v", err)
	}
	if res.Dir != "." {
		t.Errorf("dir=%q want .", res.Dir)
	}
	if _, err := os.Stat(filepath.Join(dir, "fixtures", "manifest.yaml")); err != nil {
		t.Errorf("default dir scaffold missing manifest: %v", err)
	}
}
