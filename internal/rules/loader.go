package rules

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// LoadDir loads every .yaml/.yml file under dir recursively.
func LoadDir(dir string) (*RuleSet, error) {
	var files []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != dir && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		switch strings.ToLower(filepath.Ext(p)) {
		case ".yaml", ".yml":
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(files, func(i, j int) bool { return strings.ToLower(files[i]) < strings.ToLower(files[j]) })
	return LoadFiles(files)
}

// parseRuleBytes decodes zero or more YAML documents into validated rules.
func parseRuleBytes(data []byte, source string) ([]Rule, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var parsed []Rule
	for {
		var r Rule
		err := dec.Decode(&r)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.ToSlash(source), err)
		}
		if r.ID == "" && r.Title == "" && r.Schema == "" {
			continue // empty document
		}
		r.Source = filepath.ToSlash(source)
		if err := ValidateRule(&r); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.ToSlash(source), err)
		}
		parsed = append(parsed, r)
	}
	return parsed, nil
}

// LoadFiles loads one or more YAML rule files. A file may contain multiple
// YAML documents separated by "---".
func LoadFiles(paths []string) (*RuleSet, error) {
	rs := &RuleSet{ByID: map[string]Rule{}}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		parsed, err := parseRuleBytes(data, path)
		if err != nil {
			return nil, err
		}
		for _, r := range parsed {
			if prev, exists := rs.ByID[r.ID]; exists {
				return nil, fmt.Errorf("duplicate rule id %s in %s and %s", r.ID, prev.Source, r.Source)
			}
			rs.Rules = append(rs.Rules, r)
			rs.ByID[r.ID] = r
		}
	}
	if len(rs.Rules) == 0 {
		return nil, fmt.Errorf("no rules loaded")
	}
	sort.Slice(rs.Rules, func(i, j int) bool { return rs.Rules[i].ID < rs.Rules[j].ID })
	return rs, nil
}
