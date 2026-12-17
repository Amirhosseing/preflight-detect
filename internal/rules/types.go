// Package rules loads, validates and evaluates Preflight Detect detections.
package rules

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	RuleSchema = "preflight-detect/v1"

	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"
)

// Rule is one detection rule. See docs/detection-authoring.md.
type Rule struct {
	Schema         string            `yaml:"schema" json:"schema"`
	ID             string            `yaml:"id" json:"id"`
	Title          string            `yaml:"title" json:"title"`
	Description    string            `yaml:"description" json:"description"`
	Severity       string            `yaml:"severity" json:"severity"`
	Status         string            `yaml:"status,omitempty" json:"status,omitempty"`
	Author         string            `yaml:"author,omitempty" json:"author,omitempty"`
	Tags           []string          `yaml:"tags,omitempty" json:"tags,omitempty"`
	LogSource      map[string]string `yaml:"logsource,omitempty" json:"logsource,omitempty"`
	Detection      Detection         `yaml:"detection" json:"detection"`
	FalsePositives []string          `yaml:"false_positives,omitempty" json:"false_positives,omitempty"`
	References     []string          `yaml:"references,omitempty" json:"references,omitempty"`
	Source         string            `yaml:"-" json:"source,omitempty"`
}

// Detection describes how a rule matches events. Exactly one mode is used:
// sequence when present, otherwise any_of when present, otherwise match.
type Detection struct {
	Match    map[string]any   `yaml:"match,omitempty" json:"match,omitempty"`
	AnyOf    []map[string]any `yaml:"any_of,omitempty" json:"any_of,omitempty"`
	Sequence []map[string]any `yaml:"sequence,omitempty" json:"sequence,omitempty"`
	Within   string           `yaml:"within,omitempty" json:"within,omitempty"`
	GroupBy  []string         `yaml:"group_by,omitempty" json:"group_by,omitempty"`

	withinDuration time.Duration `yaml:"-" json:"-"`
}

// Mode returns "sequence", "any_of", "match" or "".
func (d Detection) Mode() string {
	switch {
	case len(d.Sequence) > 0:
		return "sequence"
	case len(d.AnyOf) > 0:
		return "any_of"
	case len(d.Match) > 0:
		return "match"
	default:
		return ""
	}
}

// WithinDuration returns the parsed sequence window.
func (d Detection) WithinDuration() time.Duration { return d.withinDuration }

var validSeverities = map[string]bool{
	SeverityCritical: true,
	SeverityHigh:     true,
	SeverityMedium:   true,
	SeverityLow:      true,
	SeverityInfo:     true,
}

// SeverityRank maps a severity to a sortable rank. Higher is more severe.
func SeverityRank(severity string) int {
	switch strings.ToLower(severity) {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// MeetsThreshold reports whether severity meets or exceeds threshold.
// An empty or "none" threshold never fails.
func MeetsThreshold(severity, threshold string) bool {
	threshold = strings.ToLower(strings.TrimSpace(threshold))
	if threshold == "" || threshold == "none" {
		return false
	}
	return SeverityRank(severity) >= SeverityRank(threshold)
}

// RuleSet is a validated, sorted collection of rules.
type RuleSet struct {
	Rules []Rule
	ByID  map[string]Rule
}

// Get returns a rule by ID.
func (rs *RuleSet) Get(id string) (Rule, bool) {
	r, ok := rs.ByID[strings.ToUpper(strings.TrimSpace(id))]
	return r, ok
}

// IDs returns rule IDs in sorted order.
func (rs *RuleSet) IDs() []string {
	ids := make([]string, 0, len(rs.Rules))
	for _, r := range rs.Rules {
		ids = append(ids, r.ID)
	}
	sort.Strings(ids)
	return ids
}

// ValidateRule validates a single rule and fills parsed durations.
func ValidateRule(r *Rule) error {
	if r == nil {
		return fmt.Errorf("nil rule")
	}
	if r.Schema != RuleSchema {
		return fmt.Errorf("schema must be %q, got %q", RuleSchema, r.Schema)
	}
	r.ID = strings.ToUpper(strings.TrimSpace(r.ID))
	r.Severity = strings.ToLower(strings.TrimSpace(r.Severity))
	if r.ID == "" {
		return fmt.Errorf("id is required")
	}
	if len(r.ID) > 32 {
		return fmt.Errorf("id %q is too long (max 32 chars)", r.ID)
	}
	for _, ch := range r.ID {
		if !(ch >= 'A' && ch <= 'Z') && !(ch >= '0' && ch <= '9') && ch != '-' && ch != '_' {
			return fmt.Errorf("id %q must contain only A-Z, 0-9, '-' or '_'", r.ID)
		}
	}
	if strings.TrimSpace(r.Title) == "" {
		return fmt.Errorf("%s: title is required", r.ID)
	}
	if strings.TrimSpace(r.Description) == "" {
		return fmt.Errorf("%s: description is required", r.ID)
	}
	if !validSeverities[r.Severity] {
		return fmt.Errorf("%s: invalid severity %q", r.ID, r.Severity)
	}
	if r.Status == "" {
		r.Status = "experimental"
	}
	mode := r.Detection.Mode()
	if mode == "" {
		return fmt.Errorf("%s: detection must define match, any_of or sequence", r.ID)
	}
	if len(r.Detection.Sequence) > 0 && len(r.Detection.AnyOf) > 0 {
		return fmt.Errorf("%s: sequence and any_of cannot be combined", r.ID)
	}
	if len(r.Detection.Sequence) > 0 && len(r.Detection.Match) > 0 {
		return fmt.Errorf("%s: sequence and match cannot be combined", r.ID)
	}
	if len(r.Detection.AnyOf) > 0 && len(r.Detection.Match) > 0 {
		return fmt.Errorf("%s: any_of and match cannot be combined", r.ID)
	}
	if len(r.Detection.Sequence) > 0 && r.Detection.Within != "" {
		d, err := time.ParseDuration(r.Detection.Within)
		if err != nil || d <= 0 {
			return fmt.Errorf("%s: invalid within %q (use e.g. 10m or 2h)", r.ID, r.Detection.Within)
		}
		r.Detection.withinDuration = d
	}
	if len(r.Detection.Sequence) > 0 {
		if r.Detection.Within == "" {
			r.Detection.withinDuration = 15 * time.Minute
		}
		if len(r.Detection.GroupBy) == 0 {
			r.Detection.GroupBy = []string{"event.session_id"}
		}
	}

	checkMap := func(where string, m map[string]any) error {
		if len(m) == 0 {
			return fmt.Errorf("%s: %s must not be empty", r.ID, where)
		}
		for field, condition := range m {
			if strings.TrimSpace(field) == "" {
				return fmt.Errorf("%s: %s contains an empty field name", r.ID, where)
			}
			if err := ValidateCondition(field, condition); err != nil {
				return fmt.Errorf("%s: %s: %w", r.ID, where, err)
			}
		}
		return nil
	}
	switch mode {
	case "match":
		if err := checkMap("match", r.Detection.Match); err != nil {
			return err
		}
	case "any_of":
		for i, m := range r.Detection.AnyOf {
			if err := checkMap(fmt.Sprintf("any_of[%d]", i), m); err != nil {
				return err
			}
		}
	case "sequence":
		for i, m := range r.Detection.Sequence {
			if err := checkMap(fmt.Sprintf("sequence[%d]", i), m); err != nil {
				return err
			}
		}
	}
	return nil
}
