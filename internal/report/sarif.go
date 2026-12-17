package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"

	"github.com/Amirhosseing/preflight-detect/internal/rules"
	"github.com/Amirhosseing/preflight-detect/internal/schema"
)

type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string          `json:"name"`
	Version        string          `json:"version"`
	InformationURI string          `json:"informationUri,omitempty"`
	Rules          []sarifRuleDesc `json:"rules"`
}

type sarifRuleDesc struct {
	ID                   string          `json:"id"`
	Name                 string          `json:"name,omitempty"`
	ShortDescription     sarifMessage    `json:"shortDescription"`
	FullDescription      sarifMessage    `json:"fullDescription,omitempty"`
	HelpURI              string          `json:"helpUri,omitempty"`
	DefaultConfiguration sarifRuleConfig `json:"defaultConfiguration"`
	Properties           map[string]any  `json:"properties,omitempty"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
	Message          *sarifMessage         `json:"message,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine,omitempty"`
}

func sarifLevel(sev string) string {
	switch sev {
	case rules.SeverityCritical, rules.SeverityHigh:
		return "error"
	case rules.SeverityMedium:
		return "warning"
	case rules.SeverityLow:
		return "note"
	default:
		return "none"
	}
}

// RenderScanSARIF renders SARIF 2.1.0 for code scanning and CI annotations.
func RenderScanSARIF(rs *rules.RuleSet, r ScanReport) (string, error) {
	rulesDesc := make([]sarifRuleDesc, 0, len(rs.Rules))
	ruleIndex := map[string]int{}
	for i, rule := range rs.Rules {
		ruleIndex[rule.ID] = i
		desc := sarifRuleDesc{
			ID:                   rule.ID,
			Name:                 rule.ID,
			ShortDescription:     sarifMessage{Text: rule.Title},
			FullDescription:      sarifMessage{Text: rule.Description},
			DefaultConfiguration: sarifRuleConfig{Level: sarifLevel(rule.Severity)},
			Properties: map[string]any{
				"severity": rule.Severity,
				"tags":     rule.Tags,
			},
		}
		if len(rule.References) > 0 {
			desc.HelpURI = rule.References[0]
		}
		rulesDesc = append(rulesDesc, desc)
	}
	results := make([]sarifResult, 0, len(r.Findings))
	for _, f := range r.Findings {
		idx, ok := ruleIndex[f.RuleID]
		if !ok {
			continue
		}
		res := sarifResult{
			RuleID:    f.RuleID,
			RuleIndex: idx,
			Level:     sarifLevel(f.Severity),
			Message:   sarifMessage{Text: f.Title + " — " + f.Evidence},
			Properties: map[string]any{
				"severity":  f.Severity,
				"evidence":  f.Evidence,
				"tags":      f.Tags,
				"sessionId": f.SessionID,
			},
		}
		if f.Timestamp != "" {
			res.Properties["timestamp"] = f.Timestamp
		}
		if len(f.EventIDs) > 0 {
			res.Properties["eventIds"] = f.EventIDs
		}
		for _, ev := range f.MatchedEvents {
			if loc, ok := eventLocation(ev); ok {
				res.Locations = append(res.Locations, loc)
			}
		}
		sum := sha256.Sum256([]byte(f.RuleID + "|" + f.SessionID + "|" + f.Timestamp + "|" + f.Evidence))
		res.PartialFingerprints = map[string]string{
			"preflightDetect/v1": hex.EncodeToString(sum[:8]),
		}
		results = append(results, res)
	}
	log := sarifLog{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "preflight-detect",
				Version:        r.Version,
				InformationURI: "https://github.com/Amirhosseing/preflight-detect",
				Rules:          rulesDesc,
			}},
			Results: results,
		}},
	}
	b, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

func eventLocation(ev schema.Event) (sarifLocation, bool) {
	file := ev.String("source.file")
	if file == "" {
		return sarifLocation{}, false
	}
	loc := sarifLocation{
		PhysicalLocation: sarifPhysicalLocation{
			ArtifactLocation: sarifArtifactLocation{URI: filepath.ToSlash(file)},
		},
		Message: &sarifMessage{Text: ev.Summary()},
	}
	if line, ok := ev.Int64("source.line"); ok && line > 0 {
		loc.PhysicalLocation.Region = &sarifRegion{StartLine: int(line)}
	}
	return loc, true
}
