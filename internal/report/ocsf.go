package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Amirhosseing/preflight-detect/internal/rules"
)

const (
	ocsfSchemaVersion       = "1.3.0"
	ocsfDetectionFindingUID = 2004
	ocsfCategoryFindingsUID = 2
)

type ocsfProduct struct {
	Name       string `json:"name"`
	VendorName string `json:"vendor_name"`
	Version    string `json:"version,omitempty"`
}

type ocsfMetadata struct {
	Version string      `json:"version"`
	Product ocsfProduct `json:"product"`
}

type ocsfFindingInfo struct {
	Title string   `json:"title"`
	Desc  string   `json:"desc,omitempty"`
	UID   string   `json:"uid"`
	Types []string `json:"types,omitempty"`
}

type ocsfEvidence struct {
	Data map[string]any `json:"data,omitempty"`
}

type ocsfDetectionFinding struct {
	ClassUID     int             `json:"class_uid"`
	ClassName    string          `json:"class_name"`
	CategoryUID  int             `json:"category_uid"`
	CategoryName string          `json:"category_name"`
	ActivityID   int             `json:"activity_id"`
	ActivityName string          `json:"activity_name"`
	TypeUID      int             `json:"type_uid"`
	TypeName     string          `json:"type_name"`
	Time         int64           `json:"time,omitempty"`
	SeverityID   int             `json:"severity_id"`
	Severity     string          `json:"severity"`
	StatusID     int             `json:"status_id"`
	Status       string          `json:"status"`
	Metadata     ocsfMetadata    `json:"metadata"`
	FindingInfo  ocsfFindingInfo `json:"finding_info"`
	Evidences    []ocsfEvidence  `json:"evidences,omitempty"`
	Unmapped     map[string]any  `json:"unmapped,omitempty"`
}

func ocsfSeverity(sev string) (int, string) {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 5, "Critical"
	case "high":
		return 4, "High"
	case "medium":
		return 3, "Medium"
	case "low":
		return 2, "Low"
	default:
		return 1, "Informational"
	}
}

func ocsfFindingUID(f rules.Finding) string {
	sum := sha256.Sum256([]byte(f.RuleID + "|" + f.SessionID + "|" + f.Timestamp + "|" + f.Evidence))
	return f.RuleID + "-" + hex.EncodeToString(sum[:])[:16]
}

// RenderScanOCSF renders findings as an OCSF 1.3 JSON array of Detection
// Finding (class_uid 2004) events. Unmapped Preflight Detect fields (rule ID,
// tags, references, false-positive notes, session/event IDs) are preserved in
// standard OCSF extension points (`unmapped` and `evidences[].data`).
func RenderScanOCSF(r ScanReport) (string, error) {
	events := make([]ocsfDetectionFinding, 0, len(r.Findings))
	for _, f := range r.Findings {
		sevID, sevName := ocsfSeverity(f.Severity)
		event := ocsfDetectionFinding{
			ClassUID:     ocsfDetectionFindingUID,
			ClassName:    "Detection Finding",
			CategoryUID:  ocsfCategoryFindingsUID,
			CategoryName: "Findings",
			ActivityID:   1,
			ActivityName: "Create",
			TypeUID:      ocsfDetectionFindingUID*100 + 1,
			TypeName:     "Detection Finding: Create",
			SeverityID:   sevID,
			Severity:     sevName,
			StatusID:     1,
			Status:       "New",
			Metadata: ocsfMetadata{
				Version: ocsfSchemaVersion,
				Product: ocsfProduct{Name: "Preflight Detect", VendorName: "Amirhosseing", Version: r.Version},
			},
			FindingInfo: ocsfFindingInfo{
				Title: f.Title,
				Desc:  f.Description,
				UID:   ocsfFindingUID(f),
				Types: []string{"Detection Finding"},
			},
		}
		if ts, err := time.Parse(time.RFC3339, f.Timestamp); err == nil {
			event.Time = ts.UTC().UnixMilli()
		}
		evidenceData := map[string]any{"evidence": f.Evidence}
		if f.SessionID != "" {
			evidenceData["session_id"] = f.SessionID
		}
		if len(f.EventIDs) > 0 {
			evidenceData["event_ids"] = f.EventIDs
		}
		if len(f.MatchedEvents) > 0 {
			evidenceData["events"] = f.MatchedEvents
		}
		event.Evidences = []ocsfEvidence{{Data: evidenceData}}
		unmapped := map[string]any{"rule_id": f.RuleID}
		if f.Timestamp != "" {
			unmapped["source_timestamp"] = f.Timestamp
		}
		if len(f.Tags) > 0 {
			unmapped["tags"] = f.Tags
		}
		if len(f.References) > 0 {
			unmapped["references"] = f.References
		}
		if len(f.FalsePositives) > 0 {
			unmapped["false_positives"] = f.FalsePositives
		}
		event.Unmapped = unmapped
		events = append(events, event)
	}
	b, err := json.MarshalIndent(events, "", "  ")
	if err != nil {
		return "", fmt.Errorf("render OCSF: %w", err)
	}
	return string(b) + "\n", nil
}
