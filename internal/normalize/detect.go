package normalize

import (
	"bytes"
	"strings"
)

// DetectFormat inspects the input and returns claude, codex, opencode or generic.
func DetectFormat(data []byte, path string) string {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return FormatGeneric
	}
	if trimmed[0] == '[' || trimmed[0] == '{' {
		if v, ok := decodeJSONValue(trimmed); ok {
			if m, ok := v.(map[string]any); ok {
				if looksOTLPDoc(m) {
					return FormatOTLP
				}
				if looksAgentIRDoc(m) {
					return FormatAgentIR
				}
				if looksOpenCodeDoc(m) {
					return FormatOpenCode
				}
				if looksGenericDoc(m) {
					return FormatGeneric
				}
				if looksCodexLine(m) {
					return FormatCodex
				}
				if looksClaudeLine(m) {
					return FormatClaude
				}
			}
			if arr, ok := v.([]any); ok {
				// A JSON array is OpenCode only when its records look like
				// OpenCode {info, parts} messages; otherwise treat it as generic events.
				if len(arr) > 0 {
					if first, ok := arr[0].(map[string]any); ok && looksOpenCodeMessage(first) {
						return FormatOpenCode
					}
				}
				return FormatGeneric
			}
		}
	}
	// JSONL: inspect up to 50 non-empty lines and take a majority signal.
	var claude, codex, opencode, generic int
	scanned := 0
	for _, raw := range bytes.Split(trimmed, []byte("\n")) {
		line := bytes.TrimSpace(raw)
		if len(line) == 0 {
			continue
		}
		scanned++
		m, ok := decodeJSONMap(line)
		if !ok {
			continue
		}
		switch {
		case looksCodexLine(m):
			codex++
		case looksClaudeLine(m):
			claude++
		case looksOpenCodeMessage(m):
			opencode++
		default:
			generic++
		}
		if scanned >= 50 {
			break
		}
	}
	switch {
	case codex > 0 && codex >= claude && codex >= opencode:
		return FormatCodex
	case claude > 0 && claude >= codex && claude >= opencode:
		return FormatClaude
	case opencode > 0 && opencode >= claude && opencode >= codex:
		return FormatOpenCode
	default:
		return FormatGeneric
	}
}

func looksOTLPDoc(m map[string]any) bool {
	_, hasSpans := m["resourceSpans"]
	_, hasLogs := m["resourceLogs"]
	return hasSpans || hasLogs
}

func looksAgentIRDoc(m map[string]any) bool {
	schema := asString(m["schema"])
	if strings.HasPrefix(schema, "agentir.") {
		return true
	}
	_, hasTimeline := m["timeline"].([]any)
	_, hasSummary := m["summary"]
	return hasTimeline && hasSummary && schema != "preflight-detect.event/v1"
}

func looksClaudeLine(m map[string]any) bool {
	if _, ok := m["message"]; !ok {
		return false
	}
	if _, ok := m["sessionId"]; ok {
		return true
	}
	if _, ok := m["uuid"]; ok {
		return true
	}
	if _, ok := m["parentUuid"]; ok {
		return true
	}
	t := asString(m["type"])
	return t == "user" || t == "assistant" || t == "system" || t == "summary"
}

func looksCodexLine(m map[string]any) bool {
	t := asString(m["type"])
	if _, ok := m["payload"]; !ok {
		return false
	}
	switch t {
	case "session_meta", "response_item", "event_msg", "turn_context", "compacted":
		return true
	}
	return false
}

func looksOpenCodeMessage(m map[string]any) bool {
	if _, ok := m["info"]; ok {
		if _, ok := m["parts"]; ok {
			return true
		}
	}
	if _, ok := m["parts"]; ok {
		if _, ok := m["role"]; ok {
			return true
		}
	}
	return false
}

func looksOpenCodeDoc(m map[string]any) bool {
	if looksOpenCodeMessage(m) {
		return true
	}
	if msgs, ok := m["messages"].([]any); ok && len(msgs) > 0 {
		if first, ok := msgs[0].(map[string]any); ok {
			if _, ok := first["info"]; ok {
				return true
			}
			if _, ok := first["parts"]; ok {
				return true
			}
		}
	}
	return false
}

func looksGenericDoc(m map[string]any) bool {
	if _, ok := m["events"]; ok {
		return true
	}
	if _, ok := m["event"]; ok {
		if strings.Contains(strings.ToLower(asString(m["schema"])), "event") {
			return true
		}
	}
	if _, ok := m["event.type"]; ok {
		return true
	}
	if _, ok := m["event_type"]; ok {
		return true
	}
	return false
}
