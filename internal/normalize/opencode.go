package normalize

import (
	"bytes"
	"strings"

	"github.com/Amirhosseing/preflight-detect/internal/schema"
)

// normalizeOpenCode handles OpenCode message exports: a JSON array of
// {info, parts} records, a JSON document with a "messages" array, or JSONL.
func normalizeOpenCode(data []byte, path string, opt Options) Document {
	b := newBuilder(FormatOpenCode, path, opt)
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return b.finish()
	}
	sessionDefault := ""

	if v, ok := decodeJSONValue(trimmed); ok {
		switch x := v.(type) {
		case []any:
			for i, item := range x {
				if m := asMap(item); m != nil {
					b.lines++
					if sid := handleOpenCodeMessage(b, m, sessionDefault, i+1); sid != "" {
						sessionDefault = sid
					}
				} else {
					b.skipped++
				}
			}
			return b.finish()
		case map[string]any:
			if msgs, ok := x["messages"].([]any); ok {
				if sid := firstString(x, "session_id", "sessionID", "session"); sid != "" {
					sessionDefault = sid
				}
				for i, item := range msgs {
					if m := asMap(item); m != nil {
						b.lines++
						if sid := handleOpenCodeMessage(b, m, sessionDefault, i+1); sid != "" {
							sessionDefault = sid
						}
					} else {
						b.skipped++
					}
				}
				return b.finish()
			}
			if looksOpenCodeMessage(x) {
				b.lines++
				handleOpenCodeMessage(b, x, sessionDefault, 1)
				return b.finish()
			}
			if evs, ok := x["events"].([]any); ok {
				// An OpenCode-like wrapper around generic canonical events.
				for i, item := range evs {
					if m := asMap(item); m != nil {
						b.lines++
						b.add(normalizeGenericMap(b, m, sessionDefault, i+1))
					}
				}
				return b.finish()
			}
		}
	}

	for i, raw := range bytes.Split(trimmed, []byte("\n")) {
		line := bytes.TrimSpace(raw)
		if len(line) == 0 {
			continue
		}
		b.lines++
		m, ok := decodeJSONMap(line)
		if !ok {
			b.skipped++
			continue
		}
		if sid := handleOpenCodeMessage(b, m, sessionDefault, i+1); sid != "" {
			sessionDefault = sid
		}
	}
	return b.finish()
}

// handleOpenCodeMessage returns the session ID when present.
func handleOpenCodeMessage(b *builder, m map[string]any, sessionDefault string, lineNo int) string {
	info := asMap(m["info"])
	if info == nil {
		info = map[string]any{}
	}
	sessionID := firstString(info, "sessionID", "session_id", "session")
	if sessionID == "" {
		sessionID = firstString(m, "sessionID", "session_id", "session")
	}
	if sessionID == "" {
		sessionID = sessionDefault
	}
	ts, _ := schema.ParseTimestamp(openCodeTimestamp(info, m))
	role := asString(info["role"])
	if role == "" {
		role = asString(m["role"])
	}
	callID := asString(info["id"])

	parts := asSlice(m["parts"])
	if parts == nil {
		// Some simple exports put one part at top level.
		if asString(m["type"]) == "text" || asString(m["type"]) == "tool" {
			parts = []any{m}
		}
	}
	for _, item := range parts {
		part := asMap(item)
		if part == nil {
			continue
		}
		ptype := asString(part["type"])
		switch ptype {
		case "text":
			text := asString(part["text"])
			if strings.TrimSpace(text) == "" {
				continue
			}
			if role == "user" {
				ev := b.event("prompt", ts, sessionID, lineNo)
				ev.Set("prompt.text", b.text(text))
				ev.Set("prompt.length", len(text))
				b.add(ev)
			} else if role == "assistant" {
				ev := b.event("model_output", ts, sessionID, lineNo)
				ev.Set("content.text", b.text(text))
				b.add(ev)
			}
		case "tool":
			emitOpenCodeTool(b, ts, sessionID, lineNo, callID, part)
		}
	}
	return sessionID
}

func openCodeTimestamp(info, m map[string]any) any {
	if v, ok := m["timestamp"]; ok {
		return v
	}
	if v, ok := info["timestamp"]; ok {
		return v
	}
	if timeMap := asMap(info["time"]); timeMap != nil {
		if v, ok := timeMap["created"]; ok {
			return v
		}
	}
	if timeMap := asMap(m["time"]); timeMap != nil {
		if v, ok := timeMap["created"]; ok {
			return v
		}
	}
	return nil
}

func emitOpenCodeTool(b *builder, ts any, sessionID string, lineNo int, callID string, part map[string]any) {
	t, _ := schema.ParseTimestamp(ts)
	tool := firstString(part, "tool", "name")
	if tool == "" {
		return
	}
	state := asMap(part["state"])
	if state == nil {
		state = map[string]any{}
	}
	input := asMap(state["input"])
	if cid := firstString(part, "callID", "call_id"); cid != "" {
		callID = cid
	}
	ev := b.event("tool_call", t, sessionID, lineNo)
	ev.Set("tool.name", b.text(tool))
	ev.Set("tool.call_id", callID)
	if status := firstString(state, "status"); status != "" {
		ev.Set("tool.status", status)
	}
	lower := strings.ToLower(tool)

	if strings.HasPrefix(lower, "mcp__") {
		rest := strings.TrimPrefix(tool, "mcp__")
		server, mcpTool := rest, ""
		if p := strings.SplitN(rest, "__", 2); len(p) == 2 {
			server, mcpTool = p[0], p[1]
		}
		ev["event.type"] = "mcp_call"
		ev.Set("mcp.server", b.text(server))
		ev.Set("mcp.tool", b.text(mcpTool))
		if input != nil {
			b.setAttr(ev, "input", input)
			if url := extractURL(input); url != "" {
				ev.Set("network.url", b.text(url))
				ev.Set("network.direction", "egress")
			}
		}
	} else {
		switch lower {
		case "bash", "shell":
			ev["event.type"] = "command"
			if input != nil {
				ev.Set("command.text", b.text(commandFromValue(firstValue(input, "command", "cmd", "script"))))
				ev.Set("command.cwd", b.text(firstString(input, "workdir", "cwd")))
			}
		case "read":
			ev["event.type"] = "file_read"
			if input != nil {
				ev.Set("file.path", b.text(firstString(input, "filePath", "file_path", "path")))
			}
		case "write", "edit", "patch", "multiedit":
			ev["event.type"] = "file_write"
			ev.Set("file.operation", lower)
			if input != nil {
				ev.Set("file.path", b.text(firstString(input, "filePath", "file_path", "path")))
			}
		case "webfetch", "fetch", "web_fetch":
			ev["event.type"] = "network"
			ev.Set("network.kind", "web_fetch")
			ev.Set("network.direction", "egress")
			if input != nil {
				ev.Set("network.url", b.text(firstString(input, "url", "uri")))
			}
		case "websearch", "web_search":
			ev["event.type"] = "network"
			ev.Set("network.kind", "web_search")
			ev.Set("network.direction", "egress")
			if input != nil {
				ev.Set("network.query", b.text(firstString(input, "query")))
			}
		case "task":
			ev["event.type"] = "subagent"
		default:
			if input != nil {
				b.setAttr(ev, "input", input)
			}
		}
	}
	b.add(ev)

	// Emit tool output as a separate tool_result event so indirect prompt
	// injection and result-based detections can inspect it.
	if output := contentText(state["output"]); strings.TrimSpace(output) != "" {
		res := b.event("tool_result", t, sessionID, lineNo)
		res.Set("tool.name", b.text(tool))
		res.Set("tool.call_id", callID)
		res.Set("content.text", b.text(output))
		if errText := firstString(state, "error"); errText != "" {
			res.Set("content.text", b.text(errText))
			res.Set("tool.error", true)
		}
		b.add(res)
	} else if errText := firstString(state, "error"); errText != "" {
		res := b.event("tool_result", t, sessionID, lineNo)
		res.Set("tool.name", b.text(tool))
		res.Set("tool.call_id", callID)
		res.Set("content.text", b.text(errText))
		res.Set("tool.error", true)
		b.add(res)
	}
}
