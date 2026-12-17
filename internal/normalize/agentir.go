package normalize

import (
	"bytes"
	"strings"

	"github.com/Amirhosseing/preflight-detect/internal/schema"
)

// normalizeAgentIR ingests an AgentIR JSON report (schema agentir.report/v1)
// so a collected DFIR timeline can be replayed against Preflight Detect rules.
// Timeline events are already redacted by AgentIR; Preflight Detect applies its
// own redaction and clipping options as well.
func normalizeAgentIR(data []byte, path string, opt Options) Document {
	b := newBuilder(FormatAgentIR, path, opt)
	v, ok := decodeJSONValue(bytes.TrimSpace(data))
	if !ok {
		b.warn("agentir: input is not valid JSON")
		return b.finish()
	}
	m, ok := v.(map[string]any)
	if !ok {
		b.warn("agentir: report root is not an object")
		return b.finish()
	}
	if s := asString(m["schema"]); s != "" && s != "agentir.report/v1" {
		b.warn("agentir: unexpected report schema %q (continuing with timeline if present)", s)
	}
	timeline, ok := m["timeline"].([]any)
	if !ok {
		b.warn("agentir: report has no timeline array")
		return b.finish()
	}
	b.lines = len(timeline)
	for i, raw := range timeline {
		tm := asMap(raw)
		if tm == nil {
			b.skipped++
			continue
		}
		ev := agentirEvent(b, tm, i+1)
		if ev == nil {
			b.skipped++
			continue
		}
		b.add(ev)
	}
	return b.finish()
}

func agentirEvent(b *builder, tm map[string]any, lineNo int) schema.Event {
	rawType := strings.ToLower(strings.TrimSpace(asString(tm["type"])))
	evType := rawType
	if rawType == "file" || rawType == "file_operation" || rawType == "file_access" {
		op := strings.ToLower(asString(tm["file_operation"]))
		switch {
		case strings.Contains(op, "write"), strings.Contains(op, "edit"), strings.Contains(op, "create"):
			evType = "file_write"
		case strings.Contains(op, "delete"), strings.Contains(op, "remove"):
			evType = "file_delete"
		default:
			evType = "file_read"
		}
	}
	mcpServer := firstString(tm, "mcp_server", "server")
	mcpTool := firstString(tm, "mcp_tool")
	if rawType == "tool_call" && (mcpServer != "" || mcpTool != "") {
		evType = "mcp_call"
	}
	flat := map[string]any{}
	if evType == "mcp_call" {
		flat["mcp_server"] = mcpServer
		flat["mcp_tool"] = mcpTool
	}
	evType = canonicalEventType(evType, flat)
	if evType == "" {
		evType = "event"
	}
	ts := timestampFromMap(tm)
	sessionID := firstString(tm, "session_id", "sessionId", "session")
	ev := b.event(evType, ts, sessionID, lineNo)
	if agent := firstString(tm, "agent", "agent.name"); agent != "" {
		ev["agent.name"] = b.text(agent)
	}
	if model := firstString(tm, "model", "model.name"); model != "" {
		ev.Set("model.name", b.text(model))
	}
	if id := asString(tm["id"]); id != "" {
		ev.Set("agentir.event_id", id)
	}
	if src := asString(tm["source"]); src != "" {
		ev.Set("source.original_file", b.text(src))
	}
	if origLine, ok := asInt64(tm["line"]); ok && origLine > 0 {
		ev.Set("source.line", origLine)
	}

	if command := firstString(tm, "command"); command != "" {
		ev.Set("command.text", b.text(command))
	}
	if cwd := firstString(tm, "cwd", "command.cwd"); cwd != "" {
		ev.Set("command.cwd", b.text(cwd))
	}
	if file := firstString(tm, "file_path", "file.path", "path"); file != "" {
		ev.Set("file.path", b.text(file))
	}
	if op := firstString(tm, "file_operation", "file.operation"); op != "" {
		ev.Set("file.operation", b.text(op))
	}
	if u := firstString(tm, "url", "network.url"); u != "" {
		ev.Set("network.url", b.text(u))
	}
	if evType == "network" && ev.String("network.direction") == "" {
		ev.Set("network.direction", "egress")
	}
	if mcpTool != "" {
		ev.Set("mcp.tool", b.text(mcpTool))
	}
	if mcpServer != "" {
		ev.Set("mcp.server", b.text(mcpServer))
	}
	if tool := firstString(tm, "tool", "tool.name"); tool != "" && evType != "mcp_call" {
		ev.Set("tool.name", b.text(tool))
	}
	if id := asString(tm["id"]); id != "" && (evType == "tool_call" || evType == "mcp_call" || evType == "tool_result") {
		ev.Set("tool.call_id", b.text(id))
	}
	if rawArgs, ok := tm["arguments"]; ok {
		if s, ok := rawArgs.(string); ok {
			if s = strings.TrimSpace(s); s != "" {
				b.setAttr(ev, "input", s)
			}
		} else if rawArgs != nil {
			b.setAttr(ev, "input", rawArgs)
		}
	}
	prompt := firstString(tm, "prompt")
	content := firstString(tm, "content")
	switch evType {
	case "prompt":
		text := prompt
		if text == "" {
			text = content
		}
		if text != "" {
			ev.Set("prompt.text", b.text(text))
			ev.Set("prompt.length", len(text))
		}
	case "model_output", "tool_result":
		text := content
		if text == "" {
			text = prompt
		}
		if text != "" {
			ev.Set("content.text", b.text(text))
		}
	}
	if asBool(tm["error"]) {
		ev.Set("error", true)
	}
	return ev
}
