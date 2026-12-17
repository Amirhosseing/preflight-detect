package normalize

import (
	"bytes"
	"strings"

	"github.com/Amirhosseing/preflight-detect/internal/schema"
)

func normalizeGeneric(data []byte, path string, opt Options) Document {
	b := newBuilder(FormatGeneric, path, opt)
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return b.finish()
	}
	if v, ok := decodeJSONValue(trimmed); ok {
		switch x := v.(type) {
		case []any:
			for i, item := range x {
				if m := asMap(item); m != nil {
					b.lines++
					b.add(normalizeGenericMap(b, m, "", i+1))
				} else {
					b.skipped++
				}
			}
			return b.finish()
		case map[string]any:
			if evs, ok := x["events"].([]any); ok {
				sid := firstString(x, "session_id", "sessionID", "session")
				for i, item := range evs {
					if m := asMap(item); m != nil {
						b.lines++
						b.add(normalizeGenericMap(b, m, sid, i+1))
					} else {
						b.skipped++
					}
				}
				return b.finish()
			}
			b.lines++
			b.add(normalizeGenericMap(b, x, "", 1))
			return b.finish()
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
		b.add(normalizeGenericMap(b, m, "", i+1))
	}
	return b.finish()
}

func normalizeGenericMap(b *builder, raw map[string]any, sessionDefault string, lineNo int) schema.Event {
	// Flatten nested objects such as {"network":{"url":...}} into dotted keys.
	flat := map[string]any{}
	flattenInto(flat, "", raw)

	// Also accept canonical nested "event" objects.
	if ev, ok := raw["event"].(map[string]any); ok {
		for k, v := range ev {
			if _, exists := flat["event."+k]; !exists {
				flat["event."+k] = v
			}
		}
	}

	evType := firstString(flat, "event.type", "event_type", "type", "kind")
	evType = canonicalEventType(evType, flat)
	if evType == "" {
		evType = "event"
	}
	ts := timestampFromMap(flat)
	sessionID := firstString(flat, "event.session_id", "session_id", "sessionId", "session")
	if sessionID == "" {
		sessionID = sessionDefault
	}

	ev := b.event(evType, ts, sessionID, lineNo)
	if agent := firstString(flat, "agent.name", "agent.harness", "agent", "harness"); agent != "" {
		ev["agent.name"] = b.text(agent)
	}
	if model := firstString(flat, "model.name", "model", "model_id"); model != "" {
		ev.Set("model.name", b.text(model))
	}

	setIf := func(key string, aliases ...string) {
		if v := firstString(flat, aliases...); v != "" {
			ev.Set(key, b.text(v))
		}
	}
	setIf("command.text", "command.text", "command_text", "command", "cmd", "script")
	setIf("command.cwd", "command.cwd", "cwd", "workdir")
	setIf("file.path", "file.path", "file_path", "path", "file", "filename")
	setIf("file.operation", "file.operation", "operation")
	setIf("file.pattern", "file.pattern", "pattern", "glob")
	setIf("network.url", "network.url", "url", "uri", "endpoint")
	setIf("network.domain", "network.domain", "domain", "host", "hostname")
	setIf("network.ip", "network.ip", "ip", "dest_ip", "destination_ip")
	setIf("network.direction", "network.direction", "direction")
	setIf("network.kind", "network.kind", "network_kind")
	setIf("network.query", "network.query", "query", "search_query")
	setIf("mcp.server", "mcp.server", "mcp_server", "server")
	setIf("mcp.tool", "mcp.tool", "mcp_tool")
	setIf("mcp.transport", "mcp.transport", "transport")
	setIf("tool.name", "tool.name", "tool_name", "tool")
	setIf("tool.call_id", "tool.call_id", "tool_call_id", "call_id", "callId")
	setIf("prompt.text", "prompt.text", "prompt", "prompt_text")
	setIf("content.text", "content.text", "content_text")
	setIf("package.name", "package.name", "package", "package_name")
	setIf("package.manager", "package.manager", "package_manager", "manager")
	setIf("package.source", "package.source", "package_source", "registry")

	if port, ok := asInt64(firstValue(flat, "network.port", "port")); ok {
		ev.Set("network.port", port)
	}
	if ip := ev.String("network.ip"); ip == "" {
		if ip := firstString(flat, "client_ip", "remote_ip"); ip != "" {
			ev.Set("network.ip", b.text(ip))
		}
	}

	// Text fallbacks whose source depends on the event type.
	switch evType {
	case "network":
		if ev.String("network.direction") == "" {
			ev.Set("network.direction", "egress")
		}
		if ev.String("network.url") == "" {
			if u := firstString(flat, "network.uri", "link"); u != "" {
				ev.Set("network.url", b.text(u))
			}
		}
	case "prompt":
		if ev.String("prompt.text") == "" {
			if text := contentText(firstValue(flat, "text", "message", "content", "input")); text != "" {
				ev.Set("prompt.text", b.text(text))
				ev.Set("prompt.length", len(text))
			}
		}
	case "model_output":
		if ev.String("content.text") == "" {
			if text := contentText(firstValue(flat, "text", "message", "output")); text != "" {
				ev.Set("content.text", b.text(text))
			}
		}
	case "tool_result":
		if ev.String("content.text") == "" {
			if text := contentText(firstValue(flat, "output", "result", "text", "message")); text != "" {
				ev.Set("content.text", b.text(text))
			}
		}
	}
	if evType == "tool_call" || evType == "mcp_call" {
		if rawInput := firstValue(flat, "input", "arguments", "args", "attributes.input"); rawInput != nil {
			b.setAttr(ev, "input", rawInput)
		}
		if evType == "mcp_call" && ev.String("network.url") != "" {
			ev.Set("network.direction", "egress")
		}
	}
	return ev
}

func canonicalEventType(t string, flat map[string]any) string {
	t = strings.ToLower(strings.TrimSpace(t))
	switch t {
	case "", "event":
		if firstString(flat, "command.text", "command", "cmd") != "" {
			return "command"
		}
		if firstString(flat, "file.path", "file_path", "path") != "" {
			return "file_read"
		}
		if firstString(flat, "url", "uri") != "" {
			return "network"
		}
		return t
	case "shell", "bash", "exec", "execute", "cmd", "command_execution":
		return "command"
	case "read", "file_read", "fileread":
		return "file_read"
	case "write", "edit", "patch", "file_write", "filewrite":
		return "file_write"
	case "delete", "file_delete", "filedelete":
		return "file_delete"
	case "fetch", "http", "egress", "web_fetch", "web_search", "request":
		return "network"
	case "mcp", "mcp_call", "mcpcall":
		return "mcp_call"
	case "tool", "function_call", "functioncall":
		if firstString(flat, "mcp.server", "mcp_server", "mcp.tool", "mcp_tool") != "" {
			return "mcp_call"
		}
		return "tool_call"
	case "tool_result", "tool_output", "result", "function_call_output":
		return "tool_result"
	case "user", "user_message", "usermessage", "prompt":
		return "prompt"
	case "assistant", "agent_message", "agentmessage", "model_output", "message":
		return "model_output"
	case "install", "package_install", "packageinstall":
		return "package_install"
	case "session_start", "sessionstart":
		return "session_start"
	case "error":
		return "error"
	default:
		return t
	}
}

func flattenInto(dst map[string]any, prefix string, v any) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			key := k
			if prefix != "" {
				key = prefix + "." + k
			}
			if _, exists := dst[key]; !exists {
				dst[key] = val
			}
			flattenInto(dst, key, val)
		}
	case []any:
		// Keep arrays of scalars as-is; they can be matched with in/contains_any.
		for _, item := range x {
			if _, isMap := item.(map[string]any); isMap {
				return
			}
		}
	}
}
