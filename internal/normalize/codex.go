package normalize

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/Amirhosseing/preflight-detect/internal/schema"
)

var patchFileRe = regexp.MustCompile(`(?m)^\*\*\* (Add|Update|Delete) File: (.+)$`)

// normalizeCodex handles Codex CLI rollout JSONL files. Codex has changed its
// rollout format over time, so this parser accepts both "response_item" and
// "event_msg" shapes.
func normalizeCodex(data []byte, path string, opt Options) Document {
	b := newBuilder(FormatCodex, path, opt)
	sessionID := ""
	cwd := ""
	pending := map[string]string{}

	for idx, raw := range bytes.Split(data, []byte("\n")) {
		line := bytes.TrimSpace(raw)
		if len(line) == 0 {
			continue
		}
		b.lines++
		lineNo := idx + 1
		m, ok := decodeJSONMap(line)
		if !ok {
			b.skipped++
			b.warn("line %d: not a JSON object", lineNo)
			continue
		}
		ts := timestampFromMap(m)
		typ := asString(m["type"])
		payload := asMap(m["payload"])
		if payload == nil {
			payload = map[string]any{}
		}

		switch typ {
		case "session_meta":
			if id := firstString(payload, "id", "session_id", "sessionId"); id != "" {
				sessionID = id
			}
			if c := firstString(payload, "cwd", "workdir"); c != "" {
				cwd = c
			}
			ev := b.event("session_start", ts, sessionID, lineNo)
			ev.Set("agent.version", b.text(firstString(payload, "cli_version", "version")))
			ev.Set("command.cwd", b.text(cwd))
			b.add(ev)
		case "response_item":
			handleCodexResponseItem(b, ts, sessionID, lineNo, cwd, payload, pending)
		case "event_msg":
			handleCodexEventMsg(b, ts, sessionID, lineNo, payload)
		case "turn_context":
			if c := firstString(payload, "cwd"); c != "" {
				cwd = c
			}
		case "compacted":
			ev := b.event("session_event", ts, sessionID, lineNo)
			ev.Set("event.action", "compacted")
			b.add(ev)
		}
	}
	return b.finish()
}

func handleCodexResponseItem(b *builder, ts any, sessionID string, lineNo int, cwd string, payload map[string]any, pending map[string]string) {
	t, _ := schema.ParseTimestamp(ts)
	ptype := asString(payload["type"])
	switch ptype {
	case "message":
		role := asString(payload["role"])
		text := contentText(payload["content"])
		if strings.TrimSpace(text) == "" {
			return
		}
		if role == "user" {
			ev := b.event("prompt", t, sessionID, lineNo)
			ev.Set("prompt.text", b.text(text))
			ev.Set("prompt.length", len(text))
			b.add(ev)
		} else if role == "assistant" {
			ev := b.event("model_output", t, sessionID, lineNo)
			ev.Set("content.text", b.text(text))
			b.add(ev)
		}
	case "function_call", "custom_tool_call", "local_shell_call":
		emitCodexToolUse(b, t, sessionID, lineNo, cwd, payload, pending)
	case "function_call_output", "custom_tool_call_output":
		callID := firstString(payload, "call_id", "callId")
		text := contentText(payload["output"])
		if text == "" {
			text = asString(payload["output"])
		}
		ev := b.event("tool_result", t, sessionID, lineNo)
		ev.Set("tool.name", b.text(pending[callID]))
		ev.Set("tool.call_id", callID)
		ev.Set("content.text", b.text(text))
		b.add(ev)
	case "web_search_call":
		action := asMap(payload["action"])
		query := ""
		if action != nil {
			query = firstString(action, "query", "url")
		}
		if query == "" {
			query = firstString(payload, "query", "url")
		}
		ev := b.event("network", t, sessionID, lineNo)
		ev.Set("network.kind", "web_search")
		ev.Set("network.direction", "egress")
		ev.Set("network.query", b.text(query))
		b.add(ev)
	}
}

func emitCodexToolUse(b *builder, ts any, sessionID string, lineNo int, cwd string, payload map[string]any, pending map[string]string) {
	t, _ := schema.ParseTimestamp(ts)
	callID := firstString(payload, "call_id", "callId", "id")
	name := firstString(payload, "name", "tool")
	if name == "" {
		name = "local_shell"
	}
	if callID != "" {
		pending[callID] = name
	}
	var argsMap map[string]any
	var argRaw any
	if v, ok := payload["arguments"]; ok {
		argRaw = v
		argsMap = extractArgMap(v)
	}
	if v, ok := payload["input"]; ok && argRaw == nil {
		argRaw = v
		argsMap = extractArgMap(v)
	}
	if argsMap == nil {
		argsMap = asMap(payload["action"])
	}
	lower := strings.ToLower(name)

	ev := b.event("tool_call", t, sessionID, lineNo)
	ev.Set("tool.name", b.text(name))
	ev.Set("tool.call_id", callID)

	// MCP tools: mcp__server__tool or mcp.server.tool.
	if strings.HasPrefix(lower, "mcp__") || strings.HasPrefix(lower, "mcp.") {
		rest := strings.TrimPrefix(strings.TrimPrefix(name, "mcp__"), "mcp.")
		server, tool := rest, ""
		sep := "__"
		if !strings.Contains(rest, "__") {
			sep = "."
		}
		if parts := strings.SplitN(rest, sep, 2); len(parts) == 2 {
			server, tool = parts[0], parts[1]
		}
		ev["event.type"] = "mcp_call"
		ev.Set("mcp.server", b.text(server))
		ev.Set("mcp.tool", b.text(tool))
		if argsMap != nil {
			b.setAttr(ev, "input", argsMap)
			if url := extractURL(argsMap); url != "" {
				ev.Set("network.url", b.text(url))
				ev.Set("network.direction", "egress")
			}
		} else if s := asString(argRaw); s != "" {
			b.setAttr(ev, "input", s)
		}
		b.add(ev)
		return
	}

	switch lower {
	case "shell", "container.exec", "exec_command", "local_shell", "local_shell_call", "bash", "run_shell_command":
		ev["event.type"] = "command"
		var cmd string
		if argsMap != nil {
			cmd = commandFromValue(firstValue(argsMap, "command", "cmd", "script", "code"))
			if cwd == "" {
				cwd = firstString(argsMap, "workdir", "cwd")
			}
		}
		if cmd == "" {
			cmd = commandFromValue(argRaw)
		}
		ev.Set("command.text", b.text(cmd))
		ev.Set("command.cwd", b.text(cwd))
	case "apply_patch":
		patch := asString(argRaw)
		if patch == "" && argsMap != nil {
			patch = firstString(argsMap, "patch", "input", "content")
		}
		matches := patchFileRe.FindAllStringSubmatch(patch, -1)
		if len(matches) == 0 {
			ev["event.type"] = "file_write"
			ev.Set("file.operation", "patch")
			b.setAttr(ev, "input", argRaw)
			b.add(ev)
			return
		}
		for _, match := range matches {
			op := strings.ToLower(match[1])
			if op == "add" {
				op = "write"
			}
			fileEv := b.event("file_write", t, sessionID, lineNo)
			fileEv.Set("file.operation", op)
			fileEv.Set("file.path", b.text(strings.TrimSpace(match[2])))
			fileEv.Set("tool.name", b.text(name))
			fileEv.Set("tool.call_id", callID)
			b.add(fileEv)
		}
		return
	case "web_search", "web.run", "browse", "webfetch", "web_fetch":
		ev["event.type"] = "network"
		ev.Set("network.kind", "web_search")
		ev.Set("network.direction", "egress")
		if argsMap != nil {
			ev.Set("network.query", b.text(firstString(argsMap, "query", "q", "search_query")))
			ev.Set("network.url", b.text(firstString(argsMap, "url", "uri")))
			b.setAttr(ev, "input", argsMap)
		} else {
			ev.Set("network.query", b.text(asString(argRaw)))
		}
	default:
		if argsMap != nil {
			b.setAttr(ev, "input", argsMap)
		} else if s := asString(argRaw); s != "" {
			b.setAttr(ev, "input", s)
		}
	}
	b.add(ev)
}

func handleCodexEventMsg(b *builder, ts any, sessionID string, lineNo int, payload map[string]any) {
	t, _ := schema.ParseTimestamp(ts)
	ptype := asString(payload["type"])
	switch ptype {
	case "user_message":
		text := firstString(payload, "message", "text")
		if text == "" {
			text = contentText(payload["message"])
		}
		if strings.TrimSpace(text) == "" {
			return
		}
		ev := b.event("prompt", t, sessionID, lineNo)
		ev.Set("prompt.text", b.text(text))
		ev.Set("prompt.length", len(text))
		b.add(ev)
	case "agent_message":
		text := firstString(payload, "message", "text")
		if text == "" {
			text = contentText(payload["message"])
		}
		if strings.TrimSpace(text) == "" {
			return
		}
		ev := b.event("model_output", t, sessionID, lineNo)
		ev.Set("content.text", b.text(text))
		b.add(ev)
	case "error":
		ev := b.event("error", t, sessionID, lineNo)
		ev.Set("content.text", b.text(firstString(payload, "message", "error")))
		b.add(ev)
	}
}
