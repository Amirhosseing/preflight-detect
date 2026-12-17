package normalize

import (
	"bytes"
	"strings"

	"github.com/Amirhosseing/preflight-detect/internal/schema"
)

// normalizeClaude handles Claude Code project session JSONL
// (~/.claude/projects/<project>/<session>.jsonl).
func normalizeClaude(data []byte, path string, opt Options) Document {
	b := newBuilder(FormatClaude, path, opt)
	sessionID := ""
	cwd := ""
	model := ""
	pendingTools := map[string]string{}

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
		if s := asString(m["sessionId"]); s != "" {
			sessionID = s
		}
		if c := asString(m["cwd"]); c != "" {
			cwd = c
		}
		ts := timestampFromMap(m)
		typ := asString(m["type"])
		msg := asMap(m["message"])
		if msg == nil {
			msg = map[string]any{}
		}
		if mdl := asString(msg["model"]); mdl != "" {
			model = mdl
		}
		content := msg["content"]

		switch typ {
		case "user":
			handleClaudeUser(b, ts, sessionID, lineNo, content, pendingTools)
		case "assistant":
			handleClaudeAssistant(b, ts, sessionID, lineNo, cwd, model, content, pendingTools)
		default:
			// Some exporters emit only role/content without a type.
			if role := asString(msg["role"]); role == "user" {
				handleClaudeUser(b, ts, sessionID, lineNo, content, pendingTools)
			} else if role == "assistant" {
				handleClaudeAssistant(b, ts, sessionID, lineNo, cwd, model, content, pendingTools)
			}
		}
	}
	return b.finish()
}

func handleClaudeUser(b *builder, ts any, sessionID string, lineNo int, content any, pending map[string]string) {
	t, _ := schema.ParseTimestamp(ts)
	switch c := content.(type) {
	case string:
		if strings.TrimSpace(c) == "" {
			return
		}
		ev := b.event("prompt", t, sessionID, lineNo)
		ev.Set("prompt.text", b.text(c))
		ev.Set("prompt.length", len(c))
		b.add(ev)
	case []any:
		for _, item := range c {
			block := asMap(item)
			if block == nil {
				continue
			}
			switch asString(block["type"]) {
			case "text":
				text := asString(block["text"])
				if strings.TrimSpace(text) == "" {
					continue
				}
				ev := b.event("prompt", t, sessionID, lineNo)
				ev.Set("prompt.text", b.text(text))
				ev.Set("prompt.length", len(text))
				b.add(ev)
			case "tool_result":
				callID := asString(block["tool_use_id"])
				tool := pending[callID]
				text := contentText(block["content"])
				if text == "" {
					text = asString(block["content"])
				}
				ev := b.event("tool_result", t, sessionID, lineNo)
				ev.Set("tool.name", b.text(tool))
				ev.Set("tool.call_id", callID)
				ev.Set("content.text", b.text(text))
				if asBool(block["is_error"]) {
					ev.Set("tool.error", true)
				}
				b.add(ev)
			}
		}
	}
}

func handleClaudeAssistant(b *builder, ts any, sessionID string, lineNo int, cwd, model string, content any, pending map[string]string) {
	t, _ := schema.ParseTimestamp(ts)
	blocks := asSlice(content)
	if blocks == nil {
		return
	}
	for _, item := range blocks {
		block := asMap(item)
		if block == nil {
			continue
		}
		switch asString(block["type"]) {
		case "text":
			text := asString(block["text"])
			if strings.TrimSpace(text) == "" {
				continue
			}
			ev := b.event("model_output", t, sessionID, lineNo)
			ev.Set("content.text", b.text(text))
			ev.Set("model.name", b.text(model))
			b.add(ev)
		case "tool_use":
			emitClaudeToolUse(b, t, sessionID, lineNo, cwd, model, block, pending)
		}
	}
}

func emitClaudeToolUse(b *builder, ts any, sessionID string, lineNo int, cwd, model string, block map[string]any, pending map[string]string) {
	t, _ := schema.ParseTimestamp(ts)
	tool := asString(block["name"])
	if tool == "" {
		return
	}
	callID := asString(block["id"])
	if callID != "" {
		pending[callID] = tool
	}
	inputRaw := block["input"]
	input := asMap(inputRaw)
	ev := b.event("tool_call", t, sessionID, lineNo)
	ev.Set("tool.name", b.text(tool))
	ev.Set("tool.call_id", callID)
	ev.Set("model.name", b.text(model))
	if input == nil {
		if s := asString(inputRaw); s != "" {
			b.setAttr(ev, "input", s)
		}
	}

	if strings.HasPrefix(tool, "mcp__") {
		rest := strings.TrimPrefix(tool, "mcp__")
		server, mcpTool := rest, ""
		if parts := strings.SplitN(rest, "__", 2); len(parts) == 2 {
			server, mcpTool = parts[0], parts[1]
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
		b.add(ev)
		return
	}

	switch tool {
	case "Bash":
		ev["event.type"] = "command"
		if input != nil {
			cmd := commandFromValue(firstValue(input, "command", "cmd", "script"))
			ev.Set("command.text", b.text(cmd))
			if wd := firstString(input, "cwd", "workdir"); wd != "" {
				ev.Set("command.cwd", b.text(wd))
			} else if cwd != "" {
				ev.Set("command.cwd", b.text(cwd))
			}
			if timeout, ok := asInt64(input["timeout"]); ok {
				ev.Set("command.timeout_ms", timeout)
			}
		}
	case "Read", "NotebookRead", "View":
		ev["event.type"] = "file_read"
		if input != nil {
			ev.Set("file.path", b.text(firstString(input, "file_path", "path", "notebook_path")))
		}
	case "Write":
		ev["event.type"] = "file_write"
		ev.Set("file.operation", "write")
		if input != nil {
			ev.Set("file.path", b.text(firstString(input, "file_path", "path")))
		}
	case "Edit", "MultiEdit", "NotebookEdit":
		ev["event.type"] = "file_write"
		ev.Set("file.operation", "edit")
		if input != nil {
			ev.Set("file.path", b.text(firstString(input, "file_path", "path", "notebook_path")))
		}
	case "WebFetch":
		ev["event.type"] = "network"
		ev.Set("network.kind", "web_fetch")
		ev.Set("network.direction", "egress")
		if input != nil {
			ev.Set("network.url", b.text(firstString(input, "url", "uri")))
		}
	case "WebSearch":
		ev["event.type"] = "network"
		ev.Set("network.kind", "web_search")
		ev.Set("network.direction", "egress")
		if input != nil {
			ev.Set("network.query", b.text(firstString(input, "query")))
		}
	case "Glob", "Grep":
		ev["event.type"] = "file_search"
		if input != nil {
			ev.Set("file.pattern", b.text(firstString(input, "pattern", "glob")))
			ev.Set("file.path", b.text(firstString(input, "path")))
		}
	case "Task":
		ev["event.type"] = "subagent"
		if input != nil {
			ev.Set("tool.name", "Task")
			b.setAttr(ev, "input", input)
		}
	default:
		if input != nil {
			b.setAttr(ev, "input", input)
		}
	}
	b.add(ev)
}
