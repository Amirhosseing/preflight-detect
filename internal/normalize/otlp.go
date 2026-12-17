package normalize

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/Amirhosseing/preflight-detect/internal/schema"
)

// normalizeOTLP ingests OTLP JSON trace and log exports (OpenTelemetry
// resourceSpans/resourceLogs). GenAI semantic-convention spans are mapped to
// canonical prompt, model_output, command, file, network, mcp_call and
// tool_call events so existing detections can replay collected telemetry.
func normalizeOTLP(data []byte, path string, opt Options) Document {
	b := newBuilder(FormatOTLP, path, opt)
	v, ok := decodeJSONValue(bytes.TrimSpace(data))
	if !ok {
		b.warn("otlp: input is not valid JSON")
		return b.finish()
	}
	root, ok := v.(map[string]any)
	if !ok {
		b.warn("otlp: root is not an object")
		return b.finish()
	}
	resourceSpans := asSlice(root["resourceSpans"])
	resourceLogs := asSlice(root["resourceLogs"])
	if len(resourceSpans) == 0 && len(resourceLogs) == 0 {
		b.warn("otlp: no resourceSpans or resourceLogs found")
		return b.finish()
	}
	for _, rs := range resourceSpans {
		rm := asMap(rs)
		if rm == nil {
			continue
		}
		resAttrs := map[string]any{}
		if res := asMap(rm["resource"]); res != nil {
			resAttrs = otlpAttributes(res["attributes"])
		}
		for _, ss := range asSlice(rm["scopeSpans"]) {
			sm := asMap(ss)
			if sm == nil {
				continue
			}
			for _, sp := range asSlice(sm["spans"]) {
				span := asMap(sp)
				if span == nil {
					continue
				}
				b.lines++
				for _, ev := range otlpSpanEvents(b, span, resAttrs, b.lines) {
					b.add(ev)
				}
			}
		}
	}
	for _, rl := range resourceLogs {
		rm := asMap(rl)
		if rm == nil {
			continue
		}
		resAttrs := map[string]any{}
		if res := asMap(rm["resource"]); res != nil {
			resAttrs = otlpAttributes(res["attributes"])
		}
		for _, sl := range asSlice(rm["scopeLogs"]) {
			sm := asMap(sl)
			if sm == nil {
				continue
			}
			for _, lr := range asSlice(sm["logRecords"]) {
				rec := asMap(lr)
				if rec == nil {
					continue
				}
				b.lines++
				if ev := otlpLogEvent(b, rec, resAttrs, b.lines); ev != nil {
					b.add(ev)
				} else {
					b.skipped++
				}
			}
		}
	}
	return b.finish()
}

func otlpAttributes(v any) map[string]any {
	out := map[string]any{}
	for _, item := range asSlice(v) {
		kv := asMap(item)
		if kv == nil {
			continue
		}
		key := asString(kv["key"])
		if key == "" {
			continue
		}
		out[key] = otlpAny(kv["value"])
	}
	return out
}

func otlpAny(v any) any {
	if v == nil {
		return nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return v
	}
	if x, ok := m["stringValue"]; ok {
		return asString(x)
	}
	if x, ok := m["boolValue"]; ok {
		return asBool(x)
	}
	if x, ok := m["intValue"]; ok {
		if n, ok := asInt64(x); ok {
			return n
		}
		if n, err := strconv.ParseInt(strings.TrimSpace(asString(x)), 10, 64); err == nil {
			return n
		}
	}
	if x, ok := m["doubleValue"]; ok {
		if f, ok := x.(float64); ok {
			return f
		}
		if f, err := strconv.ParseFloat(strings.TrimSpace(asString(x)), 64); err == nil {
			return f
		}
	}
	if av := asMap(m["arrayValue"]); av != nil {
		vals := asSlice(av["values"])
		out := make([]any, 0, len(vals))
		for _, item := range vals {
			out = append(out, otlpAny(item))
		}
		return out
	}
	if kv := asMap(m["kvlistValue"]); kv != nil {
		out := map[string]any{}
		for _, item := range asSlice(kv["values"]) {
			im := asMap(item)
			if im == nil {
				continue
			}
			if k := asString(im["key"]); k != "" {
				out[k] = otlpAny(im["value"])
			}
		}
		return out
	}
	if x, ok := m["bytesValue"]; ok {
		return x
	}
	return nil
}

func otlpTime(v any) time.Time {
	if v == nil {
		return time.Time{}
	}
	if s := strings.TrimSpace(asString(v)); s != "" {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return time.Unix(0, n).UTC()
		}
	}
	if n, ok := asInt64(v); ok {
		return time.Unix(0, n).UTC()
	}
	return time.Time{}
}

func otlpJSONObject(v any) map[string]any {
	if v == nil {
		return nil
	}
	if m, ok := v.(map[string]any); ok {
		return m
	}
	if s, ok := v.(string); ok {
		if m, ok := decodeJSONMap([]byte(strings.TrimSpace(s))); ok {
			return m
		}
	}
	return nil
}

func attrText(v any) string {
	if s := contentText(v); s != "" {
		return s
	}
	return jsonString(v)
}

func otlpContainsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func otlpSpanEvents(b *builder, span map[string]any, resAttrs map[string]any, lineNo int) []schema.Event {
	attrs := otlpAttributes(span["attributes"])
	traceID := firstString(span, "traceId", "trace_id")
	spanID := firstString(span, "spanId", "span_id")
	ts := otlpTime(span["startTimeUnixNano"])
	if ts.IsZero() {
		ts = otlpTime(span["endTimeUnixNano"])
	}
	sessionID := firstString(attrs, "gen_ai.conversation.id", "session.id", "session_id", "conversation.id")
	if sessionID == "" {
		sessionID = traceID
	}
	agentName := firstString(attrs, "gen_ai.system", "service.name")
	if agentName == "" {
		agentName = firstString(resAttrs, "service.name")
	}
	model := firstString(attrs, "gen_ai.request.model", "gen_ai.response.model", "gen_ai.model", "model", "model.name")
	op := strings.ToLower(strings.TrimSpace(firstString(attrs, "gen_ai.operation.name", "operation.name")))
	spanName := firstString(span, "name", "displayName")
	spanLower := strings.ToLower(spanName)

	toolName := firstString(attrs, "gen_ai.tool.name", "tool.name", "mcp.tool.name")
	mcpServer := firstString(attrs, "mcp.server.name", "mcp.server")
	mcpTool := firstString(attrs, "mcp.tool.name", "mcp.tool")
	if strings.HasPrefix(toolName, "mcp__") {
		parts := strings.SplitN(strings.TrimPrefix(toolName, "mcp__"), "__", 2)
		if len(parts) == 2 {
			if mcpServer == "" {
				mcpServer = parts[0]
			}
			if mcpTool == "" {
				mcpTool = parts[1]
			}
		}
	}

	var argsRaw any
	for _, key := range []string{"gen_ai.tool.call.arguments", "gen_ai.tool.arguments", "tool.arguments", "input.value", "gen_ai.tool.input"} {
		if v, ok := attrs[key]; ok && v != nil {
			argsRaw = v
			break
		}
	}
	argsMap := otlpJSONObject(argsRaw)

	statusErr := false
	if st := asMap(span["status"]); st != nil {
		code := strings.ToUpper(strings.TrimSpace(asString(st["code"])))
		if code == "2" || code == "ERROR" || asString(st["message"]) != "" {
			statusErr = true
		}
	}

	makeEvent := func(eventType string) schema.Event {
		ev := b.event(eventType, ts, sessionID, lineNo)
		if agentName != "" {
			ev["agent.name"] = b.text(agentName)
		}
		if model != "" {
			ev.Set("model.name", b.text(model))
		}
		if traceID != "" {
			ev.Set("otlp.trace_id", b.text(traceID))
		}
		if spanID != "" {
			ev.Set("otlp.span_id", b.text(spanID))
		}
		return ev
	}
	applyToolMeta := func(ev schema.Event) {
		if toolName != "" {
			ev.Set("tool.name", b.text(toolName))
		}
		if mcpTool != "" {
			ev.Set("mcp.tool", b.text(mcpTool))
		}
		if mcpServer != "" {
			ev.Set("mcp.server", b.text(mcpServer))
		}
		callID := firstString(attrs, "gen_ai.tool.call.id", "tool.call_id", "tool_call_id")
		if callID == "" {
			callID = spanID
		}
		if callID != "" {
			ev.Set("tool.call_id", b.text(callID))
		}
		if argsRaw != nil {
			b.setAttr(ev, "input", argsRaw)
		}
	}

	var out []schema.Event
	isInference := op == "chat" || op == "text_completion" || op == "generate_content" || op == "embeddings" ||
		otlpContainsAny(spanLower, "chat", "completion", "generate_content", "llm")
	isTool := toolName != "" || op == "execute_tool" || op == "tool" || otlpContainsAny(spanLower, "execute_tool", "tool_call")

	switch {
	case isTool:
		nameLower := strings.ToLower(toolName)
		if nameLower == "" {
			nameLower = spanLower
		}
		cmdVal := firstValue(argsMap, "command", "cmd", "script")
		if cmdVal == nil {
			cmdVal = firstValue(attrs, "command", "command.text")
		}
		pathVal := firstString(argsMap, "path", "file_path", "filePath", "target_file", "file")
		if pathVal == "" {
			pathVal = firstString(attrs, "file.path", "code.filepath")
		}
		urlVal := firstString(argsMap, "url", "uri", "endpoint", "href")
		if urlVal == "" {
			urlVal = firstString(attrs, "url.full", "url", "http.url")
		}
		switch {
		case cmdVal != nil || otlpContainsAny(nameLower, "shell", "terminal", "command", "bash", "run_", "powershell", "pwsh"):
			ev := makeEvent("command")
			cmd := commandFromValue(cmdVal)
			if cmd == "" && otlpContainsAny(nameLower, "shell", "terminal", "exec") {
				cmd = attrText(argsRaw)
			}
			if cmd != "" {
				ev.Set("command.text", b.text(cmd))
			}
			if cwd := firstString(argsMap, "cwd", "workdir", "working_directory"); cwd != "" {
				ev.Set("command.cwd", b.text(cwd))
			}
			applyToolMeta(ev)
			out = append(out, ev)
		case mcpTool != "" || mcpServer != "":
			ev := makeEvent("mcp_call")
			if urlVal != "" {
				ev.Set("network.url", b.text(urlVal))
				ev.Set("network.direction", "egress")
			}
			applyToolMeta(ev)
			out = append(out, ev)
		case urlVal != "" || otlpContainsAny(nameLower, "fetch", "http", "web", "browser", "request", "search"):
			ev := makeEvent("network")
			if urlVal != "" {
				ev.Set("network.url", b.text(urlVal))
			}
			ev.Set("network.direction", "egress")
			q := firstString(argsMap, "query", "q", "search", "search_query")
			if q == "" {
				q = firstString(attrs, "network.query")
			}
			if q != "" {
				ev.Set("network.query", b.text(q))
			}
			applyToolMeta(ev)
			out = append(out, ev)
		case pathVal != "" || otlpContainsAny(nameLower, "read_file", "write_file", "edit_file", "create_file", "delete_file", "patch", "file"):
			evType := "file_read"
			if otlpContainsAny(nameLower, "write", "edit", "create", "patch", "replace") {
				evType = "file_write"
			} else if otlpContainsAny(nameLower, "delete", "remove") {
				evType = "file_delete"
			}
			ev := makeEvent(evType)
			if pathVal != "" {
				ev.Set("file.path", b.text(pathVal))
			}
			if argsRaw != nil {
				b.setAttr(ev, "input", argsRaw)
			}
			applyToolMeta(ev)
			out = append(out, ev)
		default:
			ev := makeEvent("tool_call")
			applyToolMeta(ev)
			out = append(out, ev)
		}
		if statusErr && len(out) > 0 {
			out[len(out)-1].Set("error", true)
		}

	case isInference:
		promptRaw := firstValue(attrs, "gen_ai.content.prompt", "gen_ai.prompt", "gen_ai.request.prompt", "gen_ai.input.messages", "input.value", "prompt")
		completionRaw := firstValue(attrs, "gen_ai.content.completion", "gen_ai.completion", "gen_ai.response.completion", "gen_ai.output.messages", "output.value", "completion")
		if pt := attrText(promptRaw); pt != "" {
			ev := makeEvent("prompt")
			ev.Set("prompt.text", b.text(pt))
			ev.Set("prompt.length", len(pt))
			out = append(out, ev)
		}
		ev := makeEvent("model_output")
		if ct := attrText(completionRaw); ct != "" {
			ev.Set("content.text", b.text(ct))
		}
		if statusErr {
			ev.Set("error", true)
		}
		out = append(out, ev)

	default:
		evType := canonicalEventType(firstString(attrs, "event.type", "event_type"), attrs)
		if evType == "" {
			evType = "event"
		}
		ev := makeEvent(evType)
		if cmd := firstString(attrs, "command.text", "command"); cmd != "" {
			ev.Set("command.text", b.text(cmd))
		}
		if path := firstString(attrs, "file.path"); path != "" {
			ev.Set("file.path", b.text(path))
		}
		if u := firstString(attrs, "url.full", "http.url", "url", "server.address"); u != "" {
			ev.Set("network.url", b.text(u))
		}
		if toolName != "" {
			applyToolMeta(ev)
		}
		if statusErr {
			ev.Set("error", true)
		}
		out = append(out, ev)
	}

	// Recognized span events: prompt/completion content or exceptions.
	for _, rawEv := range asSlice(span["events"]) {
		em := asMap(rawEv)
		if em == nil {
			continue
		}
		ename := strings.ToLower(firstString(em, "name"))
		eatts := otlpAttributes(em["attributes"])
		ets := otlpTime(em["timeUnixNano"])
		if ets.IsZero() {
			ets = ts
		}
		emit := func(evType, text string) {
			if text == "" {
				return
			}
			ev := b.event(evType, ets, sessionID, lineNo)
			if agentName != "" {
				ev["agent.name"] = b.text(agentName)
			}
			if model != "" {
				ev.Set("model.name", b.text(model))
			}
			switch evType {
			case "prompt":
				ev.Set("prompt.text", b.text(text))
				ev.Set("prompt.length", len(text))
			case "model_output", "error":
				ev.Set("content.text", b.text(text))
				if evType == "error" {
					ev.Set("error", true)
				}
			}
			out = append(out, ev)
		}
		switch {
		case strings.Contains(ename, "prompt"):
			text := attrText(firstValue(eatts, "gen_ai.content.prompt", "gen_ai.prompt", "content", "message", "body"))
			if text == "" {
				text = attrText(em["body"])
			}
			emit("prompt", text)
		case otlpContainsAny(ename, "completion", "response", "choice"):
			text := attrText(firstValue(eatts, "gen_ai.content.completion", "gen_ai.completion", "content", "message", "body"))
			if text == "" {
				text = attrText(em["body"])
			}
			emit("model_output", text)
		case ename == "exception" || strings.Contains(ename, "error"):
			msg := attrText(firstValue(eatts, "exception.message", "exception.type", "message"))
			if msg == "" {
				msg = attrText(em["body"])
			}
			emit("error", msg)
		}
	}
	return out
}

func otlpLogEvent(b *builder, rec map[string]any, resAttrs map[string]any, lineNo int) schema.Event {
	attrs := otlpAttributes(rec["attributes"])
	raw := map[string]any{}
	for k, v := range attrs {
		raw[k] = v
	}
	if _, exists := raw["agent"]; !exists {
		if svc := firstString(resAttrs, "service.name"); svc != "" {
			raw["agent"] = svc
		}
	}
	if _, exists := raw["type"]; !exists {
		for _, key := range []string{"event.type", "event.name", "gen_ai.operation.name"} {
			if v := asString(attrs[key]); v != "" {
				raw["type"] = v
				break
			}
		}
	}
	if ts := otlpTime(firstValue(rec, "timeUnixNano", "observedTimeUnixNano")); !ts.IsZero() {
		raw["timestamp"] = ts.UTC().Format(time.RFC3339Nano)
	}
	if sid := firstString(attrs, "gen_ai.conversation.id", "session.id", "session_id"); sid != "" {
		raw["session_id"] = sid
	}
	if body := otlpAny(rec["body"]); body != nil {
		if s := attrText(body); s != "" {
			raw["body"] = s
			if _, exists := raw["type"]; !exists {
				raw["type"] = "event"
				raw["content.text"] = s
			}
		}
	}
	if _, ok := raw["type"]; !ok && asString(attrs["body"]) != "" {
		raw["type"] = "event"
		raw["content.text"] = asString(attrs["body"])
	}
	if _, ok := raw["type"]; !ok {
		if raw["command.text"] != nil || raw["command"] != nil {
			raw["type"] = "command"
		} else if raw["file.path"] != nil {
			raw["type"] = "file_read"
		} else if raw["url"] != nil || raw["network.url"] != nil {
			raw["type"] = "network"
		} else if raw["mcp.tool"] != nil || raw["mcp_server"] != nil {
			raw["type"] = "mcp_call"
		}
	}
	ev := normalizeGenericMap(b, raw, "", lineNo)
	agentName := firstString(attrs, "gen_ai.system", "agent.name")
	if agentName == "" {
		agentName = firstString(resAttrs, "service.name")
	}
	if agentName != "" {
		ev["agent.name"] = b.text(agentName)
	}
	if _, ok := ev["event.type"]; !ok || ev.String("event.type") == "" {
		ev.Set("event.type", "event")
	}
	// OTLP flat attributes may carry dotted keys that normalizeGenericMap
	// already copied; ensure a JSON-serializable event is always returned.
	if _, err := json.Marshal(ev); err != nil {
		b.warn("otlp: log record %d could not be serialized: %v", lineNo, err)
		return nil
	}
	return ev
}
