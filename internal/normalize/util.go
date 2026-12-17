package normalize

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Amirhosseing/preflight-detect/internal/schema"
)

func decodeJSONMap(line []byte) (map[string]any, bool) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] != '{' {
		return nil, false
	}
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		return nil, false
	}
	return m, true
}

func decodeJSONValue(data []byte) (any, bool) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, false
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	// A single JSON document must not have trailing JSON values. This keeps
	// JSONL inputs from being mistaken for one object when the first line parses.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, false
	}
	return v, true
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func asSlice(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

func asString(v any) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	default:
		return ""
	}
}

func asBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		b, _ := strconv.ParseBool(x)
		return b
	default:
		return false
	}
}

func asInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	case float64:
		return int64(x), true
	case int:
		return int64(x), true
	case int64:
		return x, true
	case string:
		n, err := strconv.ParseInt(x, 10, 64)
		return n, err == nil
	default:
		return 0, false
	}
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s := asString(m[k]); s != "" {
			return s
		}
	}
	return ""
}

func firstValue(m map[string]any, keys ...string) any {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return v
		}
	}
	return nil
}

func firstMap(m map[string]any, keys ...string) map[string]any {
	for _, k := range keys {
		if x := asMap(m[k]); x != nil {
			return x
		}
	}
	return nil
}

// contentText extracts text from common message content shapes:
// string, []blocks with text/content, or {text/content}.
func contentText(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		var parts []string
		for _, item := range x {
			switch b := item.(type) {
			case string:
				parts = append(parts, b)
			case map[string]any:
				if t := firstString(b, "text", "content", "input_text", "output_text"); t != "" {
					parts = append(parts, t)
				} else if b["type"] == "tool_result" || b["type"] == "function_call_output" {
					if t := contentText(b["content"]); t != "" {
						parts = append(parts, t)
					}
				}
			}
		}
		return strings.Join(parts, "\n")
	case map[string]any:
		if t := contentText(x["text"]); t != "" {
			return t
		}
		if t := contentText(x["content"]); t != "" {
			return t
		}
	}
	return ""
}

func jsonString(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

func timestampFromMap(m map[string]any) time.Time {
	for _, k := range []string{"timestamp", "time", "ts", "created_at", "createdAt", "date"} {
		if v, ok := m[k]; ok {
			if t, ok := schema.ParseTimestamp(v); ok {
				return t
			}
		}
	}
	return time.Time{}
}

func fallbackSession(path string) string {
	base := filepath.ToSlash(filepath.Base(path))
	if base == "" || base == "." {
		base = "input"
	}
	sum := sha1.Sum([]byte(filepath.ToSlash(path)))
	return "file:" + base + ":" + hex.EncodeToString(sum[:3])
}

func sessionOrFallback(id, path string) string {
	if strings.TrimSpace(id) != "" {
		return id
	}
	return fallbackSession(path)
}

// commandFromValue extracts a shell command from string, []argv or
// {command: ...} shapes. For ["bash","-lc","..."] it returns the inner script.
func commandFromValue(v any) string {
	switch x := v.(type) {
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return ""
		}
		// Some harnesses put a JSON object inside a string.
		if strings.HasPrefix(s, "{") {
			if m, ok := decodeJSONMap([]byte(s)); ok {
				if inner := firstValue(m, "command", "cmd", "script"); inner != nil {
					if c := commandFromValue(inner); c != "" {
						return c
					}
				}
			}
		}
		return s
	case []any:
		if len(x) == 0 {
			return ""
		}
		argv := make([]string, 0, len(x))
		for _, item := range x {
			argv = append(argv, asString(item))
		}
		if len(argv) >= 3 {
			base := filepath.Base(argv[0])
			if (base == "bash" || base == "sh" || base == "zsh" || base == "pwsh" || base == "powershell") && (argv[1] == "-lc" || argv[1] == "-c" || strings.EqualFold(argv[1], "-Command")) {
				return strings.Join(argv[2:], " ")
			}
		}
		if len(argv) == 1 {
			return argv[0]
		}
		return strings.Join(argv, " ")
	case map[string]any:
		if inner := firstValue(x, "command", "cmd", "script", "code"); inner != nil {
			return commandFromValue(inner)
		}
	}
	return ""
}

func extractArgMap(v any) map[string]any {
	switch x := v.(type) {
	case map[string]any:
		return x
	case string:
		if m, ok := decodeJSONMap([]byte(x)); ok {
			return m
		}
	}
	return nil
}

func extractURL(m map[string]any) string {
	if m == nil {
		return ""
	}
	if u := firstString(m, "url", "uri", "endpoint", "href"); u != "" {
		return u
	}
	return ""
}

func normalizeEventTimestamps(ev schema.Event) {
	ev.NormalizeTimestamps()
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func clipRunes(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…[truncated]"
}

func validUTF8Prefix(b []byte) string {
	// Trim invalid trailing bytes after a byte-based cut.
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b)
}
