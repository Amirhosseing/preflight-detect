// Package schema defines the canonical event model used by Preflight Detect.
package schema

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// EventSchema is the schema identifier written into normalized JSONL output.
const EventSchema = "preflight-detect.event/v1"

// Event is a flattened canonical event. Field names use dotted paths such as
// "event.type", "command.text" or "file.path" so that detections can address
// every value without a typed struct per harness.
type Event map[string]any

// NewEvent creates an event with the fields every normalized event must carry.
func NewEvent(eventType, agent string, ts time.Time) Event {
	e := Event{
		"schema":     EventSchema,
		"event.type": eventType,
		"agent.name": agent,
	}
	if !ts.IsZero() {
		e["event.timestamp"] = ts.UTC().Format(time.RFC3339Nano)
	}
	return e
}

// Set adds a non-nil, non-empty value and returns the event for chaining.
func (e Event) Set(key string, value any) Event {
	if value == nil {
		return e
	}
	if s, ok := value.(string); ok && s == "" {
		return e
	}
	e[key] = value
	return e
}

// Get returns the raw field value.
func (e Event) Get(key string) (any, bool) {
	v, ok := e[key]
	return v, ok
}

// String returns a field as a string, or "".
func (e Event) String(key string) string {
	v, ok := e[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case fmt.Stringer:
		return x.String()
	case []byte:
		return string(x)
	default:
		return fmt.Sprint(x)
	}
}

// Int64 returns a field as int64 when possible.
func (e Event) Int64(key string) (int64, bool) {
	v, ok := e[key]
	if !ok {
		return 0, false
	}
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int64:
		return x, true
	case float64:
		return int64(x), true
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n, err == nil
	default:
		return 0, false
	}
}

// Time parses event.timestamp. A zero time means the harness did not provide one.
func (e Event) Time() time.Time {
	t, _ := ParseTimestamp(e["event.timestamp"])
	return t
}

// SessionID returns the event session identifier. Events without one are placed
// in a shared, deterministic group only when a rule explicitly asks for it.
func (e Event) SessionID() string {
	if s := e.String("event.session_id"); s != "" {
		return s
	}
	return ""
}

// Clone returns a shallow copy of the event.
func (e Event) Clone() Event {
	c := make(Event, len(e))
	for k, v := range e {
		c[k] = v
	}
	return c
}

// NormalizeTimestamps rewrites a time.Time event.timestamp into RFC3339Nano.
func (e Event) NormalizeTimestamps() {
	if t, ok := e["event.timestamp"].(time.Time); ok {
		if t.IsZero() {
			delete(e, "event.timestamp")
		} else {
			e["event.timestamp"] = t.UTC().Format(time.RFC3339Nano)
		}
	}
}

// Summary returns a short, human-readable evidence string for reports.
func (e Event) Summary() string {
	candidates := []struct {
		key    string
		prefix string
	}{
		{"command.text", "command"},
		{"file.path", "file"},
		{"network.url", "network"},
		{"prompt.text", "prompt"},
		{"content.text", "content"},
	}
	for _, c := range candidates {
		if s := strings.TrimSpace(e.String(c.key)); s != "" {
			return c.prefix + ": " + Truncate(s, 180)
		}
	}
	if server, tool := e.String("mcp.server"), e.String("mcp.tool"); server != "" || tool != "" {
		return "mcp: " + strings.Trim(server+"/"+tool, "/")
	}
	if tool := e.String("tool.name"); tool != "" {
		return "tool: " + tool
	}
	return "event: " + e.String("event.type")
}

// Truncate shortens s to at most max runes.
func Truncate(s string, max int) string {
	if max <= 0 {
		return s
	}
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	if max <= 1 {
		return string(r[:max])
	}
	return string(r[:max-1]) + "…"
}

// ParseTimestamp accepts RFC3339/RFC3339Nano strings and Unix seconds/millis.
func ParseTimestamp(v any) (time.Time, bool) {
	if v == nil {
		return time.Time{}, false
	}
	switch x := v.(type) {
	case time.Time:
		return x, !x.IsZero()
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return time.Time{}, false
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.999999999", "2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05"} {
			if t, err := time.Parse(layout, s); err == nil {
				return t, true
			}
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return unixToTime(f), true
		}
	case float64:
		return unixToTime(x), true
	case int:
		return unixToTime(float64(x)), true
	case int64:
		return unixToTime(float64(x)), true
	case jsonNumber:
		if f, err := x.Float64(); err == nil {
			return unixToTime(f), true
		}
	}
	return time.Time{}, false
}

type jsonNumber interface {
	Float64() (float64, error)
}

func unixToTime(f float64) time.Time {
	if f == 0 {
		return time.Time{}
	}
	// Values above 1e12 are milliseconds, above 1e15 microseconds.
	switch {
	case f > 1e15:
		return time.UnixMicro(int64(f)).UTC()
	case f > 1e12:
		return time.UnixMilli(int64(f)).UTC()
	default:
		sec := int64(f)
		nsec := int64((f - float64(sec)) * 1e9)
		return time.Unix(sec, nsec).UTC()
	}
}
