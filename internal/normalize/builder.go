package normalize

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/Amirhosseing/preflight-detect/internal/schema"
)

type builder struct {
	opt      Options
	red      *Redactor
	path     string
	format   string
	agent    string
	events   []schema.Event
	warnings []string
	lines    int
	skipped  int
	line     int
	seq      int
}

func newBuilder(format, path string, opt Options) *builder {
	agent := format
	if opt.Agent != "" {
		agent = opt.Agent
	}
	return &builder{
		opt:    opt,
		red:    NewRedactor(opt.Redact),
		path:   filepath.ToSlash(path),
		format: format,
		agent:  agent,
	}
}

func (b *builder) warn(format string, args ...any) {
	if len(b.warnings) < 20 {
		b.warnings = append(b.warnings, fmt.Sprintf(format, args...))
	}
}

// text redacts and clips a field value.
func (b *builder) text(s string) string {
	if s == "" {
		return ""
	}
	s = b.red.String(s)
	max := b.opt.MaxTextBytes
	if max <= 0 {
		max = 8 * 1024
	}
	if len(s) > max {
		s = validUTF8Prefix([]byte(s)[:max]) + "…[truncated]"
	}
	return s
}

func (b *builder) event(eventType string, ts time.Time, sessionID string, line int) schema.Event {
	ev := schema.NewEvent(eventType, b.agent, ts)
	ev.Set("event.session_id", sessionOrFallback(sessionID, b.path))
	ev.Set("agent.harness", b.format)
	ev.Set("source.file", b.path)
	if line > 0 {
		ev.Set("source.line", line)
	}
	return ev
}

func (b *builder) add(ev schema.Event) {
	if ev == nil {
		return
	}
	b.seq++
	ev.Set("event.id", fmt.Sprintf("evt-%06d", b.seq))
	normalizeEventTimestamps(ev)
	b.events = append(b.events, ev)
}

func (b *builder) setAttr(ev schema.Event, name string, value any) {
	name = strings.TrimSpace(name)
	if name == "" || value == nil {
		return
	}
	ev.Set("attributes."+name, b.text(jsonString(value)))
}

func (b *builder) finish() Document {
	return Document{
		Path:       b.path,
		Format:     b.format,
		Agent:      b.agent,
		Events:     b.events,
		Warnings:   b.warnings,
		Lines:      b.lines,
		Skipped:    b.skipped,
		Redactions: b.red.Count,
	}
}
