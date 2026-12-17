// Package normalize converts harness-specific agent telemetry into the
// canonical Preflight Detect event model.
package normalize

import (
	"github.com/Amirhosseing/preflight-detect/internal/schema"
)

const (
	FormatAuto     = "auto"
	FormatClaude   = "claude"
	FormatCodex    = "codex"
	FormatOpenCode = "opencode"
	FormatGeneric  = "generic"
	FormatAgentIR  = "agentir"
	FormatOTLP     = "otlp"
)

// Options controls normalization, redaction and limits.
type Options struct {
	Format       string
	Agent        string
	Redact       bool
	MaxTextBytes int
	MaxFileBytes int64
	KeepRawLines bool
	Strict       bool
}

// DefaultOptions returns safe defaults: redact secrets, 8 KiB text fields, 64 MiB files.
func DefaultOptions() Options {
	return Options{
		Format:       FormatAuto,
		Redact:       true,
		MaxTextBytes: 8 * 1024,
		MaxFileBytes: 64 * 1024 * 1024,
	}
}

// Document is the normalized representation of one input file.
type Document struct {
	Path       string         `json:"path"`
	Format     string         `json:"format"`
	Agent      string         `json:"agent"`
	Events     []schema.Event `json:"-"`
	Warnings   []string       `json:"warnings,omitempty"`
	Lines      int            `json:"lines"`
	Skipped    int            `json:"skipped"`
	Redactions int            `json:"redactions"`
}

// Result aggregates multiple normalized files.
type Result struct {
	Documents       []Document
	Events          []schema.Event
	Warnings        []string
	Redactions      int
	FilesScanned    int
	FilesSkipped    int
	FilesUnreadable int
}
