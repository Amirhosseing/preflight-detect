package normalize

import "regexp"

type redactRule struct {
	re   *regexp.Regexp
	repl string
}

// Redactor removes common secret literals before they can reach reports.
// The redactor is intentionally conservative: detections rely on behavior and
// paths, not on secret values.
type Redactor struct {
	Enabled bool
	Count   int
	rules   []redactRule
}

// NewRedactor builds a redactor. When enabled is false, String is a no-op.
func NewRedactor(enabled bool) *Redactor {
	return &Redactor{
		Enabled: enabled,
		rules: []redactRule{
			{regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`), "[REDACTED_PRIVATE_KEY]"},
			{regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`), "[REDACTED_GITHUB_TOKEN]"},
			{regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`), "[REDACTED_GITHUB_TOKEN]"},
			{regexp.MustCompile(`sk-[A-Za-z0-9_-]{20,}`), "[REDACTED_API_KEY]"},
			{regexp.MustCompile(`AKIA[0-9A-Z]{16}`), "[REDACTED_AWS_ACCESS_KEY]"},
			{regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`), "[REDACTED_JWT]"},
			{regexp.MustCompile(`(?i)(authorization\s*:\s*bearer\s+)[A-Za-z0-9._~+/=-]{12,}`), "${1}[REDACTED]"},
			{regexp.MustCompile(`(?i)((?:password|passwd|secret|token|api[_-]?key)\s*[=:]\s*["']?)[^\s"']{8,}`), "${1}[REDACTED]"},
		},
	}
}

// String redacts one value and records how many replacements were made.
func (r *Redactor) String(s string) string {
	if r == nil || !r.Enabled || s == "" {
		return s
	}
	for _, rule := range r.rules {
		locs := rule.re.FindAllStringIndex(s, -1)
		if len(locs) == 0 {
			continue
		}
		r.Count += len(locs)
		s = rule.re.ReplaceAllString(s, rule.repl)
	}
	return s
}
