// Package backend converts native Preflight Detect rules into SIEM-oriented
// formats: Sigma YAML documents, Microsoft Sentinel-style KQL and Splunk SPL.
//
// Conversions are best-effort and heuristic:
//   - canonical dotted field names (event.type, command.text, ...) are kept as
//     column/field names (KQL replaces dots with underscores) and must be
//     mapped to the target SIEM schema by the operator;
//   - sequence rules become Sigma correlation documents (one base document per
//     stage plus a temporal_ordered correlation), KQL let/join queries, or
//     Splunk transaction queries;
//   - generated output is deterministic and is NOT validated against a live
//     SIEM. Review every rule before deploying it.
package backend

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Amirhosseing/preflight-detect/internal/rules"
)

// Formats lists the supported conversion targets.
var Formats = []string{"sigma", "kql", "splunk"}

// SkippedRule describes a rule that a backend cannot express losslessly.
// Built-in rules convert completely; the field is kept for custom rules with
// unsupported condition shapes.
type SkippedRule struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

// Stats summarizes a conversion run.
type Stats struct {
	Format    string        `json:"format"`
	Converted int           `json:"converted"`
	Skipped   []SkippedRule `json:"skipped,omitempty"`
}

// Convert renders the selected rules (all rules, or one when ruleID is set)
// in the requested backend format as a single deterministic stream.
func Convert(rs *rules.RuleSet, format, ruleID string) (string, Stats, error) {
	format = strings.ToLower(strings.TrimSpace(format))
	st := Stats{Format: format}
	selected := append([]rules.Rule(nil), rs.Rules...)
	if ruleID != "" {
		rule, ok := rs.Get(ruleID)
		if !ok {
			return "", st, fmt.Errorf("unknown rule %q", ruleID)
		}
		selected = []rules.Rule{rule}
	}
	switch format {
	case "sigma":
		return toSigma(selected, &st, true)
	case "kql":
		return toKQL(selected, &st, true), st, nil
	case "splunk":
		return toSplunk(selected, &st, true), st, nil
	default:
		return "", st, fmt.Errorf("unsupported backend %q (want sigma, kql or splunk)", format)
	}
}

// ConvertRule renders exactly one rule in the requested backend format,
// suitable for writing one file per rule.
func ConvertRule(rule rules.Rule, format string) (string, error) {
	format = strings.ToLower(strings.TrimSpace(format))
	st := Stats{Format: format}
	var out string
	switch format {
	case "sigma":
		var err error
		out, _, err = toSigma([]rules.Rule{rule}, &st, false)
		if err != nil {
			return "", err
		}
	case "kql":
		out = toKQL([]rules.Rule{rule}, &st, false)
	case "splunk":
		out = toSplunk([]rules.Rule{rule}, &st, false)
	default:
		return "", fmt.Errorf("unsupported backend %q (want sigma, kql or splunk)", format)
	}
	if st.Converted != 1 {
		reason := "unsupported condition"
		if len(st.Skipped) > 0 {
			reason = st.Skipped[0].Reason
		}
		return "", fmt.Errorf("rule %s could not be converted to %s: %s", rule.ID, format, reason)
	}
	return out, nil
}

// Extension returns the conventional file extension (without dot) for a
// backend format.
func Extension(format string) string {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "sigma":
		return "yml"
	case "kql":
		return "kql"
	case "splunk":
		return "spl"
	default:
		return "txt"
	}
}

// ---------- shared helpers ----------

func ruleMatchMaps(rule rules.Rule) ([]map[string]any, string) {
	d := rule.Detection
	switch d.Mode() {
	case "match":
		return []map[string]any{d.Match}, "match"
	case "any_of":
		return d.AnyOf, "any_of"
	case "sequence":
		return d.Sequence, "sequence"
	default:
		return nil, "none"
	}
}

func deterministicUUID(id string) string {
	sum := sha256.Sum256([]byte("preflight-detect:" + id))
	b := sum[:16]
	b[6] = (b[6] & 0x0f) | 0x50 // version 5-ish
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedStringKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func canonicalOp(raw string) string {
	op := strings.ToLower(strings.TrimSpace(raw))
	switch op {
	case "eq":
		return "equals"
	case "ne":
		return "not_equals"
	case "re":
		return "regex"
	default:
		return op
	}
}

// fieldsOf returns the sorted unique canonical field names used by a rule.
func fieldsOf(rule rules.Rule) []string {
	seen := map[string]bool{}
	add := func(m map[string]any) {
		for k := range m {
			seen[k] = true
		}
	}
	switch rule.Detection.Mode() {
	case "match":
		add(rule.Detection.Match)
	case "any_of":
		for _, m := range rule.Detection.AnyOf {
			add(m)
		}
	case "sequence":
		for _, m := range rule.Detection.Sequence {
			add(m)
		}
		for _, g := range rule.Detection.GroupBy {
			seen[g] = true
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func withinOf(rule rules.Rule) string {
	if strings.TrimSpace(rule.Detection.Within) != "" {
		return strings.TrimSpace(rule.Detection.Within)
	}
	return "15m"
}

func groupByOf(rule rules.Rule) []string {
	if len(rule.Detection.GroupBy) > 0 {
		return rule.Detection.GroupBy
	}
	return []string{"event.session_id"}
}

// ---------- Sigma ----------

func sigmaLevel(sev string) string {
	switch sev {
	case rules.SeverityCritical:
		return "critical"
	case rules.SeverityHigh:
		return "high"
	case rules.SeverityMedium:
		return "medium"
	case rules.SeverityLow:
		return "low"
	default:
		return "informational"
	}
}

func sigmaValue(v any) any {
	switch x := v.(type) {
	case []any:
		out := make([]any, 0, len(x))
		for _, item := range x {
			out = append(out, sigmaScalar(item))
		}
		return out
	default:
		return sigmaScalar(v)
	}
}

func sigmaScalar(v any) any {
	switch x := v.(type) {
	case string:
		return x
	case bool:
		return x
	case int, int64, float64:
		return x
	default:
		return fmt.Sprint(v)
	}
}

func sigmaLogsource(rule rules.Rule) map[string]string {
	logsource := map[string]string{}
	for k, v := range rule.LogSource {
		logsource[k] = v
	}
	if logsource["product"] == "" {
		logsource["product"] = "agent"
	}
	if logsource["category"] == "" {
		logsource["category"] = "agent"
	}
	return logsource
}

// sigmaModifier maps a canonical dotted field to the Sigma field name used in
// generated rules. Sigma field names must not contain dots, so dots become
// underscores (the same mapping the KQL backend applies to column names).
func sigmaModifier(field string) string {
	return strings.ReplaceAll(field, ".", "_")
}

// sigmaMapsForMatch translates one native match map into a Sigma selection map
// and, when the rule uses negated conditions, a separate filter map that is
// excluded in the condition expression. Sigma selection maps are AND-ed, so
// every positive operator on the same field becomes a distinct field modifier.
func sigmaMapsForMatch(m map[string]any) (map[string]any, map[string]any, error) {
	sel := map[string]any{}
	filter := map[string]any{}
	put := func(dst map[string]any, key string, val any) error {
		if _, exists := dst[key]; exists {
			return fmt.Errorf("conflicting Sigma mapping for field %q", key)
		}
		dst[key] = val
		return nil
	}
	for _, field := range sortedKeys(m) {
		cond := m[field]
		switch c := cond.(type) {
		case map[string]any:
			for _, rawOp := range sortedKeys(c) {
				operand := c[rawOp]
				op := canonicalOp(rawOp)
				base := sigmaModifier(field)
				var key string
				var dst map[string]any
				switch op {
				case "equals":
					key, dst = base, sel
				case "equals_sensitive":
					key, dst = base+"|cased", sel
				case "contains":
					key, dst = base+"|contains", sel
				case "contains_any":
					key, dst = base+"|contains", sel
				case "startswith":
					key, dst = base+"|startswith", sel
				case "endswith":
					key, dst = base+"|endswith", sel
				case "regex":
					key, dst = base+"|re", sel
				case "exists":
					if b, _ := operand.(bool); b {
						key, dst = base+"|exists", sel
					} else {
						key, dst = base+"|exists", filter
					}
				case "in":
					key, dst = base, sel
				case "gt", "gte", "lt", "lte":
					key, dst = base+"|"+op, sel
				case "cidr":
					key, dst = base+"|cidr", sel
				case "not_equals":
					key, dst = base, filter
				case "not_contains":
					key, dst = base+"|contains", filter
				case "not_regex":
					key, dst = base+"|re", filter
				case "not_in":
					key, dst = base, filter
				case "not_cidr":
					key, dst = base+"|cidr", filter
				default:
					return nil, nil, fmt.Errorf("operator %s is not mapped to Sigma", rawOp)
				}
				if err := put(dst, key, sigmaValue(operand)); err != nil {
					return nil, nil, err
				}
			}
		case []any:
			if err := put(sel, sigmaModifier(field), sigmaValue(c)); err != nil {
				return nil, nil, err
			}
		default:
			if err := put(sel, sigmaModifier(field), sigmaValue(c)); err != nil {
				return nil, nil, err
			}
		}
	}
	return sel, filter, nil
}

func sigmaStageDetection(m map[string]any, selName string) (map[string]any, string, error) {
	sel, filter, err := sigmaMapsForMatch(m)
	if err != nil {
		return nil, "", err
	}
	det := map[string]any{selName: sel}
	condition := selName
	if len(filter) > 0 {
		det["filter"] = filter
		condition = selName + " and not filter"
	}
	det["condition"] = condition
	return det, condition, nil
}

// sigmaRuleDocs renders one rule as one or more Sigma YAML documents. A
// single-event rule becomes one document. A sequence rule becomes one base
// document per stage (with its own deterministic UUID) plus a
// temporal_ordered correlation document referencing the stage IDs.
func sigmaRuleDocs(rule rules.Rule) ([]map[string]any, error) {
	base := map[string]any{
		"title":                   rule.Title,
		"status":                  "experimental",
		"description":             rule.Description,
		"level":                   sigmaLevel(rule.Severity),
		"logsource":               sigmaLogsource(rule),
		"tags":                    nonNil(rule.Tags),
		"x-preflight-detect-rule": rule.ID,
	}
	if len(rule.FalsePositives) > 0 {
		base["falsepositives"] = rule.FalsePositives
	}
	if len(rule.References) > 0 {
		base["references"] = rule.References
	}

	maps, mode := ruleMatchMaps(rule)
	switch mode {
	case "none":
		return nil, fmt.Errorf("rule has no detection mode")
	case "match":
		det, _, err := sigmaStageDetection(maps[0], "selection")
		if err != nil {
			return nil, err
		}
		doc := cloneMap(base)
		doc["id"] = deterministicUUID(rule.ID)
		doc["detection"] = det
		return []map[string]any{doc}, nil
	case "any_of":
		detection := map[string]any{}
		var parts []string
		hasFilter := false
		for i, m := range maps {
			sel, filter, err := sigmaMapsForMatch(m)
			if err != nil {
				return nil, err
			}
			selName := fmt.Sprintf("selection_%d", i)
			detection[selName] = sel
			part := selName
			if len(filter) > 0 {
				hasFilter = true
				filterName := fmt.Sprintf("filter_%d", i)
				detection[filterName] = filter
				part = "(" + selName + " and not " + filterName + ")"
			}
			parts = append(parts, part)
		}
		condition := "1 of selection_*"
		if hasFilter {
			condition = strings.Join(parts, " or ")
		}
		detection["condition"] = condition
		doc := cloneMap(base)
		doc["id"] = deterministicUUID(rule.ID)
		doc["detection"] = detection
		return []map[string]any{doc}, nil
	case "sequence":
		var docs []map[string]any
		stageIDs := make([]string, 0, len(maps))
		for i, m := range maps {
			sel, filter, err := sigmaMapsForMatch(m)
			if err != nil {
				return nil, err
			}
			selName := fmt.Sprintf("selection_%d", i)
			det := map[string]any{selName: sel}
			condition := selName
			if len(filter) > 0 {
				det["filter"] = filter
				condition = selName + " and not filter"
			}
			det["condition"] = condition
			stageID := deterministicUUID(fmt.Sprintf("%s:stage:%d", rule.ID, i))
			stageIDs = append(stageIDs, stageID)
			stage := cloneMap(base)
			stage["title"] = fmt.Sprintf("%s (stage %d of %d)", rule.Title, i+1, len(maps))
			stage["id"] = stageID
			stage["detection"] = det
			stage["x-preflight-detect-stage"] = i + 1
			delete(stage, "falsepositives")
			delete(stage, "references")
			docs = append(docs, stage)
		}
		ruleRefs := make([]any, 0, len(stageIDs))
		for _, id := range stageIDs {
			ruleRefs = append(ruleRefs, id)
		}
		groupBy := make([]any, 0, len(groupByOf(rule)))
		for _, g := range groupByOf(rule) {
			groupBy = append(groupBy, sigmaModifier(g))
		}
		corr := cloneMap(base)
		// Sigma correlation rules carry no logsource or detection section;
		// the referenced stage documents carry both.
		delete(corr, "logsource")
		corr["id"] = deterministicUUID(rule.ID)
		corr["correlation"] = map[string]any{
			"type":     "temporal_ordered",
			"rules":    ruleRefs,
			"group-by": groupBy,
			"timespan": sigmaTimespan(rule),
		}
		corr["x-preflight-detect-mode"] = "sequence"
		docs = append(docs, corr)
		return docs, nil
	}
	return nil, fmt.Errorf("unsupported detection mode %q", mode)
}

// sigmaTimespan converts a native duration (15m, 2h, 90s) into Sigma's
// day/hour/minute/second form (15m stays 15m, 90s becomes 1m30s).
func sigmaTimespan(rule rules.Rule) string {
	d := rule.Detection.WithinDuration()
	if d <= 0 {
		raw := withinOf(rule)
		if parsed, err := time.ParseDuration(raw); err == nil && parsed > 0 {
			d = parsed
		} else {
			return raw
		}
	}
	total := int64(d / time.Second)
	days := total / 86400
	total %= 86400
	hours := total / 3600
	total %= 3600
	minutes := total / 60
	seconds := total % 60
	var b strings.Builder
	if days > 0 {
		fmt.Fprintf(&b, "%dd", days)
	}
	if hours > 0 {
		fmt.Fprintf(&b, "%dh", hours)
	}
	if minutes > 0 {
		fmt.Fprintf(&b, "%dm", minutes)
	}
	if seconds > 0 || b.Len() == 0 {
		fmt.Fprintf(&b, "%ds", seconds)
	}
	return b.String()
}

func cloneMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in)+3)
	for k, v := range in {
		out[k] = v
	}
	return out
}

func toSigma(selected []rules.Rule, st *Stats, withSummary bool) (string, Stats, error) {
	var docs []string
	for _, rule := range selected {
		ruleDocs, err := sigmaRuleDocs(rule)
		if err != nil {
			st.Skipped = append(st.Skipped, SkippedRule{ID: rule.ID, Reason: err.Error()})
			continue
		}
		for _, doc := range ruleDocs {
			b, err := yaml.Marshal(doc)
			if err != nil {
				return "", *st, err
			}
			docs = append(docs, string(b))
		}
		st.Converted++
	}
	header := []string{
		"# Generated by preflight-detect. Heuristic field mapping: canonical dotted fields become underscore field names (command.text -> command_text); review before deploying to production SIEMs.",
	}
	if withSummary {
		for _, s := range st.Skipped {
			header = append(header, fmt.Sprintf("# skipped: %s (%s)", s.ID, s.Reason))
		}
		header = append(header, fmt.Sprintf("# converted: %d, skipped: %d", st.Converted, len(st.Skipped)))
	}
	if len(docs) == 0 {
		return strings.Join(header, "\n") + "\n", *st, nil
	}
	return strings.Join(header, "\n") + "\n---\n" + strings.Join(docs, "---\n"), *st, nil
}

// ---------- KQL ----------

func kqlField(field string) string {
	return strings.ReplaceAll(field, ".", "_")
}

func kqlString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func kqlValue(v any) string {
	switch x := v.(type) {
	case bool:
		return strconv.FormatBool(x)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	default:
		return kqlString(fmt.Sprint(x))
	}
}

func kqlCondition(field string, condition any) (string, bool) {
	f := kqlField(field)
	switch c := condition.(type) {
	case []any:
		vals := make([]string, 0, len(c))
		for _, item := range c {
			vals = append(vals, kqlValue(item))
		}
		return fmt.Sprintf("%s in~ (%s)", f, strings.Join(vals, ", ")), true
	case map[string]any:
		var parts []string
		for _, rawOp := range sortedKeys(c) {
			operand := c[rawOp]
			op := canonicalOp(rawOp)
			switch op {
			case "equals", "equals_sensitive":
				if list, ok := operand.([]any); ok {
					parts = append(parts, fmt.Sprintf("%s in~ (%s)", f, kqlList(list)))
				} else {
					parts = append(parts, fmt.Sprintf("%s == %s", f, kqlValue(operand)))
				}
			case "not_equals":
				parts = append(parts, fmt.Sprintf("%s != %s", f, kqlValue(operand)))
			case "contains":
				parts = append(parts, fmt.Sprintf("%s contains %s", f, kqlString(fmt.Sprint(operand))))
			case "not_contains":
				parts = append(parts, fmt.Sprintf("%s !contains %s", f, kqlString(fmt.Sprint(operand))))
			case "contains_any":
				list, ok := operand.([]any)
				if !ok {
					return "", false
				}
				var any []string
				for _, item := range list {
					any = append(any, fmt.Sprintf("%s contains %s", f, kqlString(fmt.Sprint(item))))
				}
				parts = append(parts, "("+strings.Join(any, " or ")+")")
			case "startswith":
				parts = append(parts, fmt.Sprintf("%s startswith %s", f, kqlString(fmt.Sprint(operand))))
			case "endswith":
				parts = append(parts, fmt.Sprintf("%s endswith %s", f, kqlString(fmt.Sprint(operand))))
			case "regex":
				parts = append(parts, fmt.Sprintf("%s matches regex %s", f, kqlString(fmt.Sprint(operand))))
			case "not_regex":
				parts = append(parts, fmt.Sprintf("not(%s matches regex %s)", f, kqlString(fmt.Sprint(operand))))
			case "exists":
				if b, _ := operand.(bool); b {
					parts = append(parts, fmt.Sprintf("isnotempty(%s)", f))
				} else {
					parts = append(parts, fmt.Sprintf("isempty(%s)", f))
				}
			case "in":
				list, ok := operand.([]any)
				if !ok {
					return "", false
				}
				parts = append(parts, fmt.Sprintf("%s in~ (%s)", f, kqlList(list)))
			case "not_in":
				list, ok := operand.([]any)
				if !ok {
					return "", false
				}
				parts = append(parts, fmt.Sprintf("%s !in~ (%s)", f, kqlList(list)))
			case "gt", "gte", "lt", "lte":
				opSQL := map[string]string{"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}[op]
				parts = append(parts, fmt.Sprintf("%s %s %s", f, opSQL, kqlValue(operand)))
			case "cidr":
				parts = append(parts, fmt.Sprintf("ipv4_is_in_range(%s, %s)", f, kqlString(fmt.Sprint(operand))))
			case "not_cidr":
				parts = append(parts, fmt.Sprintf("not(ipv4_is_in_range(%s, %s))", f, kqlString(fmt.Sprint(operand))))
			default:
				return "", false
			}
		}
		return "(" + strings.Join(parts, " and ") + ")", true
	default:
		return fmt.Sprintf("%s == %s", f, kqlValue(condition)), true
	}
}

func kqlList(list []any) string {
	vals := make([]string, 0, len(list))
	for _, item := range list {
		vals = append(vals, kqlValue(item))
	}
	return strings.Join(vals, ", ")
}

func kqlMatch(m map[string]any) (string, bool) {
	var parts []string
	for _, k := range sortedKeys(m) {
		c, ok := kqlCondition(k, m[k])
		if !ok {
			return "", false
		}
		parts = append(parts, c)
	}
	return "(" + strings.Join(parts, " and ") + ")", true
}

func kqlColumnMap(fields []string) string {
	if len(fields) == 0 {
		return ""
	}
	parts := make([]string, 0, len(fields))
	for _, f := range fields {
		parts = append(parts, fmt.Sprintf("%s -> %s", f, kqlField(f)))
	}
	return strings.Join(parts, ", ")
}

func kqlRuleBlock(rule rules.Rule) (string, bool) {
	var b strings.Builder
	maps, mode := ruleMatchMaps(rule)
	fmt.Fprintf(&b, "\n// %s [%s] %s\n", rule.ID, rule.Severity, rule.Title)
	fmt.Fprintf(&b, "// mode: %s\n", mode)
	if cols := kqlColumnMap(fieldsOf(rule)); cols != "" {
		fmt.Fprintf(&b, "// column map (table AgentTelemetry, timestamp column TimeGenerated): %s\n", cols)
	}
	switch mode {
	case "match", "any_of":
		var exprs []string
		for _, m := range maps {
			e, ok := kqlMatch(m)
			if !ok {
				return "", false
			}
			exprs = append(exprs, e)
		}
		joiner := " and "
		if mode == "any_of" {
			joiner = " or "
		}
		fmt.Fprintf(&b, "AgentTelemetry\n| where %s\n", strings.Join(exprs, joiner))
		return b.String(), true
	case "sequence":
		group := make([]string, 0, len(groupByOf(rule)))
		for _, g := range groupByOf(rule) {
			group = append(group, kqlField(g))
		}
		window := withinOf(rule)
		fmt.Fprintf(&b, "// sequence: temporal ordered, within %s, group by %s\n", window, strings.Join(group, ", "))
		fmt.Fprintf(&b, "// Approximation: each stage is a let query; the joins enforce order and the window relative to stage_0.\n")
		stageExprs := make([]string, 0, len(maps))
		for i, m := range maps {
			e, ok := kqlMatch(m)
			if !ok {
				return "", false
			}
			stageExprs = append(stageExprs, e)
			project := append([]string{}, group...)
			project = append(project, fmt.Sprintf("ts_%d = TimeGenerated", i))
			fmt.Fprintf(&b, "let stage_%d =\n    AgentTelemetry\n    | where %s\n    | project %s;\n", i, e, strings.Join(project, ", "))
		}
		fmt.Fprintf(&b, "stage_0\n")
		for i := 1; i < len(maps); i++ {
			fmt.Fprintf(&b, "| join kind=inner stage_%d on %s\n", i, strings.Join(group, ", "))
			fmt.Fprintf(&b, "| where ts_%d >= ts_%d and ts_%d - ts_0 <= %s\n", i, i-1, i, window)
		}
		return b.String(), true
	default:
		return "", false
	}
}

func toKQL(selected []rules.Rule, st *Stats, withSummary bool) string {
	var b strings.Builder
	b.WriteString("// Generated by preflight-detect. Table name AgentTelemetry and column names are placeholders (dots become underscores).\n")
	for _, rule := range selected {
		block, ok := kqlRuleBlock(rule)
		if !ok {
			st.Skipped = append(st.Skipped, SkippedRule{ID: rule.ID, Reason: "operator or mode not mapped to KQL"})
			continue
		}
		b.WriteString(block)
		st.Converted++
	}
	if withSummary {
		fmt.Fprintf(&b, "\n// converted: %d, skipped: %d\n", st.Converted, len(st.Skipped))
		for _, s := range st.Skipped {
			fmt.Fprintf(&b, "// skipped: %s (%s)\n", s.ID, s.Reason)
		}
	}
	return b.String()
}

// ---------- Splunk ----------

func splunkEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

func splunkValue(v any) string {
	switch x := v.(type) {
	case bool:
		return strconv.FormatBool(x)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	default:
		return `"` + splunkEscape(fmt.Sprint(x)) + `"`
	}
}

func splunkCondition(field string, condition any) (string, bool) {
	switch c := condition.(type) {
	case []any:
		vals := make([]string, 0, len(c))
		for _, item := range c {
			vals = append(vals, fmt.Sprintf("%s=%s", field, splunkValue(item)))
		}
		return "(" + strings.Join(vals, " OR ") + ")", true
	case map[string]any:
		var parts []string
		for _, rawOp := range sortedKeys(c) {
			operand := c[rawOp]
			op := canonicalOp(rawOp)
			switch op {
			case "equals", "equals_sensitive":
				if list, ok := operand.([]any); ok {
					parts = append(parts, "("+strings.Join(splunkList(field, list), " OR ")+")")
				} else {
					parts = append(parts, fmt.Sprintf("%s=%s", field, splunkValue(operand)))
				}
			case "not_equals":
				parts = append(parts, fmt.Sprintf("NOT %s=%s", field, splunkValue(operand)))
			case "contains":
				parts = append(parts, fmt.Sprintf("%s=*%s*", field, splunkEscape(fmt.Sprint(operand))))
			case "not_contains":
				parts = append(parts, fmt.Sprintf("NOT %s=*%s*", field, splunkEscape(fmt.Sprint(operand))))
			case "contains_any":
				list, ok := operand.([]any)
				if !ok {
					return "", false
				}
				var any []string
				for _, item := range list {
					any = append(any, fmt.Sprintf("%s=*%s*", field, splunkEscape(fmt.Sprint(item))))
				}
				parts = append(parts, "("+strings.Join(any, " OR ")+")")
			case "startswith":
				parts = append(parts, fmt.Sprintf("%s=%s*", field, splunkEscape(fmt.Sprint(operand))))
			case "endswith":
				parts = append(parts, fmt.Sprintf("%s=*%s", field, splunkEscape(fmt.Sprint(operand))))
			case "regex":
				parts = append(parts, fmt.Sprintf("match(%s, \"%s\")", field, splunkEscape(fmt.Sprint(operand))))
			case "not_regex":
				parts = append(parts, fmt.Sprintf("NOT match(%s, \"%s\")", field, splunkEscape(fmt.Sprint(operand))))
			case "exists":
				if b, _ := operand.(bool); b {
					parts = append(parts, fmt.Sprintf("%s=*", field))
				} else {
					parts = append(parts, fmt.Sprintf("NOT %s=*", field))
				}
			case "in":
				list, ok := operand.([]any)
				if !ok {
					return "", false
				}
				parts = append(parts, "("+strings.Join(splunkList(field, list), " OR ")+")")
			case "not_in":
				list, ok := operand.([]any)
				if !ok {
					return "", false
				}
				parts = append(parts, "NOT ("+strings.Join(splunkList(field, list), " OR ")+")")
			case "gt", "gte", "lt", "lte":
				opSQL := map[string]string{"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}[op]
				parts = append(parts, fmt.Sprintf("%s %s %s", field, opSQL, splunkValue(operand)))
			case "cidr":
				parts = append(parts, fmt.Sprintf("cidrmatch(\"%s\", %s)", splunkEscape(fmt.Sprint(operand)), field))
			case "not_cidr":
				parts = append(parts, fmt.Sprintf("NOT cidrmatch(\"%s\", %s)", splunkEscape(fmt.Sprint(operand)), field))
			default:
				return "", false
			}
		}
		return "(" + strings.Join(parts, " AND ") + ")", true
	default:
		return fmt.Sprintf("%s=%s", field, splunkValue(condition)), true
	}
}

func splunkList(field string, list []any) []string {
	vals := make([]string, 0, len(list))
	for _, item := range list {
		vals = append(vals, fmt.Sprintf("%s=%s", field, splunkValue(item)))
	}
	return vals
}

func splunkMatch(m map[string]any) (string, bool) {
	var parts []string
	for _, k := range sortedKeys(m) {
		c, ok := splunkCondition(k, m[k])
		if !ok {
			return "", false
		}
		parts = append(parts, c)
	}
	return "(" + strings.Join(parts, " AND ") + ")", true
}

func splunkRuleBlock(rule rules.Rule) (string, bool) {
	var b strings.Builder
	maps, mode := ruleMatchMaps(rule)
	fmt.Fprintf(&b, "\n``` %s [%s] %s ```\n", rule.ID, rule.Severity, rule.Title)
	switch mode {
	case "match", "any_of":
		var exprs []string
		for _, m := range maps {
			e, ok := splunkMatch(m)
			if !ok {
				return "", false
			}
			exprs = append(exprs, e)
		}
		joiner := " AND "
		if mode == "any_of" {
			joiner = " OR "
		}
		fmt.Fprintf(&b, "search index=agent_telemetry %s\n", strings.Join(exprs, joiner))
		return b.String(), true
	case "sequence":
		window := withinOf(rule)
		group := groupByOf(rule)
		fmt.Fprintf(&b, "``` mode: sequence; temporal ordered within %s; group by %s; uses transaction (verify event ordering and field extraction) ```\n", window, strings.Join(group, ", "))
		var exprs []string
		for _, m := range maps {
			e, ok := splunkMatch(m)
			if !ok {
				return "", false
			}
			exprs = append(exprs, e)
		}
		for i, e := range exprs {
			fmt.Fprintf(&b, "``` stage %d condition: %s ```\n", i+1, e)
		}
		fmt.Fprintf(&b, "search index=agent_telemetry (%s)\n", strings.Join(exprs, " OR "))
		fmt.Fprintf(&b, "| transaction %s maxspan=%s startswith=%s endswith=%s\n", strings.Join(group, " "), window, exprs[0], exprs[len(exprs)-1])
		if len(exprs) > 2 {
			fmt.Fprintf(&b, "``` note: intermediate stages must be verified inside each transaction (e.g. with mvfind or stats) ```\n")
		}
		return b.String(), true
	default:
		return "", false
	}
}

func toSplunk(selected []rules.Rule, st *Stats, withSummary bool) string {
	var b strings.Builder
	b.WriteString("``` Generated by preflight-detect. Heuristic field mapping; adjust index/sourcetype/field extraction for your deployment. ```\n")
	for _, rule := range selected {
		block, ok := splunkRuleBlock(rule)
		if !ok {
			st.Skipped = append(st.Skipped, SkippedRule{ID: rule.ID, Reason: "operator or mode not mapped to Splunk SPL"})
			continue
		}
		b.WriteString(block)
		st.Converted++
	}
	if withSummary {
		fmt.Fprintf(&b, "\n``` converted: %d, skipped: %d ```\n", st.Converted, len(st.Skipped))
		for _, s := range st.Skipped {
			fmt.Fprintf(&b, "``` skipped: %s (%s) ```\n", s.ID, s.Reason)
		}
	}
	return b.String()
}
