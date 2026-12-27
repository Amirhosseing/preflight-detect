package ingest

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// metricsSummary describes the bounded summary returned for OTLP metrics
// requests. Metrics are never evaluated by detection rules (rules operate on
// trace/log events), so the response always reports events=0 and carries the
// observed metric names/totals as warnings.
type metricsSummary struct {
	MetricNames []string
	DataPoints  int
	Counters    map[string]float64
	Truncated   bool
}

const maxMetricNames = 32

// summarizeOTLPMetrics accepts either the OTLP JSON shape or the map produced
// by decodeOTLPMetricsProtobuf.
func summarizeOTLPMetrics(root map[string]any) metricsSummary {
	sum := metricsSummary{Counters: map[string]float64{}}
	seen := map[string]bool{}
	addName := func(name string) {
		if name == "" || seen[name] {
			return
		}
		if len(sum.MetricNames) >= maxMetricNames {
			sum.Truncated = true
			return
		}
		seen[name] = true
		sum.MetricNames = append(sum.MetricNames, name)
	}
	for _, rmRaw := range asAnySlice(root["resourceMetrics"]) {
		rm, _ := rmRaw.(map[string]any)
		if rm == nil {
			continue
		}
		for _, smRaw := range asAnySlice(rm["scopeMetrics"]) {
			sm, _ := smRaw.(map[string]any)
			if sm == nil {
				continue
			}
			for _, mRaw := range asAnySlice(sm["metrics"]) {
				m, _ := mRaw.(map[string]any)
				if m == nil {
					continue
				}
				name, _ := m["name"].(string)
				addName(name)
				switch dp := m["dataPoints"].(type) {
				case int:
					// Protobuf path: pre-summarized.
					sum.DataPoints += dp
					if total, ok := asFloat(m["total"]); ok {
						sum.Counters[name] += total
					}
				case []any:
					sum.DataPoints += len(dp)
					for _, pRaw := range dp {
						p, _ := pRaw.(map[string]any)
						if p == nil {
							continue
						}
						if v, ok := asFloat(p["asInt"]); ok {
							sum.Counters[name] += v
						} else if v, ok := asFloat(p["asDouble"]); ok {
							sum.Counters[name] += v
						}
					}
				default:
					// Sum/Gauge JSON object with dataPoints.
					for _, kind := range []string{"sum", "gauge"} {
						if inner, ok := m[kind].(map[string]any); ok {
							pts := asAnySlice(inner["dataPoints"])
							sum.DataPoints += len(pts)
							for _, pRaw := range pts {
								p, _ := pRaw.(map[string]any)
								if p == nil {
									continue
								}
								if v, ok := asFloat(p["asInt"]); ok {
									sum.Counters[name] += v
								} else if v, ok := asFloat(p["asDouble"]); ok {
									sum.Counters[name] += v
								}
							}
						}
					}
					if h, ok := m["histogram"].(map[string]any); ok {
						sum.DataPoints += len(asAnySlice(h["dataPoints"]))
					}
				}
			}
		}
	}
	return sum
}

// warnings renders the bounded summary as human-readable warnings. Relevant
// tool-invocation/error counters (if present) are highlighted; nothing is
// dropped silently.
func (s metricsSummary) warnings() []string {
	var out []string
	if s.DataPoints == 0 && len(s.MetricNames) == 0 {
		return []string{"metrics: no metric data points found; metrics are not evaluated by detection rules (events=0)"}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "metrics: %d data point(s) across %d metric(s) received; metrics are summarized only and are not evaluated by detection rules (events=0)", s.DataPoints, len(s.MetricNames))
	if s.Truncated {
		b.WriteString("; metric name list truncated")
	}
	out = append(out, b.String())
	if len(s.Counters) > 0 {
		keys := make([]string, 0, len(s.Counters))
		for k := range s.Counters {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for i, k := range keys {
			if i >= maxMetricNames {
				break
			}
			parts = append(parts, fmt.Sprintf("%s=%.6g", k, s.Counters[k]))
		}
		out = append(out, "metrics counters: "+strings.Join(parts, ", "))
	}
	var tool, errs []string
	for _, name := range s.MetricNames {
		lower := strings.ToLower(name)
		if strings.Contains(lower, "error") || strings.Contains(lower, "exception") || strings.Contains(lower, "failure") {
			errs = append(errs, name)
		}
		if strings.Contains(lower, "tool") || strings.Contains(lower, "invocation") || strings.Contains(lower, "call") || strings.Contains(lower, "gen_ai") {
			tool = append(tool, name)
		}
	}
	if len(tool) > 0 {
		out = append(out, "metrics: tool/GenAI metric(s) observed: "+strings.Join(tool, ", "))
	}
	if len(errs) > 0 {
		out = append(out, "metrics: error-related metric(s) observed: "+strings.Join(errs, ", "))
	}
	return out
}

func asAnySlice(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

func asFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case string:
		// OTLP JSON encodes int64 values as decimal strings ("asInt": "3").
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil
	default:
		return 0, false
	}
}
