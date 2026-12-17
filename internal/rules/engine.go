package rules

import (
	"sort"
	"strings"
	"time"

	"github.com/Amirhosseing/preflight-detect/internal/schema"
)

// Finding is one detection match.
type Finding struct {
	RuleID         string         `json:"rule_id"`
	Title          string         `json:"title"`
	Severity       string         `json:"severity"`
	Description    string         `json:"description"`
	Tags           []string       `json:"tags,omitempty"`
	SessionID      string         `json:"session_id,omitempty"`
	Timestamp      string         `json:"timestamp,omitempty"`
	Evidence       string         `json:"evidence"`
	EventIDs       []string       `json:"event_ids,omitempty"`
	MatchedEvents  []schema.Event `json:"events,omitempty"`
	FalsePositives []string       `json:"false_positives,omitempty"`
	References     []string       `json:"references,omitempty"`
}

// Evaluate runs every rule over the events and returns sorted findings.
func (rs *RuleSet) Evaluate(events []schema.Event) []Finding {
	var findings []Finding
	if rs == nil {
		return findings
	}
	var sequenceRules []Rule
	for _, rule := range rs.Rules {
		mode := rule.Detection.Mode()
		if mode == "sequence" {
			sequenceRules = append(sequenceRules, rule)
			continue
		}
		for _, ev := range events {
			matched, evidence := matchSingle(&rule, ev)
			if matched {
				findings = append(findings, newFinding(rule, []schema.Event{ev}, evidence))
			}
		}
	}
	for _, rule := range sequenceRules {
		findings = append(findings, evaluateSequence(&rule, events)...)
	}
	sortFindings(findings)
	return findings
}

func matchSingle(rule *Rule, ev schema.Event) (bool, string) {
	switch rule.Detection.Mode() {
	case "match":
		if MatchEvent(rule.Detection.Match, ev) {
			return true, ev.Summary()
		}
	case "any_of":
		if MatchAnyOf(rule.Detection.AnyOf, ev) {
			return true, ev.Summary()
		}
	}
	return false, ""
}

func newFinding(rule Rule, matched []schema.Event, evidence string) Finding {
	f := Finding{
		RuleID:         rule.ID,
		Title:          rule.Title,
		Severity:       rule.Severity,
		Description:    rule.Description,
		Tags:           append([]string(nil), rule.Tags...),
		Evidence:       evidence,
		MatchedEvents:  matched,
		FalsePositives: append([]string(nil), rule.FalsePositives...),
		References:     append([]string(nil), rule.References...),
	}
	if len(matched) > 0 {
		first := matched[0]
		f.SessionID = first.SessionID()
		if t := first.Time(); !t.IsZero() {
			f.Timestamp = t.UTC().Format(time.RFC3339Nano)
		}
		for _, ev := range matched {
			if id := ev.String("event.id"); id != "" {
				f.EventIDs = append(f.EventIDs, id)
			}
		}
	}
	return f
}

type indexedEvent struct {
	idx int
	ev  schema.Event
}

func evaluateSequence(rule *Rule, events []schema.Event) []Finding {
	if len(rule.Detection.Sequence) == 0 {
		return nil
	}
	groupBy := rule.Detection.GroupBy
	if len(groupBy) == 0 {
		groupBy = []string{"event.session_id"}
	}
	// Group while preserving global order; stable-sort within groups only when
	// every event carries a usable timestamp.
	groups := map[string][]indexedEvent{}
	var groupOrder []string
	for i, ev := range events {
		parts := make([]string, len(groupBy))
		for j, field := range groupBy {
			parts[j] = ev.String(field)
		}
		key := strings.Join(parts, "\x1f")
		if _, ok := groups[key]; !ok {
			groupOrder = append(groupOrder, key)
		}
		groups[key] = append(groups[key], indexedEvent{idx: i, ev: ev})
	}
	sort.Strings(groupOrder)

	var findings []Finding
	for _, key := range groupOrder {
		group := groups[key]
		allTimed := true
		for _, ie := range group {
			if ie.ev.Time().IsZero() {
				allTimed = false
				break
			}
		}
		if allTimed {
			sort.SliceStable(group, func(i, j int) bool { return group[i].ev.Time().Before(group[j].ev.Time()) })
		}

		seen := map[string]bool{}
		within := rule.Detection.WithinDuration()
		for start := 0; start < len(group); start++ {
			if !MatchEvent(rule.Detection.Sequence[0], group[start].ev) {
				continue
			}
			chosen := []indexedEvent{group[start]}
			cursor := start + 1
			firstTime := group[start].ev.Time()
			for stage := 1; stage < len(rule.Detection.Sequence); stage++ {
				found := -1
				for j := cursor; j < len(group); j++ {
					t := group[j].ev.Time()
					if within > 0 && !firstTime.IsZero() && !t.IsZero() {
						if t.Before(firstTime) {
							continue
						}
						if t.Sub(firstTime) > within {
							// Groups sorted by time when allTimed; if not sorted we
							// still continue searching later events.
							continue
						}
					}
					if MatchEvent(rule.Detection.Sequence[stage], group[j].ev) {
						found = j
						break
					}
				}
				if found < 0 {
					break
				}
				chosen = append(chosen, group[found])
				cursor = found + 1
			}
			if len(chosen) != len(rule.Detection.Sequence) {
				continue
			}
			evs := make([]schema.Event, len(chosen))
			summaries := make([]string, len(chosen))
			ids := make([]string, len(chosen))
			for i, ie := range chosen {
				evs[i] = ie.ev
				summaries[i] = ie.ev.Summary()
				ids[i] = ie.ev.String("event.id")
			}
			dedupeKey := strings.Join(ids, ",") + "|" + summaries[0]
			if seen[dedupeKey] {
				continue
			}
			seen[dedupeKey] = true
			findings = append(findings, newFinding(*rule, evs, strings.Join(summaries, " -> ")))
		}
	}
	return findings
}

func sortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if ra, rb := SeverityRank(a.Severity), SeverityRank(b.Severity); ra != rb {
			return ra > rb
		}
		ta, tb := a.Timestamp, b.Timestamp
		if ta == "" {
			ta = "9999"
		}
		if tb == "" {
			tb = "9999"
		}
		if ta != tb {
			return ta < tb
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.SessionID != b.SessionID {
			return a.SessionID < b.SessionID
		}
		return a.Evidence < b.Evidence
	})
}
