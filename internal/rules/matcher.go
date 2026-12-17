package rules

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/Amirhosseing/preflight-detect/internal/schema"
)

var (
	regexCache sync.Map // pattern -> *regexp.Regexp
	opAliases  = map[string]string{
		"eq": "equals",
		"ne": "not_equals",
		"re": "regex",
	}
)

var allowedOps = map[string]bool{
	"equals": true, "equals_sensitive": true, "not_equals": true,
	"contains": true, "not_contains": true, "contains_any": true,
	"startswith": true, "endswith": true,
	"regex": true, "not_regex": true,
	"exists": true,
	"in":     true, "not_in": true,
	"gt": true, "gte": true, "lt": true, "lte": true,
	"cidr": true, "not_cidr": true,
}

func canonicalOp(op string) string {
	op = strings.ToLower(strings.TrimSpace(op))
	if alias, ok := opAliases[op]; ok {
		return alias
	}
	return op
}

func compiledRegex(pattern string) (*regexp.Regexp, error) {
	if v, ok := regexCache.Load(pattern); ok {
		return v.(*regexp.Regexp), nil
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	regexCache.Store(pattern, re)
	return re, nil
}

func isScalar(v any) bool {
	switch v.(type) {
	case string, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return true
	default:
		return false
	}
}

// ValidateCondition checks the condition shape and compiles regexes/CIDRs.
func ValidateCondition(field string, condition any) error {
	switch c := condition.(type) {
	case map[string]any:
		if len(c) == 0 {
			return fmt.Errorf("field %q has an empty condition map", field)
		}
		for rawOp, operand := range c {
			op := canonicalOp(rawOp)
			if !allowedOps[op] {
				return fmt.Errorf("field %q uses unsupported operator %q", field, rawOp)
			}
			if err := validateOperand(field, op, operand); err != nil {
				return err
			}
		}
		return nil
	case []any:
		if len(c) == 0 {
			return fmt.Errorf("field %q has an empty value list", field)
		}
		for _, item := range c {
			if !isScalar(item) {
				return fmt.Errorf("field %q list values must be scalars", field)
			}
		}
		return nil
	default:
		if !isScalar(condition) {
			return fmt.Errorf("field %q has unsupported condition type %T", field, condition)
		}
		return nil
	}
}

func validateOperand(field, op string, operand any) error {
	switch op {
	case "regex", "not_regex":
		s, ok := operand.(string)
		if !ok {
			return fmt.Errorf("field %q operator %s requires a string", field, op)
		}
		if _, err := compiledRegex(s); err != nil {
			return fmt.Errorf("field %q has invalid regex: %w", field, err)
		}
	case "contains", "not_contains", "startswith", "endswith":
		if !isScalar(operand) {
			return fmt.Errorf("field %q operator %s requires a scalar", field, op)
		}
	case "exists":
		if _, ok := operand.(bool); !ok {
			return fmt.Errorf("field %q operator exists requires true or false", field)
		}
	case "in", "not_in", "contains_any":
		list, ok := operand.([]any)
		if !ok || len(list) == 0 {
			return fmt.Errorf("field %q operator %s requires a non-empty list", field, op)
		}
		for _, item := range list {
			if !isScalar(item) {
				return fmt.Errorf("field %q operator %s list values must be scalars", field, op)
			}
		}
	case "gt", "gte", "lt", "lte":
		if _, ok := toFloat(operand); !ok {
			return fmt.Errorf("field %q operator %s requires a number", field, op)
		}
	case "cidr", "not_cidr":
		s, ok := operand.(string)
		if !ok {
			return fmt.Errorf("field %q operator %s requires a CIDR string", field, op)
		}
		if _, _, err := net.ParseCIDR(s); err != nil {
			return fmt.Errorf("field %q operator %s has invalid CIDR %q: %w", field, op, s, err)
		}
	default:
		if !isScalar(operand) {
			return fmt.Errorf("field %q operator %s requires a scalar", field, op)
		}
	}
	return nil
}

// MatchEvent returns true when every condition in match is true for ev.
func MatchEvent(match map[string]any, ev schema.Event) bool {
	if len(match) == 0 {
		return false
	}
	for field, condition := range match {
		if !matchCondition(field, condition, ev) {
			return false
		}
	}
	return true
}

// MatchAnyOf returns true when any match map matches ev.
func MatchAnyOf(maps []map[string]any, ev schema.Event) bool {
	for _, m := range maps {
		if MatchEvent(m, ev) {
			return true
		}
	}
	return false
}

func matchCondition(field string, condition any, ev schema.Event) bool {
	value, present := ev.Get(field)
	if !present || value == nil {
		if m, ok := condition.(map[string]any); ok {
			// Only exists:false can match a missing field.
			for rawOp, operand := range m {
				if canonicalOp(rawOp) != "exists" {
					return false
				}
				if b, ok := operand.(bool); !ok || b {
					return false
				}
			}
			return len(m) > 0
		}
		return false
	}
	switch c := condition.(type) {
	case map[string]any:
		for rawOp, operand := range c {
			if !matchOp(field, canonicalOp(rawOp), operand, value) {
				return false
			}
		}
		return true
	case []any:
		for _, expected := range c {
			if valueEquals(value, expected, false) {
				return true
			}
		}
		return false
	default:
		return valueEquals(value, condition, false)
	}
}

func matchOp(field, op string, operand, value any) bool {
	switch op {
	case "equals":
		if list, ok := operand.([]any); ok {
			for _, item := range list {
				if valueEquals(value, item, false) {
					return true
				}
			}
			return false
		}
		return valueEquals(value, operand, false)
	case "equals_sensitive":
		return valueEquals(value, operand, true)
	case "not_equals":
		return !valueEquals(value, operand, false)
	case "contains":
		return valueContains(value, operand, false)
	case "not_contains":
		return !valueContains(value, operand, false)
	case "contains_any":
		list, ok := operand.([]any)
		if !ok {
			return false
		}
		for _, item := range list {
			if valueContains(value, item, false) {
				return true
			}
		}
		return false
	case "startswith":
		return valueHasAffix(value, operand, true, false)
	case "endswith":
		return valueHasAffix(value, operand, false, false)
	case "regex":
		re, err := compiledRegex(toString(operand))
		return err == nil && re.MatchString(toString(value))
	case "not_regex":
		re, err := compiledRegex(toString(operand))
		return err == nil && !re.MatchString(toString(value))
	case "exists":
		b, _ := operand.(bool)
		return b
	case "in":
		list, ok := operand.([]any)
		if !ok {
			return false
		}
		return valueIn(value, list, false)
	case "not_in":
		list, ok := operand.([]any)
		if !ok {
			return false
		}
		return !valueIn(value, list, false)
	case "gt", "gte", "lt", "lte":
		fv, ok1 := toFloat(value)
		ov, ok2 := toFloat(operand)
		if !ok1 || !ok2 {
			return false
		}
		switch op {
		case "gt":
			return fv > ov
		case "gte":
			return fv >= ov
		case "lt":
			return fv < ov
		default:
			return fv <= ov
		}
	case "cidr":
		return valueInCIDR(value, toString(operand), false)
	case "not_cidr":
		return valueInCIDR(value, toString(operand), true)
	default:
		return false
	}
}

func toString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	default:
		return fmt.Sprint(v)
	}
}

func toFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case int:
		return float64(x), true
	case int8:
		return float64(x), true
	case int16:
		return float64(x), true
	case int32:
		return float64(x), true
	case int64:
		return float64(x), true
	case uint:
		return float64(x), true
	case uint8:
		return float64(x), true
	case uint16:
		return float64(x), true
	case uint32:
		return float64(x), true
	case uint64:
		return float64(x), true
	case float32:
		return float64(x), true
	case float64:
		return x, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil
	case interface{ Float64() (float64, error) }:
		f, err := x.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

func toBool(v any) (bool, bool) {
	b, ok := v.(bool)
	return b, ok
}

func valueEquals(value, expected any, caseSensitive bool) bool {
	// If the event field is an array, any matching element counts.
	if list, ok := value.([]any); ok {
		for _, item := range list {
			if valueEquals(item, expected, caseSensitive) {
				return true
			}
		}
		return false
	}
	if eb, ok := toBool(expected); ok {
		if vb, ok2 := toBool(value); ok2 {
			return vb == eb
		}
		return false
	}
	if ef, ok := toFloat(expected); ok {
		if _, isStr := expected.(string); !isStr {
			if vf, ok2 := toFloat(value); ok2 {
				return vf == ef
			}
			return false
		}
	}
	vs, es := toString(value), toString(expected)
	if caseSensitive {
		return vs == es
	}
	return strings.EqualFold(strings.TrimSpace(vs), strings.TrimSpace(es))
}

func valueContains(value, operand any, caseSensitive bool) bool {
	needle := toString(operand)
	if list, ok := value.([]any); ok {
		for _, item := range list {
			if valueContains(item, operand, caseSensitive) {
				return true
			}
		}
		return false
	}
	hay := toString(value)
	if caseSensitive {
		return strings.Contains(hay, needle)
	}
	return strings.Contains(strings.ToLower(hay), strings.ToLower(needle))
}

func valueHasAffix(value, operand any, prefix, caseSensitive bool) bool {
	needle := toString(operand)
	if list, ok := value.([]any); ok {
		for _, item := range list {
			if valueHasAffix(item, operand, prefix, caseSensitive) {
				return true
			}
		}
		return false
	}
	hay := toString(value)
	if !caseSensitive {
		hay, needle = strings.ToLower(hay), strings.ToLower(needle)
	}
	if prefix {
		return strings.HasPrefix(hay, needle)
	}
	return strings.HasSuffix(hay, needle)
}

func valueIn(value any, list []any, caseSensitive bool) bool {
	if arr, ok := value.([]any); ok {
		for _, item := range arr {
			if valueIn(item, list, caseSensitive) {
				return true
			}
		}
		return false
	}
	for _, item := range list {
		if valueEquals(value, item, caseSensitive) {
			return true
		}
	}
	return false
}

func valueInCIDR(value any, cidr string, negate bool) bool {
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(strings.TrimSpace(toString(value)))
	if ip == nil {
		return false
	}
	inside := network.Contains(ip)
	if negate {
		return !inside
	}
	return inside
}
