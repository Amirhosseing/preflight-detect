// Package schemacheck validates JSON documents against the subset of JSON
// Schema draft 2020-12 used by the schemas/ directory.
//
// Supported keywords: type (string or array), required, properties, items,
// enum, const, pattern, minLength, minimum, maximum, additionalProperties
// (boolean), anyOf, oneOf, $defs and local $ref ("#/$defs/..."). Other
// annotation keywords such as $id, $schema, title and description are ignored.
package schemacheck

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"
)

// ValidateFile validates the JSON document at docPath against the schema at
// schemaPath.
func ValidateFile(schemaPath, docPath string) error {
	schemaBytes, err := os.ReadFile(schemaPath)
	if err != nil {
		return fmt.Errorf("read schema: %w", err)
	}
	docBytes, err := os.ReadFile(docPath)
	if err != nil {
		return fmt.Errorf("read document: %w", err)
	}
	return Validate(schemaBytes, docBytes)
}

// Validate validates docJSON against schemaJSON.
func Validate(schemaJSON, docJSON []byte) error {
	var schema any
	if err := json.Unmarshal(schemaJSON, &schema); err != nil {
		return fmt.Errorf("decode schema: %w", err)
	}
	var doc any
	if err := json.Unmarshal(docJSON, &doc); err != nil {
		return fmt.Errorf("decode document: %w", err)
	}
	return validateNode(schema, schema, doc, "$")
}

func validateNode(root, schema, value any, path string) error {
	switch s := schema.(type) {
	case nil:
		return nil
	case bool:
		if !s {
			return fmt.Errorf("%s: schema is false (no value allowed)", path)
		}
		return nil
	case map[string]any:
		return validateObject(root, s, value, path)
	default:
		return fmt.Errorf("%s: invalid schema node of type %T", path, schema)
	}
}

func validateObject(root any, schema map[string]any, value any, path string) error {
	if ref, ok := schema["$ref"].(string); ok {
		target, err := resolveRef(root, ref)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if err := validateNode(root, target, value, path); err != nil {
			return err
		}
	}
	if spec, ok := schema["type"]; ok {
		if err := checkType(spec, value, path); err != nil {
			return err
		}
	}
	if want, ok := schema["const"]; ok && !reflect.DeepEqual(want, value) {
		return fmt.Errorf("%s: value %v does not equal const %v", path, value, want)
	}
	if list, ok := schema["enum"].([]any); ok {
		matched := false
		for _, item := range list {
			if reflect.DeepEqual(item, value) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%s: value %v is not one of the allowed enum values", path, value)
		}
	}
	if str, ok := value.(string); ok {
		if min, ok := schema["minLength"].(float64); ok && float64(len([]rune(str))) < min {
			return fmt.Errorf("%s: string length %d is less than minLength %v", path, len([]rune(str)), min)
		}
		if pattern, ok := schema["pattern"].(string); ok {
			re, err := regexp.Compile(pattern)
			if err != nil {
				return fmt.Errorf("%s: invalid schema pattern %q: %w", path, pattern, err)
			}
			if !re.MatchString(str) {
				return fmt.Errorf("%s: string %q does not match pattern %q", path, str, pattern)
			}
		}
	}
	if num, ok := value.(float64); ok {
		if min, ok := schema["minimum"].(float64); ok && num < min {
			return fmt.Errorf("%s: %v is less than minimum %v", path, num, min)
		}
		if max, ok := schema["maximum"].(float64); ok && num > max {
			return fmt.Errorf("%s: %v is greater than maximum %v", path, num, max)
		}
	}
	if obj, ok := value.(map[string]any); ok {
		if err := validateMap(root, schema, obj, path); err != nil {
			return err
		}
	}
	if arr, ok := value.([]any); ok {
		if items, ok := schema["items"]; ok {
			for i, item := range arr {
				if err := validateNode(root, items, item, fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
	}
	if subs, ok := schema["anyOf"].([]any); ok {
		matched := false
		for _, sub := range subs {
			if validateNode(root, sub, value, path) == nil {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%s: value does not match any schema in anyOf", path)
		}
	}
	if subs, ok := schema["oneOf"].([]any); ok {
		matches := 0
		for _, sub := range subs {
			if validateNode(root, sub, value, path) == nil {
				matches++
			}
		}
		if matches != 1 {
			return fmt.Errorf("%s: value matched %d schemas in oneOf (want exactly 1)", path, matches)
		}
	}
	return nil
}

func validateMap(root any, schema map[string]any, obj map[string]any, path string) error {
	if req, ok := schema["required"].([]any); ok {
		for _, r := range req {
			key, ok := r.(string)
			if !ok {
				continue
			}
			if _, present := obj[key]; !present {
				return fmt.Errorf("%s: missing required property %q", path, key)
			}
		}
	}
	props, _ := schema["properties"].(map[string]any)
	keys := make([]string, 0, len(props))
	for key := range props {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		child, present := obj[key]
		if !present {
			continue
		}
		if err := validateNode(root, props[key], child, path+"."+key); err != nil {
			return err
		}
	}
	if allow, ok := schema["additionalProperties"].(bool); ok && !allow {
		defined := make([]string, 0, len(obj))
		for key := range obj {
			if _, ok := props[key]; !ok {
				defined = append(defined, key)
			}
		}
		if len(defined) > 0 {
			sort.Strings(defined)
			return fmt.Errorf("%s: unexpected additional propert(ies): %s", path, strings.Join(defined, ", "))
		}
	}
	return nil
}

func checkType(spec, value any, path string) error {
	var allowed []string
	switch t := spec.(type) {
	case string:
		allowed = []string{t}
	case []any:
		for _, item := range t {
			if name, ok := item.(string); ok {
				allowed = append(allowed, name)
			}
		}
	default:
		return fmt.Errorf("%s: schema type must be a string or array of strings", path)
	}
	for _, name := range allowed {
		if matchesType(name, value) {
			return nil
		}
	}
	return fmt.Errorf("%s: value of type %s does not match allowed type(s) %s", path, jsonType(value), strings.Join(allowed, ", "))
}

func matchesType(name string, value any) bool {
	switch name {
	case "null":
		return value == nil
	case "boolean":
		_, ok := value.(bool)
		return ok
	case "string":
		_, ok := value.(string)
		return ok
	case "array":
		_, ok := value.([]any)
		return ok
	case "object":
		_, ok := value.(map[string]any)
		return ok
	case "number":
		_, ok := value.(float64)
		return ok
	case "integer":
		f, ok := value.(float64)
		return ok && !math.IsNaN(f) && !math.IsInf(f, 0) && math.Trunc(f) == f
	default:
		return true // Unknown type name: ignore rather than reject valid documents.
	}
}

func jsonType(value any) string {
	switch value.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case float64:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return fmt.Sprintf("%T", value)
	}
}

func resolveRef(root any, ref string) (any, error) {
	if !strings.HasPrefix(ref, "#/") {
		return nil, fmt.Errorf("unsupported $ref %q (only local JSON pointers are supported)", ref)
	}
	cur := root
	for _, token := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		token = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("$ref %q: cannot descend into non-object at %q", ref, token)
		}
		next, ok := obj[token]
		if !ok {
			return nil, fmt.Errorf("$ref %q: pointer not found at %q", ref, token)
		}
		cur = next
	}
	return cur, nil
}
