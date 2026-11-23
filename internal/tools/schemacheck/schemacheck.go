// Package schemacheck validates JSON instances against the generated bundle
// schema, offline. It is a test helper: it understands only the keywords
// genschema emits and fails on any other, so the schema cannot grow a
// constraint the tests silently ignore.
package schemacheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// integerText is the only accepted spelling of an integer: 1280.0 and 1e3
// are not integers in the manifest.
var integerText = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

// Error is a schema violation.
type Error struct {
	// Path locates the value, such as "$/endpoints/0/host".
	Path string
	// Keyword is the violated schema keyword.
	Keyword string
	// Msg explains the violation.
	Msg string
}

func (e *Error) Error() string { return e.Path + ": " + e.Keyword + ": " + e.Msg }

// Validate checks the JSON text inst against the JSON Schema text schema. A
// violation is an *Error; any other error means the input is unusable.
func Validate(schema, inst []byte) error {
	s, err := decode(schema)
	if err != nil {
		return fmt.Errorf("schema: %w", err)
	}
	v, err := decode(inst)
	if err != nil {
		return fmt.Errorf("instance: %w", err)
	}
	return validate(s, v, "$")
}

func decode(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("data after the JSON value")
	}
	return v, nil
}

func number(v any) (*big.Int, bool) {
	n, ok := v.(json.Number)
	if !ok || !integerText.MatchString(n.String()) {
		return nil, false
	}
	return new(big.Int).SetString(n.String(), 10)
}

func validate(schema, inst any, at string) error {
	s, ok := schema.(map[string]any)
	if !ok {
		return fmt.Errorf("%s: schema is %T, want object", at, schema)
	}
	fail := func(keyword, format string, a ...any) error {
		return &Error{Path: at, Keyword: keyword, Msg: fmt.Sprintf(format, a...)}
	}
	keys := make([]string, 0, len(s))
	for k := range s {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	// An unknown keyword must be reported even when the instance fails.
	for _, k := range keys {
		switch k {
		case "$schema", "$comment", "title", "description", "examples",
			"type", "properties", "required", "additionalProperties", "items",
			"const", "pattern", "maxLength", "minimum", "maximum", "minItems", "maxItems":
		default:
			return fmt.Errorf("%s: unknown schema keyword %q", at, k)
		}
	}

	var match bool
	switch s["type"] {
	case "object":
		_, match = inst.(map[string]any)
	case "array":
		_, match = inst.([]any)
	case "string":
		_, match = inst.(string)
	case "integer":
		_, match = number(inst)
	default:
		return fmt.Errorf("%s: unsupported type %v in schema", at, s["type"])
	}
	if !match {
		return fail("type", "value %v is not of type %v", inst, s["type"])
	}

	for _, k := range keys {
		v := s[k]
		switch k {
		case "const":
			if v != inst { // string or json.Number, compared as text
				return fail(k, "value %v is not the constant %v", inst, v)
			}
		case "pattern":
			text, _ := v.(string)
			re, err := regexp.Compile(text)
			if err != nil || text == "" {
				return fmt.Errorf("%s: bad pattern %v: %v", at, v, err)
			}
			if str, ok := inst.(string); ok && !re.MatchString(str) {
				return fail(k, "value %q does not match %s", str, text)
			}
		case "maxLength", "minItems", "maxItems", "minimum", "maximum":
			limit, ok := number(v)
			if !ok {
				return fmt.Errorf("%s: %s is %v, want an integer", at, k, v)
			}
			var got *big.Int
			switch x := inst.(type) {
			case string:
				got = big.NewInt(int64(utf8.RuneCountInString(x)))
			case []any:
				got = big.NewInt(int64(len(x)))
			default:
				got, _ = number(inst)
			}
			if got == nil {
				return fmt.Errorf("%s: %s does not apply to %T", at, k, inst)
			}
			cmp := got.Cmp(limit)
			if strings.HasPrefix(k, "min") && cmp < 0 || strings.HasPrefix(k, "max") && cmp > 0 {
				return fail(k, "%v is out of bounds (limit %v)", got, limit)
			}
		case "required":
			obj, isObj := inst.(map[string]any)
			list, isList := v.([]any)
			if !isObj || !isList {
				return fmt.Errorf("%s: misplaced required", at)
			}
			for _, r := range list {
				name, _ := r.(string)
				if _, ok := obj[name]; !ok {
					return fail(k, "field %q is missing", name)
				}
			}
		case "items":
			list, ok := inst.([]any)
			if !ok {
				return fmt.Errorf("%s: misplaced items", at)
			}
			for i, e := range list {
				if err := validate(v, e, fmt.Sprintf("%s/%d", at, i)); err != nil {
					return err
				}
			}
		case "properties":
			props, isProps := v.(map[string]any)
			obj, isObj := inst.(map[string]any)
			if !isProps || !isObj {
				return fmt.Errorf("%s: misplaced properties", at)
			}
			names := make([]string, 0, len(obj))
			for name := range obj {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				if sub, ok := props[name]; ok {
					if err := validate(sub, obj[name], at+"/"+name); err != nil {
						return err
					}
				}
			}
		case "additionalProperties":
			props, isProps := s["properties"].(map[string]any)
			obj, isObj := inst.(map[string]any)
			if v != false || !isProps || !isObj {
				return fmt.Errorf("%s: only additionalProperties: false on an object is supported", at)
			}
			names := make([]string, 0, len(obj))
			for name := range obj {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				if _, ok := props[name]; !ok {
					return &Error{Path: at + "/" + name, Keyword: k, Msg: "unknown field"}
				}
			}
		}
	}
	return nil
}
