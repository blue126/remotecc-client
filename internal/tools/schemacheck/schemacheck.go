// Package schemacheck validates JSON instances against the schemas genschema
// generates, offline. It is a test helper: it understands only the keywords
// genschema emits and fails on any other, anywhere in the schema, so a schema
// cannot grow a constraint the tests silently ignore.
package schemacheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"
)

// integerText is the only accepted spelling of an integer: 1280.0 and 1e3
// are not integers in the manifest.
var integerText = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

// defsPrefix starts every supported $ref.
const defsPrefix = "#/$defs/"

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
	return ValidateDef(schema, "", inst)
}

// ValidateDef is Validate against the definition def of schema's $defs, or
// against the whole schema when def is empty. References resolve in the
// whole schema.
func ValidateDef(schema []byte, def string, inst []byte) error {
	s, err := decode(schema)
	if err != nil {
		return fmt.Errorf("schema: %w", err)
	}
	v, err := decode(inst)
	if err != nil {
		return fmt.Errorf("instance: %w", err)
	}
	root, ok := s.(map[string]any)
	if !ok {
		return errors.New("schema: not an object")
	}
	defs, _ := root["$defs"].(map[string]any)
	if err := check(root, "#", defs); err != nil {
		return fmt.Errorf("schema: %w", err)
	}
	c := checker{root: root}
	target := any(root)
	if def != "" {
		if target, err = c.resolve(defsPrefix + def); err != nil {
			return fmt.Errorf("schema: %w", err)
		}
	}
	return c.validate(target, v, "$")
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

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// appliesTo lists, for keywords that constrain one type of value, that
// type. A schema with a single type must not use a keyword of another.
var appliesTo = map[string]string{
	"properties": "object", "required": "object", "additionalProperties": "object", "propertyNames": "object",
	"items": "array", "minItems": "array", "maxItems": "array",
	"pattern": "string", "maxLength": "string",
	"minimum": "integer", "maximum": "integer",
}

var knownTypes = []string{"object", "array", "string", "integer", "boolean", "null"}

// typeList returns the types a type keyword names.
func typeList(v any) ([]string, bool) {
	switch t := v.(type) {
	case string:
		return []string{t}, slices.Contains(knownTypes, t)
	case []any:
		var list []string
		for _, e := range t {
			name, ok := e.(string)
			if !ok || !slices.Contains(knownTypes, name) || slices.Contains(list, name) {
				return nil, false
			}
			list = append(list, name)
		}
		return list, len(list) > 0
	}
	return nil, false
}

// check walks the whole schema s at the JSON pointer at and reports unknown
// keywords, malformed values of known ones and references that defs, the
// definitions of the document, cannot resolve, whether or not an instance
// ever reaches them.
func check(s map[string]any, at string, defs map[string]any) error {
	sub := func(v any, where string) error {
		m, ok := v.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: schema is %T, want object", where, v)
		}
		return check(m, where, defs)
	}
	var types []string
	if t, ok := s["type"]; ok {
		var valid bool
		if types, valid = typeList(t); !valid {
			return fmt.Errorf("%s: unsupported type %v", at, t)
		}
	}
	for _, k := range sortedKeys(s) {
		v := s[k]
		where := at + "/" + k
		if want, ok := appliesTo[k]; ok && len(types) > 0 && !slices.Contains(types, want) {
			return fmt.Errorf("%s: %s does not apply to type %v", at, k, types)
		}
		switch k {
		case "$schema", "$comment", "title", "description", "examples", "type":
		case "const":
			switch v.(type) {
			case string, json.Number, bool, nil:
			default:
				return fmt.Errorf("%s: only a scalar const is supported", where)
			}
		case "enum":
			list, ok := v.([]any)
			if !ok || len(list) == 0 {
				return fmt.Errorf("%s: enum is not a non-empty array", where)
			}
			for _, e := range list {
				if _, ok := e.(string); !ok {
					return fmt.Errorf("%s: only string enum values are supported", where)
				}
			}
		case "pattern":
			text, _ := v.(string)
			if _, err := regexp.Compile(text); err != nil || text == "" {
				return fmt.Errorf("%s: bad pattern %v: %v", where, v, err)
			}
		case "maxLength", "minItems", "maxItems", "minimum", "maximum":
			if _, ok := number(v); !ok {
				return fmt.Errorf("%s: %v is not an integer", where, v)
			}
		case "required":
			list, ok := v.([]any)
			if !ok {
				return fmt.Errorf("%s: required is not an array", where)
			}
			for _, e := range list {
				if _, ok := e.(string); !ok {
					return fmt.Errorf("%s: required holds a non-string", where)
				}
			}
		case "additionalProperties":
			if _, isSchema := v.(map[string]any); isSchema {
				if err := sub(v, where); err != nil {
					return err
				}
				continue
			}
			b, ok := v.(bool)
			if !ok {
				return fmt.Errorf("%s: additionalProperties is neither a boolean nor a schema", where)
			}
			if _, has := s["properties"]; !b && !has {
				return fmt.Errorf("%s: additionalProperties: false needs properties", where)
			}
		case "properties", "$defs":
			m, ok := v.(map[string]any)
			if !ok {
				return fmt.Errorf("%s: %s is not an object", where, k)
			}
			for _, name := range sortedKeys(m) {
				if err := sub(m[name], where+"/"+escape(name)); err != nil {
					return err
				}
			}
		case "items", "if", "then", "propertyNames":
			if k == "then" {
				if _, ok := s["if"]; !ok {
					return fmt.Errorf("%s: then without if", where)
				}
			}
			if err := sub(v, where); err != nil {
				return err
			}
		case "allOf", "anyOf":
			list, ok := v.([]any)
			if !ok || len(list) == 0 {
				return fmt.Errorf("%s: %s is not a non-empty array", where, k)
			}
			for i, e := range list {
				if err := sub(e, fmt.Sprintf("%s/%d", where, i)); err != nil {
					return err
				}
			}
		case "$ref":
			text, _ := v.(string)
			name, ok := strings.CutPrefix(text, defsPrefix)
			if !ok || name == "" || strings.ContainsAny(name, "/~") {
				return fmt.Errorf("%s: only references to %s<name> are supported, not %v", where, defsPrefix, v)
			}
			if _, ok := defs[name].(map[string]any); !ok {
				return fmt.Errorf("%s: unresolved reference %s", where, text)
			}
		default:
			return fmt.Errorf("%s: unknown schema keyword %q", at, k)
		}
	}
	return nil
}

// escape returns a member name as a JSON Pointer reference token, so that
// a path stays unambiguous whatever the names hold.
func escape(name string) string {
	return strings.NewReplacer("~", "~0", "/", "~1").Replace(name)
}

// checker validates instances against one checked schema document.
type checker struct {
	root  map[string]any
	depth int
}

func (c *checker) resolve(ref string) (map[string]any, error) {
	name, _ := strings.CutPrefix(ref, defsPrefix)
	defs, _ := c.root["$defs"].(map[string]any)
	s, ok := defs[name].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("unresolved reference %s", ref)
	}
	return s, nil
}

// hasType reports whether inst is of the JSON type name.
func hasType(inst any, name string) bool {
	switch name {
	case "object":
		_, ok := inst.(map[string]any)
		return ok
	case "array":
		_, ok := inst.([]any)
		return ok
	case "string":
		_, ok := inst.(string)
		return ok
	case "integer":
		_, ok := number(inst)
		return ok
	case "boolean":
		_, ok := inst.(bool)
		return ok
	case "null":
		return inst == nil
	}
	return false
}

// validate checks inst against schema s, which check has accepted. Keywords
// that constrain one type of value ignore values of other types, as in JSON
// Schema; with a single type, check has made sure they fit it.
func (c *checker) validate(schema, inst any, at string) error {
	s := schema.(map[string]any)
	c.depth++
	defer func() { c.depth-- }()
	if c.depth > 64 {
		return fmt.Errorf("%s: references nest too deep", at)
	}
	fail := func(keyword, format string, a ...any) error {
		return &Error{Path: at, Keyword: keyword, Msg: fmt.Sprintf(format, a...)}
	}

	if t, ok := s["type"]; ok {
		types, _ := typeList(t)
		if !slices.ContainsFunc(types, func(name string) bool { return hasType(inst, name) }) {
			return fail("type", "value %v is not of type %v", inst, t)
		}
	}

	obj, isObj := inst.(map[string]any)
	for _, k := range sortedKeys(s) {
		v := s[k]
		switch k {
		case "const":
			if v != inst { // scalars; numbers compared as text
				return fail(k, "value %v is not the constant %v", inst, v)
			}
		case "enum":
			if !slices.Contains(v.([]any), inst) {
				return fail(k, "value %v is not one of %v", inst, v)
			}
		case "pattern":
			if str, ok := inst.(string); ok && !regexp.MustCompile(v.(string)).MatchString(str) {
				return fail(k, "value %q does not match %s", str, v)
			}
		case "maxLength", "minItems", "maxItems", "minimum", "maximum":
			limit, _ := number(v)
			var got *big.Int
			switch x := inst.(type) {
			case string:
				if k == "maxLength" {
					got = big.NewInt(int64(utf8.RuneCountInString(x)))
				}
			case []any:
				if k == "minItems" || k == "maxItems" {
					got = big.NewInt(int64(len(x)))
				}
			case json.Number:
				if k == "minimum" || k == "maximum" {
					got, _ = number(inst)
				}
			}
			if got == nil {
				continue
			}
			cmp := got.Cmp(limit)
			if strings.HasPrefix(k, "min") && cmp < 0 || strings.HasPrefix(k, "max") && cmp > 0 {
				return fail(k, "%v is out of bounds (limit %v)", got, limit)
			}
		case "required":
			if !isObj {
				continue
			}
			for _, r := range v.([]any) {
				if _, ok := obj[r.(string)]; !ok {
					return fail(k, "field %q is missing", r)
				}
			}
		case "items":
			list, ok := inst.([]any)
			if !ok {
				continue
			}
			for i, e := range list {
				if err := c.validate(v, e, fmt.Sprintf("%s/%d", at, i)); err != nil {
					return err
				}
			}
		case "properties":
			if !isObj {
				continue
			}
			props := v.(map[string]any)
			for _, name := range sortedKeys(obj) {
				if sub, ok := props[name]; ok {
					if err := c.validate(sub, obj[name], at+"/"+escape(name)); err != nil {
						return err
					}
				}
			}
		case "additionalProperties":
			if !isObj || v == true {
				continue
			}
			props, _ := s["properties"].(map[string]any)
			for _, name := range sortedKeys(obj) {
				if _, ok := props[name]; ok {
					continue
				}
				if v == false {
					return &Error{Path: at + "/" + escape(name), Keyword: k, Msg: "unknown field"}
				}
				if err := c.validate(v, obj[name], at+"/"+escape(name)); err != nil {
					return err
				}
			}
		case "propertyNames":
			if !isObj {
				continue
			}
			for _, name := range sortedKeys(obj) {
				err := c.validate(v, name, at+"/"+escape(name))
				var ve *Error
				if errors.As(err, &ve) {
					return &Error{Path: at + "/" + escape(name), Keyword: k, Msg: "name " + ve.Keyword + ": " + ve.Msg}
				}
				if err != nil {
					return err
				}
			}
		case "$ref":
			target, err := c.resolve(v.(string))
			if err != nil {
				return fmt.Errorf("%s: %w", at, err)
			}
			if err := c.validate(target, inst, at); err != nil {
				return err
			}
		case "allOf":
			for _, sub := range v.([]any) {
				if err := c.validate(sub, inst, at); err != nil {
					return err
				}
			}
		case "anyOf":
			matched := false
			for _, sub := range v.([]any) {
				err := c.validate(sub, inst, at)
				var ve *Error
				if err != nil && !errors.As(err, &ve) {
					return err
				}
				if err == nil {
					matched = true
					break
				}
			}
			if !matched {
				return fail(k, "value matches none of the alternatives")
			}
		case "if":
			err := c.validate(v, inst, at)
			var ve *Error
			if err != nil && !errors.As(err, &ve) {
				return err
			}
			if then, ok := s["then"]; ok && err == nil {
				if err := c.validate(then, inst, at); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
