package schemacheck

import (
	"errors"
	"strings"
	"testing"
)

// doc is a schema that uses every supported keyword.
const doc = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$comment": "test",
  "title": "t",
  "description": "d",
  "anyOf": [{"$ref": "#/$defs/msg"}, {"$ref": "#/$defs/other"}],
  "$defs": {
    "msg": {
      "type": "object",
      "properties": {
        "kind": {"type": "string", "enum": ["a", "b"]},
        "id": {"type": ["string", "null"], "pattern": "^[a-z]{1,3}$"},
        "flag": {"type": "boolean"},
        "n": {"type": "integer", "minimum": 1, "maximum": 3},
        "list": {"type": "array", "items": {"type": "string", "maxLength": 2}, "minItems": 1, "maxItems": 2},
        "body": {"type": ["object", "null"]},
        "map": {"type": "object", "propertyNames": {"type": "string", "pattern": "^[a-z]+$"}, "additionalProperties": {"type": "string", "maxLength": 2}},
        "mixed": {"type": "object", "properties": {"n": {"type": "integer"}}, "additionalProperties": {"type": "boolean"}}
      },
      "required": ["kind", "id"],
      "additionalProperties": true,
      "allOf": [
        {
          "if": {"properties": {"kind": {"const": "a"}, "body": {"type": "object"}}, "required": ["kind", "body"]},
          "then": {"properties": {"body": {"$ref": "#/$defs/body_a"}}}
        }
      ]
    },
    "body_a": {
      "type": "object",
      "properties": {"x": {"type": "string"}},
      "required": ["x"],
      "additionalProperties": false
    },
    "other": {"type": "object", "properties": {"v": {"const": "1"}}, "required": ["v"], "additionalProperties": true}
  },
  "examples": [{"kind": "a", "id": null}]
}`

func TestAccepts(t *testing.T) {
	for _, inst := range []string{
		`{"kind":"a","id":null}`,
		`{"kind":"b","id":"abc","flag":false,"n":3,"list":["xy"],"body":null,"extra":[1]}`,
		`{"kind":"a","id":"x","body":{"x":"1"}}`,
		`{"kind":"b","id":"x","body":{"y":1}}`, // the condition is for kind a
		`{"kind":"a","id":"x","body":null}`,    // the condition needs an object
		`{"v":"1"}`,
		`{"kind":"a","id":null,"map":{}}`,
		`{"kind":"a","id":null,"map":{"ab":"xy","c":""}}`,
		`{"kind":"a","id":null,"mixed":{"n":1,"x":true}}`,
	} {
		if err := Validate([]byte(doc), []byte(inst)); err != nil {
			t.Errorf("%s: %v", inst, err)
		}
	}
	if err := ValidateDef([]byte(doc), "body_a", []byte(`{"x":"1"}`)); err != nil {
		t.Errorf("definition: %v", err)
	}
}

func TestRejects(t *testing.T) {
	for _, tc := range []struct{ def, inst, path, keyword string }{
		{"msg", `{"kind":"c","id":null}`, "$/kind", "enum"},
		{"msg", `{"kind":"a","id":1}`, "$/id", "type"},
		{"msg", `{"kind":"a","id":"abcd"}`, "$/id", "pattern"},
		{"msg", `{"kind":"a","id":null,"flag":"true"}`, "$/flag", "type"},
		{"msg", `{"kind":"a","id":null,"flag":null}`, "$/flag", "type"},
		{"msg", `{"kind":"a","id":null,"n":1.0}`, "$/n", "type"},
		{"msg", `{"kind":"a","id":null,"n":4}`, "$/n", "maximum"},
		{"msg", `{"kind":"a","id":null,"n":0}`, "$/n", "minimum"},
		{"msg", `{"kind":"a","id":null,"list":[]}`, "$/list", "minItems"},
		{"msg", `{"kind":"a","id":null,"list":["a","b","c"]}`, "$/list", "maxItems"},
		{"msg", `{"kind":"a","id":null,"list":["abc"]}`, "$/list/0", "maxLength"},
		{"msg", `{"kind":"a","id":null,"body":[]}`, "$/body", "type"},
		{"msg", `{"kind":"a"}`, "$", "required"},
		{"msg", `{"kind":"a","id":null,"body":{}}`, "$/body", "required"},
		{"msg", `{"kind":"a","id":null,"body":{"x":"1","y":"2"}}`, "$/body/y", "additionalProperties"},
		{"other", `{"v":"2"}`, "$/v", "const"},
		{"msg", `{"kind":"a","id":null,"map":{"ab":"xyz"}}`, "$/map/ab", "maxLength"},
		{"msg", `{"kind":"a","id":null,"map":{"ab":1}}`, "$/map/ab", "type"},
		{"msg", `{"kind":"a","id":null,"map":{"Ab":"x"}}`, "$/map/Ab", "propertyNames"},
		{"msg", `{"kind":"a","id":null,"map":{"":"x"}}`, "$/map/", "propertyNames"},
		{"msg", `{"kind":"a","id":null,"map":{"a/b":"x"}}`, "$/map/a~1b", "propertyNames"},
		{"msg", `{"kind":"a","id":null,"map":{"ab":"x","a~b":"x"}}`, "$/map/a~0b", "propertyNames"},
		{"msg", `{"kind":"a","id":null,"body":{"x":"1","y/~":"2"}}`, "$/body/y~1~0", "additionalProperties"},
		{"msg", `{"kind":"a","id":null,"map":[]}`, "$/map", "type"},
		{"msg", `{"kind":"a","id":null,"mixed":{"n":true}}`, "$/mixed/n", "type"},
		{"msg", `{"kind":"a","id":null,"mixed":{"n":1,"x":1}}`, "$/mixed/x", "type"},
		{"", `{"kind":"c","id":null}`, "$", "anyOf"},
		{"", `[]`, "$", "anyOf"},
	} {
		err := ValidateDef([]byte(doc), tc.def, []byte(tc.inst))
		var ve *Error
		if !errors.As(err, &ve) || ve.Path != tc.path || ve.Keyword != tc.keyword {
			t.Errorf("%s against %q: error = %v, want %s at %s", tc.inst, tc.def, err, tc.keyword, tc.path)
		}
	}
}

// TestRejectsBadSchemas covers keywords the validator does not know and
// known keywords it cannot apply, also where no instance reaches them.
func TestRejectsBadSchemas(t *testing.T) {
	for _, tc := range []struct{ old, new, want string }{
		{`"maxLength": 2`, `"minLength": 2`, "unknown schema keyword"},
		{`"$ref": "#/$defs/body_a"`, `"$ref": "other.json"`, "only references"},
		{`"$ref": "#/$defs/body_a"`, `"$ref": "#/$defs/missing"`, "unresolved reference"},
		{`"type": "boolean"`, `"type": "boolean", "pattern": "^x$"`, "does not apply"},
		{`"type": "boolean"`, `"type": "number"`, "unsupported type"},
		{`"type": ["string", "null"]`, `"type": ["string", "string"]`, "unsupported type"},
		{`"if": `, `"else": {}, "if": `, "unknown schema keyword"},
		{`"additionalProperties": true,
      "allOf"`, `"additionalProperties": "yes",
      "allOf"`, "neither a boolean nor a schema"},
		{`"additionalProperties": {"type": "string", "maxLength": 2}`, `"additionalProperties": {"type": "string", "minLength": 2}`, "unknown schema keyword"},
		{`"propertyNames": {"type": "string", "pattern": "^[a-z]+$"}`, `"propertyNames": {"type": "string", "format": "email"}`, "unknown schema keyword"},
		{`"propertyNames": {"type": "string", "pattern": "^[a-z]+$"}`, `"propertyNames": "^[a-z]+$"`, "want object"},
		{`"type": "boolean"`, `"type": "boolean", "propertyNames": {}`, "does not apply"},
		{`"enum": ["a", "b"]`, `"enum": []`, "enum"},
		{`"properties": {"x": {"type": "string"}}`, `"properties": {"x": {"type": "string", "oneOf": [{}]}}`, "unknown schema keyword"},
	} {
		schema := strings.Replace(doc, tc.old, tc.new, 1)
		if schema == doc {
			t.Fatalf("%s: replacement did not apply", tc.new)
		}
		err := Validate([]byte(schema), []byte(`{"kind":"a","id":"x","body":{"x":"1"}}`))
		var ve *Error
		if err == nil || errors.As(err, &ve) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want a schema error naming %q", tc.new, err, tc.want)
		}
	}
	thenOnly := strings.Replace(doc, `"if": {"properties": {"kind": {"const": "a"}, "body": {"type": "object"}}, "required": ["kind", "body"]},`, "", 1)
	if err := Validate([]byte(thenOnly), []byte(`{"v":"1"}`)); err == nil || !strings.Contains(err.Error(), "then without if") {
		t.Errorf("then without if: error = %v", err)
	}
	// No instance reaches the broken reference of the condition of kind a.
	unreached := strings.Replace(doc, `"$ref": "#/$defs/body_a"`, `"$ref": "#/$defs/missing"`, 1)
	if err := ValidateDef([]byte(unreached), "other", []byte(`{"v":"1"}`)); err == nil || !strings.Contains(err.Error(), "unresolved reference") {
		t.Errorf("unreached broken reference: error = %v", err)
	}
	if err := ValidateDef([]byte(doc), "missing", []byte(`{}`)); err == nil || !strings.Contains(err.Error(), "unresolved") {
		t.Errorf("missing definition: error = %v", err)
	}
}
