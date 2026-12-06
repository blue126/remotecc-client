package bundle

import (
	"encoding/json/jsontext"
	"fmt"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// rule is the compiled form of one Go type and its Constraint.
type rule struct {
	typ     reflect.Type
	c       Constraint
	pattern *regexp.Regexp
	item    *rule       // of a slice
	fields  []fieldRule // of a struct
}

// fieldRule is one struct field.
type fieldRule struct {
	name     string
	index    int
	optional bool
	rule     *rule
}

// manifestRule is the rule of ManifestV3 under Constraints.
var manifestRule = sync.OnceValue(func() *rule {
	return newRule(reflect.TypeFor[ManifestV3](), Constraint{}, Constraints())
})

// newRule compiles a type. It panics when types and table do not match,
// which the package tests rule out.
func newRule(t reflect.Type, c Constraint, table []Constraint) *rule {
	r := &rule{typ: t, c: c}
	if c.Pattern != "" {
		r.pattern = regexp.MustCompile(c.Pattern)
	}
	switch t.Kind() {
	case reflect.String, reflect.Int:
	case reflect.Slice:
		r.item = newRule(t.Elem(), Constraint{}, table)
	case reflect.Struct:
		for i := range t.NumField() {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			ft, optional := f.Type, f.Type.Kind() == reflect.Pointer
			if optional {
				ft = ft.Elem()
			}
			r.fields = append(r.fields, fieldRule{name, i, optional, newRule(ft, constraintOf(table, t.Name(), name), table)})
		}
	default:
		panic(fmt.Sprintf("bundle: unsupported manifest type %s", t))
	}
	return r
}

func constraintOf(table []Constraint, object, field string) Constraint {
	for _, c := range table {
		if c.Object == object && c.Field == field {
			return c
		}
	}
	panic(fmt.Sprintf("bundle: no constraint for %s.%s", object, field))
}

// decodeManifest is layer 5: it checks root against the manifest types and
// the constraint table and returns the typed manifest.
func decodeManifest(root *value) (*ManifestV3, *Error) {
	var m ManifestV3
	if err := manifestRule().decode(root, reflect.ValueOf(&m).Elem(), ""); err != nil {
		return nil, err
	}
	return &m, nil
}

// decode checks v and stores it in dst. where is the contract name of the
// value, "" for the manifest itself.
func (r *rule) decode(v *value, dst reflect.Value, where string) *Error {
	bad := func(reason string) *Error {
		if where == "" {
			return invalidManifest(LayerSchema, FileManifest, reason)
		}
		return invalidManifest(LayerSchema, where, reason)
	}
	switch r.typ.Kind() {
	case reflect.String:
		if v.kind != jsontext.KindString {
			return bad("not a string")
		}
		if reason := r.checkString(v.text); reason != "" {
			return bad(reason)
		}
		dst.SetString(v.text)

	case reflect.Int:
		if v.kind != jsontext.KindNumber || !integerText.MatchString(v.text) {
			return bad("not an integer")
		}
		n, err := strconv.Atoi(v.text)
		if err != nil {
			return bad("out of range")
		}
		if reason := r.checkInt(n); reason != "" {
			return bad(reason)
		}
		dst.SetInt(int64(n))

	case reflect.Slice:
		if v.kind != jsontext.KindBeginArray {
			return bad("not an array")
		}
		if n := len(v.items); r.c.MinItems != nil && n < *r.c.MinItems || r.c.MaxItems != nil && n > *r.c.MaxItems {
			return bad("wrong number of items")
		}
		list := reflect.MakeSlice(r.typ, len(v.items), len(v.items))
		for i, item := range v.items {
			if err := r.item.decode(item, list.Index(i), where); err != nil {
				return err
			}
		}
		dst.Set(list)

	case reflect.Struct:
		if v.kind != jsontext.KindBeginObject {
			return bad("not an object")
		}
		known := 0
		for _, f := range r.fields {
			name := f.name
			if where != "" {
				name = where + "." + name
			}
			member, ok := v.members[f.name]
			if !ok {
				if !f.optional {
					return invalidManifest(LayerSchema, name, "missing")
				}
				continue
			}
			known++
			field := dst.Field(f.index)
			if f.optional {
				field.Set(reflect.New(f.rule.typ))
				field = field.Elem()
			}
			if err := f.rule.decode(member, field, name); err != nil {
				return err
			}
		}
		if len(v.members) != known {
			return bad("unknown field")
		}
	}
	return nil
}

func (r *rule) checkString(s string) string {
	if r.c.Const != nil && r.c.Const != any(s) {
		return "not the required value"
	}
	if r.pattern != nil && (strings.ContainsFunc(s, unicode.IsControl) || !r.pattern.MatchString(s)) {
		return "wrong format"
	}
	if r.c.MaxLength != 0 && utf8.RuneCountInString(s) > r.c.MaxLength {
		return "too long"
	}
	return ""
}

func (r *rule) checkInt(n int) string {
	if r.c.Const != nil && r.c.Const != any(n) {
		return "not the required value"
	}
	if r.c.Minimum != nil && n < *r.c.Minimum || r.c.Maximum != nil && n > *r.c.Maximum {
		return "out of range"
	}
	return ""
}
