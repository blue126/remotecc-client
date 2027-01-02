package state

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"io"
	"maps"
	"math"
	"slices"
	"strconv"
)

// maxFileSize is the size limit of a state file in bytes. A size equal to it
// is legal.
const maxFileSize = 64 << 10

// schemaVersion is the schema version of every file this version writes.
const schemaVersion = 1

// SchemaVersion is the schema version of every file this version writes. A
// value read from a file of a higher one holds that one in its
// SchemaVersion: the file was written by a newer version of remotecc.
const SchemaVersion = schemaVersion

// object is a JSON object: the values as they are in the file, by unescaped
// name.
type object map[string]jsontext.Value

// parseObject decodes data as exactly one JSON object. The last of several
// equal names counts.
func parseObject(data []byte) (object, bool) {
	dec := jsontext.NewDecoder(bytes.NewReader(data),
		jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(false))
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != jsontext.KindBeginObject {
		return nil, false
	}
	o := object{}
	for dec.PeekKind() != jsontext.KindEndObject {
		tok, err := dec.ReadToken()
		if err != nil {
			return nil, false
		}
		name := tok.String()
		v, err := dec.ReadValue()
		if err != nil {
			return nil, false
		}
		o[name] = v.Clone()
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, false
	}
	if _, err := dec.ReadToken(); err != io.EOF {
		return nil, false
	}
	return o, true
}

// encode returns o as one line of JSON, names sorted and values unchanged.
func (o object) encode() jsontext.Value {
	out := []byte{'{'}
	for i, name := range slices.Sorted(maps.Keys(o)) {
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, quote(name)...)
		out = append(out, ':')
		out = append(out, o[name]...)
	}
	return append(out, '}')
}

// quote returns s, which is valid UTF-8, as a JSON string.
func quote(s string) jsontext.Value {
	out, err := jsontext.AppendQuote(nil, s)
	if err != nil {
		panic("state: string is not valid UTF-8")
	}
	return out
}

// text returns the string called name.
func (o object) text(name string) (string, bool) { return text(o[name]) }

func text(v jsontext.Value) (string, bool) {
	if v.Kind() != jsontext.KindString {
		return "", false
	}
	s, err := jsontext.AppendUnquote(nil, v)
	return string(s), err == nil
}

// flag returns the boolean called name.
func (o object) flag(name string) (value, ok bool) {
	switch o[name].Kind() {
	case jsontext.KindTrue:
		return true, true
	case jsontext.KindFalse:
		return false, true
	}
	return false, false
}

// integer returns the integer called name, at most the largest int. A number
// with a fraction or an exponent is not an integer, whatever its value.
func (o object) integer(name string) (int, bool) {
	digits := string(o[name])
	if len(digits) == 0 || len(digits) > 1 && digits[0] == '0' {
		return 0, false
	}
	for i := range len(digits) {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(digits)
	if err != nil {
		return math.MaxInt, true
	}
	return n, true
}

// object returns the object called name.
func (o object) object(name string) (object, bool) { return parseObject(o[name]) }

// texts returns the items of the array called name, all of them strings.
func (o object) texts(name string) ([]string, bool) {
	items, ok := o.array(name)
	if !ok {
		return nil, false
	}
	list := make([]string, len(items))
	for i, item := range items {
		if list[i], ok = text(item); !ok {
			return nil, false
		}
	}
	return list, true
}

// array returns the items of the array called name.
func (o object) array(name string) ([]jsontext.Value, bool) {
	if o[name].Kind() != jsontext.KindBeginArray {
		return nil, false
	}
	dec := jsontext.NewDecoder(bytes.NewReader(o[name]), jsontext.AllowDuplicateNames(true))
	if _, err := dec.ReadToken(); err != nil {
		return nil, false
	}
	items := []jsontext.Value{}
	for dec.PeekKind() != jsontext.KindEndArray {
		v, err := dec.ReadValue()
		if err != nil {
			return nil, false
		}
		items = append(items, v.Clone())
	}
	return items, true
}

// document is the content of a state file.
type document struct {
	// fields is nil when the content is not one JSON object.
	fields object
	// version is 0 when there is no valid schema version.
	version int
	// oversize content is corrupt, but still has a version.
	oversize bool
}

func parseDocument(data []byte) document {
	d := document{oversize: len(data) > maxFileSize}
	var ok bool
	if d.fields, ok = parseObject(data); ok {
		d.version, _ = d.fields.integer("schema_version")
	}
	return d
}

// newer reports whether the content must not be written over. That does not
// depend on anything but the version.
func (d document) newer() bool { return d.version > schemaVersion }

// readable reports whether the fields may be looked at.
func (d document) readable() bool { return d.version >= schemaVersion && !d.oversize }

// marshal returns v as one line of JSON.
func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}
