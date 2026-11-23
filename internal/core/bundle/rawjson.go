package bundle

import (
	"bytes"
	"encoding/json/jsontext"
	"io"
	"regexp"
	"strconv"
)

// integerText is the only spelling of an integer in the manifest.
var integerText = regexp.MustCompile(`^-?(?:0|[1-9][0-9]*)$`)

// value is a JSON value whose text was copied out of the decoder.
type value struct {
	kind jsontext.Kind
	// text is the unescaped text of a string, the literal of a number.
	text    string
	items   []*value          // of an array
	members map[string]*value // of an object
}

// parseJSON is the first half of layer 4: exactly one JSON object, strict.
// jsontext rejects duplicate names after unescaping, unpaired surrogates,
// invalid UTF-8, a byte order mark and nesting beyond 10000 levels.
func parseJSON(raw []byte) (*value, *Error) {
	dec := jsontext.NewDecoder(bytes.NewReader(raw),
		jsontext.AllowDuplicateNames(false), jsontext.AllowInvalidUTF8(false))
	root, err := readValue(dec)
	if err != nil {
		return nil, invalidManifest(LayerRawJSON, FileManifest, "not strict JSON")
	}
	if root.kind != jsontext.KindBeginObject {
		return nil, invalidManifest(LayerRawJSON, FileManifest, "not a JSON object")
	}
	if _, err := dec.ReadToken(); err != io.EOF {
		return nil, invalidManifest(LayerRawJSON, FileManifest, "data after the JSON object")
	}
	return root, nil
}

func readValue(dec *jsontext.Decoder) (*value, error) {
	tok, err := dec.ReadToken()
	if err != nil {
		return nil, err
	}
	v := &value{kind: tok.Kind()}
	switch v.kind {
	case jsontext.KindString, jsontext.KindNumber:
		v.text = tok.String() // a copy; the token dies with the next read
	case jsontext.KindBeginArray:
		for dec.PeekKind() != jsontext.KindEndArray {
			item, err := readValue(dec)
			if err != nil {
				return nil, err
			}
			v.items = append(v.items, item)
		}
		_, err = dec.ReadToken()
	case jsontext.KindBeginObject:
		v.members = map[string]*value{}
		for dec.PeekKind() != jsontext.KindEndObject {
			tok, err := dec.ReadToken()
			if err != nil {
				return nil, err
			}
			name := tok.String()
			if v.members[name], err = readValue(dec); err != nil {
				return nil, err
			}
		}
		_, err = dec.ReadToken()
	}
	return v, err
}

// checkVersion is the second half of layer 4. The number is judged by its
// text, so its size and spelling cannot be lost in a conversion.
func checkVersion(root *value) *Error {
	const field = "schema_version"
	v := root.members[field]
	switch {
	case v == nil:
		return invalidManifest(LayerRawJSON, field, "missing")
	case v.kind != jsontext.KindNumber || !integerText.MatchString(v.text):
		return invalidManifest(LayerRawJSON, field, "not an integer")
	case v.text != strconv.Itoa(SchemaVersion):
		return unsupportedManifest(field)
	}
	return nil
}
