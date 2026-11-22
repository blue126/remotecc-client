package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/blue126/remotecc-client/internal/core/codes"
)

// Envelope holds the fields present in every CLI output line. Its JSON
// field names are the "required" list of docs/contracts/cli-output.schema.json;
// the contract test keeps the two equal.
type Envelope struct {
	SchemaVersion int        `json:"schema_version"`
	Code          codes.Code `json:"code"`
}

// encodeLine renders res as one newline-terminated JSON object: the
// envelope fields first, then res.Fields sorted by key. A field whose name
// equals an envelope field, ignoring case, or that cannot be marshaled is
// an error.
func encodeLine(res Result) ([]byte, error) {
	head, err := json.Marshal(Envelope{SchemaVersion: codes.SchemaVersion, Code: res.Code})
	if err != nil {
		return nil, fmt.Errorf("marshal envelope: %w", err)
	}
	var reserved map[string]json.RawMessage
	if err := json.Unmarshal(head, &reserved); err != nil {
		return nil, fmt.Errorf("decode envelope: %w", err)
	}
	keys := make([]string, 0, len(res.Fields))
	for k := range res.Fields {
		// Case-insensitive: encoding/json and other decoders match object
		// keys to fields without regard to case, so "Code" could be read
		// as the result code.
		for r := range reserved {
			if strings.EqualFold(k, r) {
				return nil, fmt.Errorf("field %q collides with the output envelope", k)
			}
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b bytes.Buffer
	b.Write(head[:len(head)-1]) // drop the closing brace
	for _, k := range keys {
		// The errors below name the field only: the underlying error text
		// may quote the value, and it ends up on stderr.
		kb, err := marshalPlain(k)
		if err != nil {
			return nil, fmt.Errorf("field name %q cannot be encoded as JSON", k)
		}
		vb, err := marshalPlain(res.Fields[k])
		if err != nil {
			return nil, fmt.Errorf("field %q cannot be encoded as JSON", k)
		}
		b.WriteByte(',')
		b.Write(kb)
		b.WriteByte(':')
		b.Write(vb)
	}
	b.WriteString("}\n")
	return b.Bytes(), nil
}

// marshalPlain is json.Marshal without HTML escaping, so that "<", ">" and
// "&" reach stdout as written, like in the generated contract files.
func marshalPlain(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}
