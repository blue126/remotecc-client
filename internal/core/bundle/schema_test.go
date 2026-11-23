package bundle

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/tools/schemacheck"
)

// object is a manifest as untyped JSON, for edits the Go types forbid.
type object = map[string]any

func manifestObject(t testing.TB) object {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(newDraft(t).manifest(t)))
	dec.UseNumber()
	var o object
	if err := dec.Decode(&o); err != nil {
		t.Fatal(err)
	}
	return o
}

// holder returns the JSON object of a constraint's Go type.
func holder(t testing.TB, root object, goType string) object {
	t.Helper()
	switch goType {
	case "ManifestV3":
		return root
	case "Endpoint":
		return root["endpoints"].([]any)[0].(object)
	case "FilesSHA256":
		return root["files_sha256"].(object)
	}
	t.Fatalf("unknown object %s", goType)
	return nil
}

// layer5 runs layer 5 alone on a text that passes the raw JSON checks, and
// requires the published schema to agree.
func layer5(t testing.TB, text string) (*ManifestV3, *Error) {
	t.Helper()
	root, err := parseJSON([]byte(text))
	if err != nil {
		t.Fatalf("not strict JSON: %v", err)
	}
	m, err := decodeManifest(root)
	schemaErr := schemacheck.Validate(publishedSchema(t), []byte(text))
	var violation *schemacheck.Error
	if schemaErr != nil && !errors.As(schemaErr, &violation) {
		t.Fatalf("schemacheck: %v", schemaErr)
	}
	if (err == nil) != (schemaErr == nil) {
		t.Errorf("layer 5 says %v, the schema says %v", err, schemaErr)
	}
	if err != nil && (m != nil || err.Layer != LayerSchema || err.Code != codes.ManifestInvalid) {
		t.Errorf("error = %+v with manifest %v", *err, m != nil)
	}
	return m, err
}

func publishedSchema(t testing.TB) []byte {
	return readFile(t, "../../../docs/contracts/bundle-v3.schema.json")
}

// TestEveryConstraintIsEnforced breaks every entry of the constraint table,
// one attribute at a time, and every rule that comes from the Go types.
func TestEveryConstraintIsEnforced(t *testing.T) {
	if _, err := layer5(t, encodeManifest(t, manifestObject(t))); err != nil {
		t.Fatalf("the base manifest is rejected: %v", err)
	}
	host254 := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 57) + ".test"
	if len(host254) != 254 {
		t.Fatal(len(host254))
	}
	for _, c := range Constraints() {
		where := map[string]string{"ManifestV3": "", "Endpoint": "endpoints.", "FilesSHA256": "files_sha256."}[c.Object] + c.Field
		base := holder(t, manifestObject(t), c.Object)[c.Field]
		set := func(v any) string {
			root := manifestObject(t)
			holder(t, root, c.Object)[c.Field] = v
			return encodeManifest(t, root)
		}
		reject := func(what string, v any) {
			t.Helper()
			if _, err := layer5(t, set(v)); err == nil || err.Where != where {
				t.Errorf("%s, %s: %v", where, what, err)
			}
		}
		accept := func(what string, v any) {
			t.Helper()
			if _, err := layer5(t, set(v)); err != nil {
				t.Errorf("%s, %s: %v", where, what, err)
			}
		}

		// From the type.
		reject("null", nil)
		reject("boolean", true)
		wrong := map[reflect.Kind][]any{
			reflect.String:  {json.Number("1"), []any{}, object{}},
			reflect.Float64: {"1", []any{}, object{}},
			reflect.Slice:   {"1", json.Number("1"), object{}},
			reflect.Map:     {"1", json.Number("1"), []any{}},
		}
		kind := reflect.TypeOf(base).Kind()
		if _, isNumber := base.(json.Number); isNumber {
			kind = reflect.Float64
			for _, text := range []string{"1280.0", "128e1", "1.28e3", "1280.5", strings.Repeat("9", 41), "-" + strings.Repeat("9", 41)} {
				reject(text, json.Number(text))
			}
			if text := string(base.(json.Number)); c.Const != nil {
				reject(text+".0", json.Number(text+".0"))
			}
		}
		for _, v := range wrong[kind] {
			reject("wrong type", v)
		}
		root := manifestObject(t)
		delete(holder(t, root, c.Object), c.Field)
		_, err := layer5(t, encodeManifest(t, root))
		if optional := c.Field == "mtu"; optional != (err == nil) || err != nil && (err.Where != where || err.Reason != "missing") {
			t.Errorf("%s, missing: %v", where, err)
		}

		// From the table.
		switch k := c.Const.(type) {
		case nil:
		case int:
			reject("const", json.Number(strconv.Itoa(k+1)))
			reject("const", json.Number(strconv.Itoa(-k)))
		case string:
			reject("const", k+"x")
			reject("const", k[:len(k)-1])
			reject("const", k+"\n")
			reject("const", "")
		default:
			t.Errorf("%s: no test for const %T", where, k)
		}
		if c.Pattern != "" {
			for _, v := range []string{"", base.(string) + "\n", "\n" + base.(string), base.(string) + "\x00", base.(string) + "!", marker + "_"} {
				reject("pattern", v)
			}
		}
		if c.MaxLength != 0 {
			if c.MaxLength != len(host254)-1 {
				t.Errorf("%s: no sample for length %d", where, c.MaxLength)
			}
			accept("length", host254[1:])
			reject("length", host254)
		}
		if c.Minimum != nil {
			accept("minimum", json.Number(strconv.Itoa(*c.Minimum)))
			reject("minimum", json.Number(strconv.Itoa(*c.Minimum-1)))
			reject("minimum", json.Number("-"+strconv.Itoa(*c.Minimum)))
		}
		if c.Maximum != nil {
			accept("maximum", json.Number(strconv.Itoa(*c.Maximum)))
			reject("maximum", json.Number(strconv.Itoa(*c.Maximum+1)))
		}
		items := func(n int) any {
			list := []any{}
			for range n {
				list = append(list, object{"name": "n", "host": "a.test"})
			}
			return list
		}
		if c.MinItems != nil {
			accept("items", items(*c.MinItems))
			reject("items", items(*c.MinItems-1))
		}
		if c.MaxItems != nil {
			accept("items", items(*c.MaxItems))
			reject("items", items(*c.MaxItems+1))
		}
		if kind == reflect.Slice {
			reject("item type", []any{"x"})
			reject("item null", []any{nil})
		}
	}
}

func TestClosedObjects(t *testing.T) {
	for _, goType := range []string{"ManifestV3", "Endpoint", "FilesSHA256"} {
		for _, field := range []string{marker, "", "Name", "SCHEMA_VERSION", "Wg.Key", "host "} {
			root := manifestObject(t)
			holder(t, root, goType)[field] = "x"
			_, err := layer5(t, encodeManifest(t, root))
			if err == nil || err.Reason != "unknown field" || strings.Contains(err.Error(), marker) {
				t.Errorf("%s with %q: %v", goType, field, err)
			}
		}
	}
	// The same through Open, with the second endpoint.
	runCases(t, []ruleCase{
		{"root", LayerSchema, codes.ManifestInvalid, func(d *draft) { d.editRaw = replace(t, `"schema_version"`, `"`+marker+`": 1, "schema_version"`) }},
		{"second endpoint", LayerSchema, codes.ManifestInvalid, func(d *draft) {
			d.editRaw = replace(t, `"host": "203.0.113.30"`, `"host": "203.0.113.30", "port": 1`)
		}},
		{"files_sha256", LayerSchema, codes.ManifestInvalid, func(d *draft) { d.editRaw = replace(t, `"wg.key": "`, `"manifest.json": "x", "wg.key": "`) }},
		{"null mtu", LayerSchema, codes.ManifestInvalid, func(d *draft) { d.editRaw = replace(t, `"mtu": 1420`, `"mtu": null`) }},
		{"no mtu", 0, codes.OK, func(d *draft) { d.m.MTU = nil }},
		{"missing field", LayerSchema, codes.ManifestInvalid, func(d *draft) { d.editRaw = replace(t, `"access_mode": "mosh",`, "") }},
	})
}

func TestDecodedManifest(t *testing.T) {
	for _, withMTU := range []bool{true, false} {
		d := newDraft(t)
		if !withMTU {
			d.m.MTU = nil
		}
		text := d.manifest(t)
		m, err := layer5(t, text)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(*m, d.m) {
			t.Errorf("decoded %+v, want %+v", *m, d.m)
		}
	}
}

func TestRuleRefusesAMismatchedTable(t *testing.T) {
	type root struct {
		A bool `json:"a"`
	}
	for name, f := range map[string]func(){
		"missing entry": func() { newRule(reflect.TypeFor[ManifestV3](), Constraint{}, Constraints()[1:]) },
		"bad type":      func() { newRule(reflect.TypeFor[root](), Constraint{}, []Constraint{{Object: "root", Field: "a"}}) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", name)
				}
			}()
			f()
		}()
	}
}

func FuzzManifest(f *testing.F) {
	for _, v := range vectors(f) {
		if v.Layer == 0 || v.Layer >= LayerRawJSON {
			f.Add(members(f, v.zip)[FileManifest])
		}
	}
	f.Add([]byte(`{"schema_version": 3, "mtu": 1280.0}`))
	schema := publishedSchema(f)
	base := newDraft(f)
	f.Add([]byte(base.manifest(f)))

	// content runs layer 6 with inner files that fit the manifest, so that
	// the semantic rules are reached.
	content := func(m *ManifestV3) (*Bundle, *Error) {
		files := map[string][]byte{
			FileClientKey: base.files[FileClientKey], FileWGKey: base.files[FileWGKey],
			FileKnownHosts: []byte(knownHostsLine(m.SSHGateway)),
		}
		m.FilesSHA256 = FilesSHA256{sha(files[FileClientKey]), sha(files[FileKnownHosts]), sha(files[FileWGKey])}
		return checkContent(m, files)
	}
	seed := func(raw []byte) *ManifestV3 {
		root, err := parseJSON(raw)
		if err != nil {
			f.Fatal(err)
		}
		m, err := decodeManifest(root)
		if err != nil {
			f.Fatal(err)
		}
		return m
	}
	if b, err := content(seed([]byte(base.manifest(f)))); b == nil || err != nil {
		f.Fatalf("the base manifest is not accepted: %v", err)
	}
	// The vectors belong to another wg.key.
	ok := members(f, vectorNamed(f, "ok-base").zip)[FileManifest]
	if _, err := content(seed(ok)); err == nil || err.Code != codes.ManifestInvalid || err.Where != "client_wireguard_public_key" {
		f.Fatalf("the ok-base manifest stops at %v", err)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		root, err := parseJSON(raw)
		if err != nil {
			return
		}
		if !json.Valid(raw) || !bytes.HasPrefix(bytes.TrimLeft(raw, " \t\r\n"), []byte("{")) {
			t.Errorf("layer 4 accepts %q", raw)
		}
		version := checkVersion(root)
		m, err := decodeManifest(root)
		if schemaErr := schemacheck.Validate(schema, raw); (schemaErr == nil) != (err == nil) {
			t.Errorf("layer 5 says %v, the schema says %v", err, schemaErr)
		}
		if err != nil {
			return
		}
		if version != nil {
			t.Errorf("layer 5 accepts what layer 4 calls %v", version)
		}
		if b, err := content(m); (b == nil) == (err == nil) || err != nil && err.Code != codes.ManifestInvalid {
			t.Errorf("layer 6 returns %v and %v", b, err)
		}
	})
}
