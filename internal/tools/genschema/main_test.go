package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/tools/schemacheck"
)

func mustRender(t *testing.T) []byte {
	t.Helper()
	data, err := renderSchema()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func repoFile(t *testing.T, rel string) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root, err := findRoot(wd)
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(root, filepath.FromSlash(rel))
}

// TestGeneratedFilesAreUpToDate is the drift check.
func TestGeneratedFilesAreUpToDate(t *testing.T) {
	got, err := os.ReadFile(repoFile(t, schemaPath))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, mustRender(t)) {
		t.Fatalf("generated files differ from internal/core/bundle; run \"go generate ./...\" and commit the result:\n  %s", schemaPath)
	}
}

func TestRenderingIsDeterministic(t *testing.T) {
	first, second := mustRender(t), mustRender(t)
	if !bytes.Equal(first, second) {
		t.Error("two renders differ")
	}
	if bytes.Contains(first, []byte("\r")) || !bytes.HasSuffix(first, []byte("}\n")) {
		t.Error("output is not LF-only with one final newline")
	}
	if !bytes.Contains(first, []byte(generatedBy)) {
		t.Error("output lacks the generated-file marker")
	}
}

func TestSchemaShape(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(mustRender(t), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
		t.Errorf("$schema = %v", doc["$schema"])
	}
	props := doc["properties"].(map[string]any)
	objects := map[string]struct {
		schema map[string]any
		fields []string
	}{
		"ManifestV3": {doc, []string{
			"access_mode", "client_wireguard_public_key", "desktop_url", "device_id", "endpoints",
			"files_sha256", "issued_at", "mosh_ports", "mtu", "profile", "schema_version",
			"ssh_alias", "ssh_gateway", "ssh_user", "tls_certificate_sha256", "tool_version",
			"tunnel_name", "vm_hostname", "wireguard_address", "wireguard_public_key"}},
		"Endpoint":    {props["endpoints"].(map[string]any)["items"].(map[string]any), []string{"host", "name"}},
		"FilesSHA256": {props["files_sha256"].(map[string]any), []string{"client-key", "known_hosts", "wg.key"}},
	}
	for name, o := range objects {
		if o.schema["additionalProperties"] != false {
			t.Errorf("%s is not closed", name)
		}
		var fields, required []string
		for f := range o.schema["properties"].(map[string]any) {
			fields = append(fields, f)
		}
		for _, r := range o.schema["required"].([]any) {
			required = append(required, r.(string))
		}
		slices.Sort(fields)
		slices.Sort(required)
		if !slices.Equal(fields, o.fields) {
			t.Errorf("%s fields = %v, want %v", name, fields, o.fields)
		}
		want := slices.DeleteFunc(slices.Clone(o.fields), func(f string) bool { return f == "mtu" })
		if !slices.Equal(required, want) {
			t.Errorf("%s required = %v, want %v", name, required, want)
		}
	}
	if bytes.Contains(mustRender(t), []byte(`"format"`)) {
		t.Error("schema uses format, which validators may ignore")
	}
}

// TestTypeChangesChangeTheSchema proves the drift check sees a change of a
// field's type, optionality or nesting without any constraint table change.
func TestTypeChangesChangeTheSchema(t *testing.T) {
	type Inner struct {
		X string `json:"x"`
	}
	renderOf := func(root reflect.Type) string {
		t.Helper()
		table := []bundle.Constraint{{Object: root.Name(), Field: "f", Description: "d"}}
		if strings.Contains(root.Field(0).Type.String(), "Inner") {
			table = append(table, bundle.Constraint{Object: "Inner", Field: "x", Description: "d"})
		}
		data, err := render(root, table, nil)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	seen := map[string]string{}
	add := func(name, schema string) {
		if other, dup := seen[schema]; dup {
			t.Errorf("%s and %s render the same schema", name, other)
		}
		seen[schema] = name
	}
	{
		type M struct {
			F string `json:"f"`
		}
		add("string", renderOf(reflect.TypeFor[M]()))
	}
	{
		type M struct {
			F int `json:"f"`
		}
		add("int", renderOf(reflect.TypeFor[M]()))
	}
	{
		type M struct {
			F *string `json:"f,omitempty"`
		}
		add("optional string", renderOf(reflect.TypeFor[M]()))
	}
	{
		type M struct {
			F Inner `json:"f"`
		}
		add("object", renderOf(reflect.TypeFor[M]()))
	}
	{
		type M struct {
			F []Inner `json:"f"`
		}
		add("array of objects", renderOf(reflect.TypeFor[M]()))
	}
	{
		type M struct {
			F []string `json:"f"`
		}
		add("array of strings", renderOf(reflect.TypeFor[M]()))
	}
}

func TestRenderRejectsTableMismatches(t *testing.T) {
	one := 1
	root := reflect.TypeFor[bundle.ManifestV3]()
	replace := func(c bundle.Constraint) []bundle.Constraint {
		table := bundle.Constraints()
		for i := range table {
			if table[i].Object == c.Object && table[i].Field == c.Field {
				table[i] = c
			}
		}
		return table
	}
	for name, tc := range map[string]struct {
		table []bundle.Constraint
		want  string
	}{
		"unknown field":   {append(bundle.Constraints(), bundle.Constraint{Object: "ManifestV3", Field: "nope"}), "ManifestV3.nope"},
		"missing entry":   {bundle.Constraints()[1:], "ManifestV3.schema_version"},
		"pattern on int":  {replace(bundle.Constraint{Object: "ManifestV3", Field: "mtu", Pattern: "^1$"}), "ManifestV3.mtu"},
		"range on string": {replace(bundle.Constraint{Object: "Endpoint", Field: "host", Minimum: &one}), "Endpoint.host"},
		"const type":      {replace(bundle.Constraint{Object: "ManifestV3", Field: "schema_version", Const: "3"}), "ManifestV3.schema_version"},
	} {
		if _, err := render(root, tc.table, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want it to name %s", name, err, tc.want)
		}
	}
}

// edited returns the example manifest with one change applied to its
// decoded form.
func edited(t *testing.T, edit func(m map[string]any)) []byte {
	t.Helper()
	data, err := json.Marshal(example())
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	edit(m)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSchemaAcceptsAndRejects(t *testing.T) {
	schema := mustRender(t)
	for name, edit := range map[string]func(m map[string]any){
		"example":         func(map[string]any) {},
		"no mtu":          func(m map[string]any) { delete(m, "mtu") },
		"mtu upper bound": func(m map[string]any) { m["mtu"] = 1500 },
	} {
		if err := schemacheck.Validate(schema, edited(t, edit)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	files := func(m map[string]any) map[string]any { return m["files_sha256"].(map[string]any) }
	first := func(m map[string]any) map[string]any { return m["endpoints"].([]any)[0].(map[string]any) }
	nine := func(m map[string]any) {
		var list []any
		for range 9 {
			list = append(list, map[string]any{"name": "n", "host": "hub.example.com"})
		}
		m["endpoints"] = list
	}
	for name, tc := range map[string]struct {
		edit          func(m map[string]any)
		path, keyword string
	}{
		"files_sha256 extra key": {func(m map[string]any) { files(m)["manifest.json"] = strings.Repeat("0", 64) }, "$/files_sha256/manifest.json", "additionalProperties"},
		"files_sha256 less key":  {func(m map[string]any) { delete(files(m), "wg.key") }, "$/files_sha256", "required"},
		"root extra key":         {func(m map[string]any) { m["wireguard_endpoint"] = "x" }, "$/wireguard_endpoint", "additionalProperties"},
		"root key case":          {func(m map[string]any) { m["Profile"] = m["profile"]; delete(m, "profile") }, "$/Profile", "additionalProperties"},
		"root missing key":       {func(m map[string]any) { delete(m, "issued_at") }, "$", "required"},
		"endpoint extra key":     {func(m map[string]any) { first(m)["port"] = 1 }, "$/endpoints/0/port", "additionalProperties"},
		"endpoint missing key":   {func(m map[string]any) { delete(first(m), "name") }, "$/endpoints/0", "required"},
		"no endpoints":           {func(m map[string]any) { m["endpoints"] = []any{} }, "$/endpoints", "minItems"},
		"nine endpoints":         {nine, "$/endpoints", "maxItems"},
		"null mtu":               {func(m map[string]any) { m["mtu"] = nil }, "$/mtu", "type"},
		"null string":            {func(m map[string]any) { m["profile"] = nil }, "$/profile", "type"},
		"fractional mtu":         {func(m map[string]any) { m["mtu"] = json.Number("1280.0") }, "$/mtu", "type"},
		"exponent mtu":           {func(m map[string]any) { m["mtu"] = json.Number("128e1") }, "$/mtu", "type"},
		"mtu below range":        {func(m map[string]any) { m["mtu"] = 1279 }, "$/mtu", "minimum"},
		"mtu above range":        {func(m map[string]any) { m["mtu"] = 1501 }, "$/mtu", "maximum"},
		"string version":         {func(m map[string]any) { m["schema_version"] = "3" }, "$/schema_version", "type"},
		"other version":          {func(m map[string]any) { m["schema_version"] = 4 }, "$/schema_version", "const"},
		"other profile":          {func(m map[string]any) { m["profile"] = "x" }, "$/profile", "const"},
		"other ssh_user":         {func(m map[string]any) { m["ssh_user"] = "root" }, "$/ssh_user", "const"},
		"other access_mode":      {func(m map[string]any) { m["access_mode"] = "ssh" }, "$/access_mode", "const"},
		"other mosh_ports":       {func(m map[string]any) { m["mosh_ports"] = "60000:60999" }, "$/mosh_ports", "const"},
		"upper-case host":        {func(m map[string]any) { first(m)["host"] = "Hub.example.com" }, "$/endpoints/0/host", "pattern"},
		"long host":              {func(m map[string]any) { first(m)["host"] = strings.Repeat("a.", 126) + "ab" }, "$/endpoints/0/host", "maxLength"},
	} {
		err := schemacheck.Validate(schema, edited(t, tc.edit))
		var ve *schemacheck.Error
		if !errors.As(err, &ve) || ve.Path != tc.path || ve.Keyword != tc.keyword {
			t.Errorf("%s: error = %v, want %s at %s", name, err, tc.keyword, tc.path)
		}
	}
}

func TestValidatorRejectsUnknownKeywords(t *testing.T) {
	schema := bytes.Replace(mustRender(t), []byte(`"maxLength"`), []byte(`"minLength"`), 1)
	err := schemacheck.Validate(schema, edited(t, func(map[string]any) {}))
	if err == nil || !strings.Contains(err.Error(), "unknown schema keyword") {
		t.Errorf("error = %v, want an unknown keyword", err)
	}
}

// TestContractDocumentNamesEveryField keeps the hand-written contract in
// step with the types.
func TestContractDocumentNamesEveryField(t *testing.T) {
	doc, err := os.ReadFile(repoFile(t, "docs/contracts/bundle-v3.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range bundle.Constraints() {
		if !bytes.Contains(doc, []byte("`"+c.Field+"`")) {
			t.Errorf("bundle-v3.md does not mention %s.%s", c.Object, c.Field)
		}
	}
}
