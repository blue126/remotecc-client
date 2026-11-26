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
	"github.com/blue126/remotecc-client/internal/core/control"
	"github.com/blue126/remotecc-client/internal/tools/schemacheck"
)

func mustRender(t *testing.T, render func() ([]byte, error)) []byte {
	t.Helper()
	data, err := render()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root, err := findRoot(wd)
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func repoFile(t *testing.T, rel string) string {
	t.Helper()
	return filepath.Join(repoRoot(t), filepath.FromSlash(rel))
}

// TestGeneratedFilesAreUpToDate is the drift check.
func TestGeneratedFilesAreUpToDate(t *testing.T) {
	list, err := stale(repoRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(list) > 0 {
		t.Fatalf("generated files differ from their Go source; run \"go generate ./...\" and commit the result:\n  %s", strings.Join(list, "\n  "))
	}
}

// TestDriftIsDetected proves the drift check sees a hand edit and a missing
// file of every artifact.
func TestDriftIsDetected(t *testing.T) {
	for _, a := range artifacts() {
		root := t.TempDir()
		if err := write(root); err != nil {
			t.Fatal(err)
		}
		if list, err := stale(root); err != nil || len(list) != 0 {
			t.Fatalf("fresh output is stale: %v, %v", list, err)
		}
		p := filepath.Join(root, filepath.FromSlash(a.path))
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for name, edited := range map[string][]byte{
			"hand edit":     bytes.Replace(data, []byte(`"type": "string"`), []byte(`"type": "integer"`), 1),
			"extra newline": append(slices.Clone(data), '\n'),
		} {
			if err := os.WriteFile(p, edited, 0o644); err != nil {
				t.Fatal(err)
			}
			if list, err := stale(root); err != nil || !slices.Equal(list, []string{a.path}) {
				t.Errorf("%s of %s: stale = %v, %v", name, a.path, list, err)
			}
		}
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		if list, err := stale(root); err != nil || !slices.Equal(list, []string{a.path}) {
			t.Errorf("missing %s: stale = %v, %v", a.path, list, err)
		}
	}
}

func TestRenderingIsDeterministic(t *testing.T) {
	sources := map[string]string{bundlePath: "internal/core/bundle", controlPath: "internal/core/control"}
	if len(artifacts()) != len(sources) {
		t.Fatalf("artifacts = %d, want %d", len(artifacts()), len(sources))
	}
	for _, a := range artifacts() {
		first, second := mustRender(t, a.render), mustRender(t, a.render)
		if !bytes.Equal(first, second) {
			t.Errorf("%s: two renders differ", a.path)
		}
		if bytes.Contains(first, []byte("\r")) || !bytes.HasSuffix(first, []byte("}\n")) || bytes.HasSuffix(first, []byte("\n\n")) {
			t.Errorf("%s: output is not LF-only with one final newline", a.path)
		}
		if !bytes.Contains(first, []byte(marker(sources[a.path]))) {
			t.Errorf("%s: output lacks the generated-file marker", a.path)
		}
		if bytes.Contains(first, []byte(`"format"`)) {
			t.Errorf("%s: schema uses format, which validators may ignore", a.path)
		}
		var doc map[string]any
		if err := json.Unmarshal(first, &doc); err != nil {
			t.Fatal(err)
		}
		if doc["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
			t.Errorf("%s: $schema = %v", a.path, doc["$schema"])
		}
	}
}

// TestReadmeListsEveryArtifact keeps docs/contracts/README.md in step.
func TestReadmeListsEveryArtifact(t *testing.T) {
	readme, err := os.ReadFile(repoFile(t, "docs/contracts/README.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range artifacts() {
		if !bytes.Contains(readme, []byte("`"+filepath.Base(a.path)+"`")) {
			t.Errorf("README.md does not list %s", a.path)
		}
	}
}

// TestMakefileListsEveryArtifact keeps "make check-generated" in step with
// the artifacts.
func TestMakefileListsEveryArtifact(t *testing.T) {
	makefile, err := os.ReadFile(repoFile(t, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	var generated []string
	for line := range strings.Lines(string(makefile)) {
		if rest, ok := strings.CutPrefix(line, "GENERATED"); ok {
			if _, list, ok := strings.Cut(rest, ":="); ok {
				generated = append(generated, strings.Fields(list)...)
			}
		}
	}
	if len(generated) == 0 {
		t.Fatal("Makefile has no GENERATED line")
	}
	for _, a := range artifacts() {
		if !slices.Contains(generated, a.path) {
			t.Errorf("GENERATED in the Makefile does not list %s", a.path)
		}
	}
}

// ---- device bundle manifest ----

func TestBundleSchemaShape(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(mustRender(t, renderBundle), &doc); err != nil {
		t.Fatal(err)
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
}

// TestTypeChangesChangeTheSchema proves the drift check sees a change of a
// field's type, optionality, nullability or nesting without any constraint
// table change.
func TestTypeChangesChangeTheSchema(t *testing.T) {
	type Inner struct {
		X string `json:"x"`
	}
	renderOf := func(root reflect.Type) string {
		t.Helper()
		table := []bundle.Constraint{{Object: root.Name(), Field: "f", Description: "d"}}
		if root.Field(0).Type == reflect.TypeFor[json.RawMessage]() {
			table[0].Types = []string{"object"}
		}
		if strings.Contains(root.Field(0).Type.String(), "Inner") {
			table = append(table, bundle.Constraint{Object: "Inner", Field: "x", Description: "d"})
		}
		data, err := render(bundleDocument(root, table, nil))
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
			F bool `json:"f"`
		}
		add("bool", renderOf(reflect.TypeFor[M]()))
	}
	{
		type M struct {
			F *string `json:"f,omitempty"`
		}
		add("optional string", renderOf(reflect.TypeFor[M]()))
	}
	{
		type M struct {
			F *string `json:"f"`
		}
		add("nullable string", renderOf(reflect.TypeFor[M]()))
	}
	{
		type M struct {
			F json.RawMessage `json:"f"`
		}
		add("raw object", renderOf(reflect.TypeFor[M]()))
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
	if len(seen) != 9 {
		t.Errorf("%d distinct schemas, want 9", len(seen))
	}
}

// replaced returns table with the entry of c's object and field replaced by
// c.
func replaced(table []bundle.Constraint, c bundle.Constraint) []bundle.Constraint {
	table = slices.Clone(table)
	for i := range table {
		if table[i].Object == c.Object && table[i].Field == c.Field {
			table[i] = c
		}
	}
	return table
}

func TestBundleRejectsTableMismatches(t *testing.T) {
	one := 1
	root := reflect.TypeFor[bundle.ManifestV3]()
	table := bundle.Constraints()
	for name, tc := range map[string]struct {
		table []bundle.Constraint
		want  string
	}{
		"unknown field":   {append(slices.Clone(table), bundle.Constraint{Object: "ManifestV3", Field: "nope"}), "ManifestV3.nope"},
		"duplicate entry": {append(slices.Clone(table), table[0]), "ManifestV3.schema_version"},
		"missing entry":   {table[1:], "ManifestV3.schema_version"},
		"pattern on int":  {replaced(table, bundle.Constraint{Object: "ManifestV3", Field: "mtu", Pattern: "^1$"}), "ManifestV3.mtu"},
		"enum on int":     {replaced(table, bundle.Constraint{Object: "ManifestV3", Field: "mtu", Enum: []string{"1"}}), "ManifestV3.mtu"},
		"types on string": {replaced(table, bundle.Constraint{Object: "ManifestV3", Field: "profile", Types: []string{"string"}}), "ManifestV3.profile"},
		"range on string": {replaced(table, bundle.Constraint{Object: "Endpoint", Field: "host", Minimum: &one}), "Endpoint.host"},
		"const type":      {replaced(table, bundle.Constraint{Object: "ManifestV3", Field: "schema_version", Const: "3"}), "ManifestV3.schema_version"},
	} {
		if _, err := render(bundleDocument(root, tc.table, nil)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want it to name %s", name, err, tc.want)
		}
	}
}

// editedManifest returns the example manifest with one change applied to its
// decoded form.
func editedManifest(t *testing.T, edit func(m map[string]any)) []byte {
	t.Helper()
	data, err := json.Marshal(bundleExample())
	if err != nil {
		t.Fatal(err)
	}
	return edited(t, data, edit)
}

// edited returns the JSON object data with one change applied to its decoded
// form.
func edited(t *testing.T, data []byte, edit func(m map[string]any)) []byte {
	t.Helper()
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

func TestBundleSchemaAcceptsAndRejects(t *testing.T) {
	schema := mustRender(t, renderBundle)
	for name, edit := range map[string]func(m map[string]any){
		"example":         func(map[string]any) {},
		"no mtu":          func(m map[string]any) { delete(m, "mtu") },
		"mtu upper bound": func(m map[string]any) { m["mtu"] = 1500 },
	} {
		if err := schemacheck.Validate(schema, editedManifest(t, edit)); err != nil {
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
		err := schemacheck.Validate(schema, editedManifest(t, tc.edit))
		var ve *schemacheck.Error
		if !errors.As(err, &ve) || ve.Path != tc.path || ve.Keyword != tc.keyword {
			t.Errorf("%s: error = %v, want %s at %s", name, err, tc.keyword, tc.path)
		}
	}
}

func TestValidatorRejectsUnknownKeywords(t *testing.T) {
	// The control keyword sits in a definition no example reaches.
	for _, tc := range []struct {
		render   func() ([]byte, error)
		old, new string
		inst     []byte
	}{
		{renderBundle, `"maxLength"`, `"minLength"`, editedManifest(t, func(map[string]any) {})},
		{renderControl, `"enum"`, `"format"`, []byte(`{"v":"1.0"}`)},
	} {
		schema := bytes.Replace(mustRender(t, tc.render), []byte(tc.old), []byte(tc.new), 1)
		err := schemacheck.Validate(schema, tc.inst)
		if err == nil || !strings.Contains(err.Error(), "unknown schema keyword") {
			t.Errorf("%s: error = %v, want an unknown keyword", tc.new, err)
		}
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

// ---- control protocol ----

func controlSchema(t *testing.T) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(mustRender(t, renderControl), &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestControlSchemaShape(t *testing.T) {
	doc := controlSchema(t)
	defs := doc["$defs"].(map[string]any)
	var names []any
	open := map[string]bool{helloDef: true, requestDef: true, responseDef: true, statusDef: true}
	for _, c := range control.Commands() {
		names = append(names, c.Name)
		open[argsPrefix+c.Name] = false
	}
	var got []string
	for name := range defs {
		got = append(got, name)
	}
	if len(got) != len(open) {
		t.Errorf("definitions = %v", got)
	}
	for name, isOpen := range open {
		def, ok := defs[name].(map[string]any)
		if !ok {
			t.Errorf("no definition %s", name)
			continue
		}
		if def["additionalProperties"] != isOpen {
			t.Errorf("%s: additionalProperties = %v, want %v", name, def["additionalProperties"], isOpen)
		}
	}
	request := defs[requestDef].(map[string]any)
	cmd := request["properties"].(map[string]any)["cmd"].(map[string]any)
	if !reflect.DeepEqual(cmd["enum"], names) {
		t.Errorf("cmd enum = %v, want %v", cmd["enum"], names)
	}
	if n := len(request["allOf"].([]any)); n != len(names) {
		t.Errorf("request has %d conditions, want one per command", n)
	}
	// A pointer without omitempty is required and nullable.
	response := defs[responseDef].(map[string]any)
	if !reflect.DeepEqual(response["required"], []any{"id", "code", "data", "next"}) {
		t.Errorf("response required = %v", response["required"])
	}
	if typ := response["properties"].(map[string]any)["id"].(map[string]any)["type"]; !reflect.DeepEqual(typ, []any{"string", "null"}) {
		t.Errorf("response id type = %v", typ)
	}
}

func TestControlRejectsTableMismatches(t *testing.T) {
	type Extra struct {
		Force string `json:"force"`
	}
	type Count struct {
		N int `json:"n"`
	}
	cmds := control.Commands()
	table := control.Constraints()
	withFields := func(fields []bundle.Constraint) control.ConstraintTable {
		return control.ConstraintTable{Fields: fields, Commands: table.Commands}
	}
	withCommands := func(list []control.CommandConstraint) control.ConstraintTable {
		return control.ConstraintTable{Fields: table.Fields, Commands: list}
	}
	field := func(object, name string) bundle.Constraint {
		for _, c := range table.Fields {
			if c.Object == object && c.Field == name {
				return c
			}
		}
		t.Fatalf("no entry %s.%s", object, name)
		return bundle.Constraint{}
	}
	without := func(object, name string) []bundle.Constraint {
		return slices.DeleteFunc(slices.Clone(table.Fields), func(c bundle.Constraint) bool { return c.Object == object && c.Field == name })
	}
	cmdEnum := field("Request", "cmd")
	cmdEnum.Enum = []string{"status"}
	argsPattern := field("Request", "args")
	argsPattern.Pattern = "^x$"
	argsUntyped := field("Request", "args")
	argsUntyped.Types = nil
	argsBadType := field("Request", "args")
	argsBadType.Types = []string{"object", "map"}
	statePattern := field("AutoCheckArgs", "state")
	statePattern.MaxItems = new(int)
	for name, tc := range map[string]struct {
		cmds  []control.Command
		table control.ConstraintTable
		want  string
	}{
		"missing field entry":       {cmds, withFields(without("RouteArgs", "name")), "RouteArgs.name"},
		"missing envelope entry":    {cmds, withFields(without("Response", "next")), "Response.next"},
		"extra field entry":         {cmds, withFields(append(slices.Clone(table.Fields), bundle.Constraint{Object: "StatusData", Field: "uptime"})), "StatusData.uptime"},
		"enum of cmd in the table":  {cmds, withFields(replaced(table.Fields, cmdEnum)), "Request.cmd"},
		"pattern on raw message":    {cmds, withFields(replaced(table.Fields, argsPattern)), "Request.args"},
		"raw message without types": {cmds, withFields(replaced(table.Fields, argsUntyped)), "Request.args"},
		"unknown JSON type":         {cmds, withFields(replaced(table.Fields, argsBadType)), "Request.args"},
		"item count on string":      {cmds, withFields(replaced(table.Fields, statePattern)), "AutoCheckArgs.state"},
		"command without entry":     {append(slices.Clone(cmds), control.Command{Name: "reboot", Args: control.NoArgs{}}), table, "reboot"},
		"entry without command":     {cmds[1:], table, cmds[0].Name},
		"duplicate command entry":   {cmds, withCommands(append(slices.Clone(table.Commands), table.Commands[0])), table.Commands[0].Name},
		"new argument without entry": {append(slices.Clone(cmds), control.Command{Name: "extra", Args: Extra{}}),
			withCommands(append(slices.Clone(table.Commands), control.CommandConstraint{Name: "extra", Description: "d"})), "Extra.force"},
		"argument not a string": {append(slices.Clone(cmds), control.Command{Name: "count", Args: Count{}}),
			withCommands(append(slices.Clone(table.Commands), control.CommandConstraint{Name: "count", Description: "d"})), "count"},
	} {
		if _, err := render(controlDocument(tc.cmds, tc.table, nil)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want it to name %s", name, err, tc.want)
		}
	}
}

// TestControlSourceChangesChangeTheSchema proves the drift check sees a
// change of the table or of the command list without regeneration.
func TestControlSourceChangesChangeTheSchema(t *testing.T) {
	committed, err := os.ReadFile(repoFile(t, controlPath))
	if err != nil {
		t.Fatal(err)
	}
	table := control.Constraints()
	loose := control.ConstraintTable{Fields: slices.Clone(table.Fields), Commands: table.Commands}
	for i := range loose.Fields {
		if loose.Fields[i].Field == "name" {
			loose.Fields[i].MaxLength++
		}
	}
	added := append(control.Commands(), control.Command{Name: "reboot", Args: control.NoArgs{}})
	more := control.ConstraintTable{Fields: table.Fields, Commands: append(slices.Clone(table.Commands), control.CommandConstraint{Name: "reboot", Description: "d"})}
	for name, d := range map[string]document{
		"looser rule":     controlDocument(control.Commands(), loose, control.Examples()),
		"another command": controlDocument(added, more, control.Examples()),
	} {
		data, err := render(d)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if bytes.Equal(data, committed) {
			t.Errorf("%s: the schema did not change", name)
		}
	}
}

func request(id, cmd string, args any) map[string]any {
	m := map[string]any{"id": id, "cmd": cmd}
	if args != nil {
		m["args"] = args
	}
	return m
}

func encodeJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestControlExamplesAreValid(t *testing.T) {
	schema := mustRender(t, renderControl)
	doc := controlSchema(t)
	examples := doc["examples"].([]any)
	if len(examples) != len(control.Examples()) {
		t.Fatalf("schema has %d examples, want %d", len(examples), len(control.Examples()))
	}
	for _, e := range examples {
		if err := schemacheck.Validate(schema, encodeJSON(t, e)); err != nil {
			t.Errorf("example %v: %v", e, err)
		}
	}
}

func TestControlSchemaAccepts(t *testing.T) {
	schema := mustRender(t, renderControl)
	status := `{"version":"0.0.0-dev","device_id":null,"auto_check":false,"tunnel":"connecting","route":null,"last_handshake":null}`
	valid := map[string]string{
		"hello":                 `{"v":"1.0"}`,
		"newer minor version":   `{"v":"1.12"}`,
		"hello with extra key":  `{"v":"1.0","client":"tui"}`,
		"status":                string(encodeJSON(t, request("1", "status", map[string]any{}))),
		"up":                    string(encodeJSON(t, request("1", "up", nil))),
		"down with null args":   `{"id":"1","cmd":"down","args":null}`,
		"down with empty args":  `{"id":"1","cmd":"down","args":{}}`,
		"route":                 string(encodeJSON(t, request("1", "route", map[string]any{"name": "备用线路"}))),
		"route like a path":     string(encodeJSON(t, request("1", "route", map[string]any{"name": "/etc/hosts"}))),
		"route name 32 runes":   string(encodeJSON(t, request("1", "route", map[string]any{"name": strings.Repeat("线", 32)}))),
		"route name 32 emoji":   string(encodeJSON(t, request("1", "route", map[string]any{"name": strings.Repeat("\U0001f600", 32)}))),
		"check-update":          string(encodeJSON(t, request("1", "check-update", map[string]any{}))),
		"apply-update":          string(encodeJSON(t, request("1", "apply-update", map[string]any{}))),
		"set-auto-check on":     string(encodeJSON(t, request("1", "set-auto-check", map[string]any{"state": "on"}))),
		"set-auto-check off":    string(encodeJSON(t, request("1", "set-auto-check", map[string]any{"state": "off"}))),
		"logs first page":       string(encodeJSON(t, request("1", "logs", nil))),
		"logs cursor 64 bytes":  string(encodeJSON(t, request("1", "logs", map[string]any{"cursor": strings.Repeat("a", 64)}))),
		"id 64 bytes":           string(encodeJSON(t, request(strings.Repeat("~", 64), "status", nil))),
		"request extra key":     `{"id":"1","cmd":"status","args":{},"trace":true}`,
		"status response":       `{"id":"1","code":"OK","data":` + status + `,"next":null}`,
		"status with new field": `{"id":"1","code":"OK","data":` + strings.TrimSuffix(status, "}") + `,"uptime":5},"next":null}`,
		"failure with null id":  `{"id":null,"code":"PROTOCOL_MISMATCH","data":null,"next":null}`,
		"page with next":        `{"id":"9","code":"OK","data":{},"next":"abc"}`,
		"response with new key": `{"id":"1","code":"NEW_CODE_2","data":null,"next":null,"hint":"x"}`,
	}
	for name, line := range valid {
		if err := schemacheck.Validate(schema, []byte(line)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := schemacheck.ValidateDef(schema, statusDef, []byte(status)); err != nil {
		t.Errorf("status data: %v", err)
	}
}

func TestControlSchemaRejects(t *testing.T) {
	schema := mustRender(t, renderControl)
	type want struct{ def, line, path, keyword string }
	status := `{"version":"1.0.0","device_id":"demo","auto_check":"yes","tunnel":"up","route":null,"last_handshake":null}`
	for name, tc := range map[string]want{
		"up with a path":         {requestDef, `{"id":"1","cmd":"up","args":{"path":"/x"}}`, "$/args/path", "additionalProperties"},
		"set-auto-check ON":      {requestDef, `{"id":"1","cmd":"set-auto-check","args":{"state":"ON"}}`, "$/args/state", "enum"},
		"route without name":     {requestDef, `{"id":"1","cmd":"route","args":{}}`, "$/args", "required"},
		"route without args":     {requestDef, `{"id":"1","cmd":"route"}`, "$", "required"},
		"route with null args":   {requestDef, `{"id":"1","cmd":"route","args":null}`, "$/args", "type"},
		"set-auto-check no args": {requestDef, `{"id":"1","cmd":"set-auto-check"}`, "$", "required"},
		"down with a path":       {requestDef, `{"id":"1","cmd":"down","args":{"path":"/x"}}`, "$/args/path", "additionalProperties"},
		"route extra argument":   {requestDef, `{"id":"1","cmd":"route","args":{"name":"a","host":"b"}}`, "$/args/host", "additionalProperties"},
		"route name 33 runes":    {requestDef, `{"id":"1","cmd":"route","args":{"name":"` + strings.Repeat("线", 33) + `"}}`, "$/args/name", "maxLength"},
		"route name with space":  {requestDef, `{"id":"1","cmd":"route","args":{"name":"a b"}}`, "$/args/name", "pattern"},
		"route name not string":  {requestDef, `{"id":"1","cmd":"route","args":{"name":1}}`, "$/args/name", "type"},
		"unknown cmd":            {requestDef, `{"id":"1","cmd":"reboot"}`, "$/cmd", "enum"},
		"args array":             {requestDef, `{"id":"1","cmd":"status","args":[]}`, "$/args", "type"},
		"args string":            {requestDef, `{"id":"1","cmd":"status","args":"x"}`, "$/args", "type"},
		"cursor 65 bytes":        {requestDef, `{"id":"1","cmd":"logs","args":{"cursor":"` + strings.Repeat("a", 65) + `"}}`, "$/args/cursor", "pattern"},
		"empty cursor":           {requestDef, `{"id":"1","cmd":"logs","args":{"cursor":""}}`, "$/args/cursor", "pattern"},
		"id 65 bytes":            {requestDef, `{"id":"` + strings.Repeat("a", 65) + `","cmd":"status"}`, "$/id", "pattern"},
		"id with a control char": {requestDef, `{"id":"a\u0001","cmd":"status"}`, "$/id", "pattern"},
		"id with a space":        {requestDef, `{"id":"a b","cmd":"status"}`, "$/id", "pattern"},
		"number id":              {requestDef, `{"id":1,"cmd":"status"}`, "$/id", "type"},
		"no id":                  {requestDef, `{"cmd":"status"}`, "$", "required"},
		"version without minor":  {helloDef, `{"v":"1"}`, "$/v", "pattern"},
		"version leading zero":   {helloDef, `{"v":"1.01"}`, "$/v", "pattern"},
		"number version":         {helloDef, `{"v":1.0}`, "$/v", "type"},
		"response without next":  {responseDef, `{"id":"1","code":"OK","data":null}`, "$", "required"},
		"response data array":    {responseDef, `{"id":"1","code":"OK","data":[],"next":null}`, "$/data", "type"},
		"lower-case code":        {responseDef, `{"id":"1","code":"ok","data":null,"next":null}`, "$/code", "pattern"},
		"string auto_check":      {statusDef, status, "$/auto_check", "type"},
		"status without tunnel":  {statusDef, `{"version":"1.0.0","device_id":null,"auto_check":true,"route":null,"last_handshake":null}`, "$", "required"},
	} {
		err := schemacheck.ValidateDef(schema, tc.def, []byte(tc.line))
		var ve *schemacheck.Error
		if !errors.As(err, &ve) || ve.Path != tc.path || ve.Keyword != tc.keyword {
			t.Errorf("%s: error = %v, want %s at %s", name, err, tc.keyword, tc.path)
		}
		// No other kind of line takes it either.
		err = schemacheck.Validate(schema, []byte(tc.line))
		if !errors.As(err, &ve) || ve.Path != "$" || ve.Keyword != "anyOf" {
			t.Errorf("%s: as a line: error = %v, want anyOf at $", name, err)
		}
	}
}
