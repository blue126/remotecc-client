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
	"github.com/blue126/remotecc-client/internal/core/state"
	"github.com/blue126/remotecc-client/internal/core/update"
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
	sources := map[string]string{
		bundlePath: "internal/core/bundle", controlPath: "internal/core/control",
		statePath: "internal/core/state", devicePath: "internal/core/state", antiRollbackPath: "internal/core/state",
		releasePath: "internal/core/update",
	}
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
		{renderAntiRollback, `"propertyNames"`, `"patternProperties"`, encodeJSON(t, map[string]any{})},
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
	open := map[string]bool{helloDef: true, requestDef: true, responseDef: true, statusDef: true, logsDef: true}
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
	status := `{"version":"0.0.0-dev","device_id":null,"auto_check":false,"tunnel":"connecting","route":null,"last_handshake":null,"employee_state_dir":"/Users/e/EmployeeWorkspace/remotecc/demo","vm_hostname":null,"tls_certificate_sha256":null,"desktop_url":null,"pending_update":null,"routes":null,"route_active":null,"accel_join":"none","problem":null,"update_problem":null}`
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
		"logs page":             `{"id":"1","code":"OK","data":{"lines":["{\"msg\":\"tunnel_up\"}"],"truncated":false},"next":"abc"}`,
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
	for _, logs := range []string{`{"lines":[],"truncated":false}`, `{"lines":["a","b"],"truncated":true,"new":1}`} {
		if err := schemacheck.ValidateDef(schema, logsDef, []byte(logs)); err != nil {
			t.Errorf("logs data %s: %v", logs, err)
		}
	}
	routes := strings.Replace(status, `"routes":null`, `"routes":["加速","普通","a","b","c","d","e","f"]`, 1)
	if err := schemacheck.ValidateDef(schema, statusDef, []byte(routes)); err != nil {
		t.Errorf("status data with eight routes: %v", err)
	}
	conflict := strings.Replace(status, `"problem":null`, `"problem":"ROUTE_CONFLICT"`, 1)
	if err := schemacheck.ValidateDef(schema, statusDef, []byte(conflict)); err != nil {
		t.Errorf("status data with a problem: %v", err)
	}
	undone := strings.Replace(status, `"update_problem":null`, `"update_problem":"UPDATE_ROLLED_BACK"`, 1)
	if err := schemacheck.ValidateDef(schema, statusDef, []byte(undone)); err != nil {
		t.Errorf("status data with an undone update: %v", err)
	}
	for _, join := range []control.AccelJoin{control.AccelJoinJoining, control.AccelJoinJoined, control.AccelJoinFailed} {
		data := strings.Replace(status, `"route_active":null,"accel_join":"none"`, `"route_active":"普通","accel_join":"`+string(join)+`"`, 1)
		if err := schemacheck.ValidateDef(schema, statusDef, []byte(data)); err != nil {
			t.Errorf("status data with %s: %v", join, err)
		}
	}
}

func TestControlSchemaRejects(t *testing.T) {
	schema := mustRender(t, renderControl)
	type want struct{ def, line, path, keyword string }
	status := `{"version":"1.0.0","device_id":"demo","auto_check":"yes","tunnel":"up","route":null,"last_handshake":null,"employee_state_dir":"/Users/e/EmployeeWorkspace/remotecc/demo","vm_hostname":null,"tls_certificate_sha256":null,"desktop_url":null,"pending_update":null,"routes":null,"route_active":null,"accel_join":"none","problem":null,"update_problem":null}`
	valid := strings.Replace(status, `"auto_check":"yes"`, `"auto_check":true`, 1)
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
		"nine routes":            {statusDef, strings.Replace(valid, `"routes":null`, `"routes":["1","2","3","4","5","6","7","8","9"]`, 1), "$/routes", "maxItems"},
		"routes not strings":     {statusDef, strings.Replace(valid, `"routes":null`, `"routes":[1]`, 1), "$/routes/0", "type"},
		"route_active a number":  {statusDef, strings.Replace(valid, `"route_active":null`, `"route_active":1`, 1), "$/route_active", "type"},
		"problem not a code":     {statusDef, strings.Replace(valid, `"problem":null`, `"problem":"conflict"`, 1), "$/problem", "pattern"},
		"accel_join null":        {statusDef, strings.Replace(valid, `"accel_join":"none"`, `"accel_join":null`, 1), "$/accel_join", "type"},
		"log line an object":     {logsDef, `{"lines":[{}],"truncated":false}`, "$/lines/0", "type"},
		"logs without truncated": {logsDef, `{"lines":[]}`, "$", "required"},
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

// ---- state files ----

// stateFile is one state file schema with its example.
type stateFile struct {
	path    string
	render  func() ([]byte, error)
	example any
	// objects locates every object of the file, by name, in its schema.
	objects map[string]func(doc map[string]any) map[string]any
}

func stateFiles() []stateFile {
	s, d, a := state.Examples()
	props := func(doc map[string]any, name string) map[string]any {
		return doc["properties"].(map[string]any)[name].(map[string]any)
	}
	self := func(doc map[string]any) map[string]any { return doc }
	return []stateFile{
		{statePath, renderState, s, map[string]func(map[string]any) map[string]any{
			"State":    self,
			"Employee": func(doc map[string]any) map[string]any { return props(doc, "employee") },
			"Switch":   func(doc map[string]any) map[string]any { return props(doc, "update_switch") },
		}},
		{devicePath, renderDevice, d, map[string]func(map[string]any) map[string]any{
			"Device":   self,
			"Endpoint": func(doc map[string]any) map[string]any { return props(doc, "endpoints")["items"].(map[string]any) },
		}},
		{antiRollbackPath, renderAntiRollback, a, map[string]func(map[string]any) map[string]any{
			"AntiRollback": self,
		}},
	}
}

func decodeSchema(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// TestStateSchemaShape checks that every object of a state file is open,
// even the endpoint the manifest closes, and that every field is required but
// for those with omitempty.
func TestStateSchemaShape(t *testing.T) {
	types := map[string]reflect.Type{
		"State": reflect.TypeFor[state.State](), "Employee": reflect.TypeFor[state.Employee](),
		"Switch": reflect.TypeFor[state.Switch](),
		"Device": reflect.TypeFor[state.Device](), "Endpoint": reflect.TypeFor[bundle.Endpoint](),
		"AntiRollback": reflect.TypeFor[state.AntiRollback](),
	}
	for _, f := range stateFiles() {
		doc := decodeSchema(t, mustRender(t, f.render))
		for name, locate := range f.objects {
			o := locate(doc)
			if o["additionalProperties"] != true {
				t.Errorf("%s: %s is not open", f.path, name)
			}
			var want []string
			for i := range types[name].NumField() {
				if field, opts, _ := strings.Cut(types[name].Field(i).Tag.Get("json"), ","); opts != "omitempty" {
					want = append(want, field)
				}
			}
			var required []string
			for _, r := range o["required"].([]any) {
				required = append(required, r.(string))
			}
			if !slices.Equal(required, want) {
				t.Errorf("%s: %s requires %v, want %v", f.path, name, required, want)
			}
		}
		version := doc["properties"].(map[string]any)["schema_version"].(map[string]any)
		if version["type"] != "integer" || version["minimum"] != 1.0 || version["const"] != nil {
			t.Errorf("%s: schema_version = %v", f.path, version)
		}
		examples := doc["examples"].([]any)
		var example any
		if err := json.Unmarshal(encodeJSON(t, f.example), &example); err != nil {
			t.Fatal(err)
		}
		if len(examples) != 1 || !reflect.DeepEqual(examples[0], example) {
			t.Errorf("%s: examples = %v", f.path, examples)
		}
		if err := schemacheck.Validate(mustRender(t, f.render), encodeJSON(t, f.example)); err != nil {
			t.Errorf("%s: example: %v", f.path, err)
		}
	}
	// The same Go type stays closed in the manifest.
	manifest := decodeSchema(t, mustRender(t, renderBundle))
	endpoint := manifest["properties"].(map[string]any)["endpoints"].(map[string]any)["items"].(map[string]any)
	if endpoint["additionalProperties"] != false {
		t.Error("the manifest endpoint is no longer closed")
	}
}

// exampleOf returns the example of the file at path as JSON.
func exampleOf(t *testing.T, path string) []byte {
	t.Helper()
	for _, f := range stateFiles() {
		if f.path == path {
			return encodeJSON(t, f.example)
		}
	}
	t.Fatalf("no state file %s", path)
	return nil
}

func TestStateSchemasAccept(t *testing.T) {
	employee := func(m map[string]any) map[string]any { return m["employee"].(map[string]any) }
	first := func(m map[string]any) map[string]any { return m["endpoints"].([]any)[0].(map[string]any) }
	sid := func(dir string) func(m map[string]any) {
		return func(m map[string]any) {
			m["employee"] = map[string]any{"kind": "sid", "value": "S-1-5-21-1-2-3-1001"}
			m["employee_state_dir"] = dir
		}
	}
	for name, tc := range map[string]struct {
		path string
		edit func(m map[string]any)
	}{
		"state example":            {statePath, func(map[string]any) {}},
		"state unknown field":      {statePath, func(m map[string]any) { m["later"] = map[string]any{"a": []any{1}} }},
		"state version 2":          {statePath, func(m map[string]any) { m["schema_version"] = 2 }},
		"employee unknown field":   {statePath, func(m map[string]any) { employee(m)["name"] = "e" }},
		"route with space and tab": {statePath, func(m map[string]any) { m["route"] = "a b\u3000c" }},
		"route 32 code points":     {statePath, func(m map[string]any) { m["route"] = strings.Repeat("线", 32) }},
		"uid 0":                    {statePath, func(m map[string]any) { employee(m)["value"] = "0" }},
		"uid 4294967294":           {statePath, func(m map[string]any) { employee(m)["value"] = "4294967294" }},
		"dir 1024 bytes":           {statePath, func(m map[string]any) { m["employee_state_dir"] = "/" + strings.Repeat("a", 1023) }},
		"sid with drive":           {statePath, sid(`C:\Users\e`)},
		"sid with slash drive":     {statePath, sid(`c:/e`)},
		"sid with UNC path":        {statePath, sid(`\\srv\home\e`)},
		"state with a switch": {statePath, func(m map[string]any) {
			m["update_switch"] = map[string]any{"phase": "trying", "from": "1.2.3", "to": "1.3.0", "starts": 0}
		}},
		"state with a later switch": {statePath, func(m map[string]any) {
			m["update_switch"] = map[string]any{"phase": "later", "from": "1.2.3", "to": "1.3.0", "starts": 2, "upset": true, "judged": true, "new": 1}
		}},
		"device example":             {devicePath, func(map[string]any) {}},
		"device unknown field":       {devicePath, func(m map[string]any) { m["later"] = true }},
		"device version 2":           {devicePath, func(m map[string]any) { m["schema_version"] = 2 }},
		"endpoint unknown field":     {devicePath, func(m map[string]any) { first(m)["port"] = 1 }},
		"mtu 1500":                   {devicePath, func(m map[string]any) { m["mtu"] = 1500 }},
		"antirollback example":       {antiRollbackPath, func(map[string]any) {}},
		"antirollback unknown field": {antiRollbackPath, func(m map[string]any) { m["later"] = "x" }},
		"antirollback version 2":     {antiRollbackPath, func(m map[string]any) { m["schema_version"] = 2 }},
		"empty releases and times":   {antiRollbackPath, func(m map[string]any) { m["rejected_releases"] = []any{}; m["issued_at"] = map[string]any{} }},
		"empty highest release":      {antiRollbackPath, func(m map[string]any) { m["highest_release"] = "" }},
		"times of several devices": {antiRollbackPath, func(m map[string]any) {
			m["issued_at"] = map[string]any{"a": "0001-01-01T00:00:00Z", "b-2": "9999-12-31T23:59:59Z"}
		}},
		"release in any format": {antiRollbackPath, func(m map[string]any) { m["rejected_releases"] = []any{"", "v9 beta"} }},
	} {
		if err := schemacheck.Validate(mustRender(t, renderOf(tc.path)), edited(t, exampleOf(t, tc.path), tc.edit)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func renderOf(path string) func() ([]byte, error) {
	for _, a := range artifacts() {
		if a.path == path {
			return a.render
		}
	}
	panic("no artifact " + path)
}

func TestStateSchemasReject(t *testing.T) {
	employee := func(m map[string]any) map[string]any { return m["employee"].(map[string]any) }
	first := func(m map[string]any) map[string]any { return m["endpoints"].([]any)[0].(map[string]any) }
	type want struct {
		path        string
		edit        func(m map[string]any)
		at, keyword string
	}
	cases := map[string]want{
		"kind gid":               {statePath, func(m map[string]any) { employee(m)["kind"] = "gid" }, "$/employee/kind", "enum"},
		"uid with a Windows dir": {statePath, func(m map[string]any) { m["employee_state_dir"] = `C:\x` }, "$/employee_state_dir", "pattern"},
		"sid with a Unix dir": {statePath, func(m map[string]any) {
			m["employee"] = map[string]any{"kind": "sid", "value": "S-1-5-18"}
		}, "$/employee_state_dir", "pattern"},
		"sid with a device path": {statePath, func(m map[string]any) {
			m["employee"] = map[string]any{"kind": "sid", "value": "S-1-5-18"}
			m["employee_state_dir"] = `\\?\C:\e`
		}, "$/employee_state_dir", "pattern"},
		"uid with a SID": {statePath, func(m map[string]any) { employee(m)["value"] = "S-1-5-18" }, "$/employee/value", "pattern"},
		"sid with a uid": {statePath, func(m map[string]any) {
			m["employee"] = map[string]any{"kind": "sid", "value": "501"}
			m["employee_state_dir"] = `C:\x`
		}, "$/employee/value", "pattern"},
		"switch without a version": {statePath, func(m map[string]any) {
			m["update_switch"] = map[string]any{"phase": "trying", "to": "1.3.0", "starts": 0}
		}, "$/update_switch", "required"},
		"uid leading zero":      {statePath, func(m map[string]any) { employee(m)["value"] = "0501" }, "$/employee/value", "pattern"},
		"route 33 code points":  {statePath, func(m map[string]any) { m["route"] = strings.Repeat("线", 33) }, "$/route", "maxLength"},
		"route with a tab":      {statePath, func(m map[string]any) { m["route"] = "a\tb" }, "$/route", "pattern"},
		"empty route":           {statePath, func(m map[string]any) { m["route"] = "" }, "$/route", "pattern"},
		"string auto_check":     {statePath, func(m map[string]any) { m["auto_check"] = "true" }, "$/auto_check", "type"},
		"employee a string":     {statePath, func(m map[string]any) { m["employee"] = "x" }, "$/employee", "type"},
		"kind a number":         {statePath, func(m map[string]any) { employee(m)["kind"] = 1 }, "$/employee/kind", "type"},
		"no employee":           {statePath, func(m map[string]any) { delete(m, "employee") }, "$", "required"},
		"no kind":               {statePath, func(m map[string]any) { delete(employee(m), "kind") }, "$/employee", "required"},
		"version 0":             {statePath, func(m map[string]any) { m["schema_version"] = 0 }, "$/schema_version", "minimum"},
		"string version":        {statePath, func(m map[string]any) { m["schema_version"] = "1" }, "$/schema_version", "type"},
		"fractional version":    {statePath, func(m map[string]any) { m["schema_version"] = json.Number("1.0") }, "$/schema_version", "type"},
		"mtu below range":       {devicePath, func(m map[string]any) { m["mtu"] = 1279 }, "$/mtu", "minimum"},
		"mtu above range":       {devicePath, func(m map[string]any) { m["mtu"] = 1501 }, "$/mtu", "maximum"},
		"no endpoints":          {devicePath, func(m map[string]any) { m["endpoints"] = []any{} }, "$/endpoints", "minItems"},
		"endpoint without host": {devicePath, func(m map[string]any) { delete(first(m), "host") }, "$/endpoints/0", "required"},
		"upper-case host":       {devicePath, func(m map[string]any) { first(m)["host"] = "Hub.example.com" }, "$/endpoints/0/host", "pattern"},
		"address without /32":   {devicePath, func(m map[string]any) { m["device_address"] = "198.51.100.20" }, "$/device_address", "pattern"},
		"short key":             {devicePath, func(m map[string]any) { m["hub_public_key"] = "AAAA" }, "$/hub_public_key", "pattern"},
		"no mtu":                {devicePath, func(m map[string]any) { delete(m, "mtu") }, "$", "required"},
		"time with a fraction":  {antiRollbackPath, func(m map[string]any) { m["issued_at"] = map[string]any{"demo": "2026-11-20T08:00:00.5Z"} }, "$/issued_at/demo", "pattern"},
		"time with an offset":   {antiRollbackPath, func(m map[string]any) { m["issued_at"] = map[string]any{"demo": "2026-11-20T08:00:00+00:00"} }, "$/issued_at/demo", "pattern"},
		"key not a device ID":   {antiRollbackPath, func(m map[string]any) { m["issued_at"] = map[string]any{"Demo": "2026-11-20T08:00:00Z"} }, "$/issued_at/Demo", "propertyNames"},
		"empty key":             {antiRollbackPath, func(m map[string]any) { m["issued_at"] = map[string]any{"": "2026-11-20T08:00:00Z"} }, "$/issued_at/", "propertyNames"},
		"null time":             {antiRollbackPath, func(m map[string]any) { m["issued_at"] = map[string]any{"demo": nil} }, "$/issued_at/demo", "type"},
		"times as an array":     {antiRollbackPath, func(m map[string]any) { m["issued_at"] = []any{} }, "$/issued_at", "type"},
		"null highest release":  {antiRollbackPath, func(m map[string]any) { m["highest_release"] = nil }, "$/highest_release", "type"},
		"number release":        {antiRollbackPath, func(m map[string]any) { m["rejected_releases"] = []any{1} }, "$/rejected_releases/0", "type"},
	}
	// Every required field, of every file.
	for _, f := range stateFiles() {
		for _, name := range decodeSchema(t, mustRender(t, f.render))["required"].([]any) {
			cases[f.path+" without "+name.(string)] = want{f.path, func(m map[string]any) { delete(m, name.(string)) }, "$", "required"}
		}
	}
	for name, tc := range cases {
		err := schemacheck.Validate(mustRender(t, renderOf(tc.path)), edited(t, exampleOf(t, tc.path), tc.edit))
		var ve *schemacheck.Error
		if !errors.As(err, &ve) || ve.Path != tc.at || ve.Keyword != tc.keyword {
			t.Errorf("%s: error = %v, want %s at %s", name, err, tc.keyword, tc.at)
		}
	}
}

func TestStateRejectsTableMismatches(t *testing.T) {
	stateRoot := reflect.TypeFor[state.State]()
	recordRoot := reflect.TypeFor[state.AntiRollback]()
	deviceRoot := reflect.TypeFor[state.Device]()
	st, rec, dev := state.StateConstraints(), state.AntiRollbackConstraints(), state.DeviceConstraints()
	with := func(base state.Table, edit func(t *state.Table)) state.Table {
		base.Fields = slices.Clone(base.Fields)
		base.Maps = slices.Clone(base.Maps)
		base.Kinds = slices.Clone(base.Kinds)
		edit(&base)
		return base
	}
	without := func(fields []bundle.Constraint, object, field string) []bundle.Constraint {
		return slices.DeleteFunc(fields, func(c bundle.Constraint) bool { return c.Object == object && c.Field == field })
	}
	one := 1
	for name, tc := range map[string]struct {
		root  reflect.Type
		table state.Table
		want  string
	}{
		"missing entry":         {stateRoot, with(st, func(t *state.Table) { t.Fields = without(t.Fields, "State", "route") }), "State.route"},
		"missing endpoint":      {deviceRoot, with(dev, func(t *state.Table) { t.Fields = without(t.Fields, "Endpoint", "host") }), "Endpoint.host"},
		"extra entry":           {stateRoot, with(st, func(t *state.Table) { t.Fields = append(t.Fields, bundle.Constraint{Object: "State", Field: "uptime"}) }), "State.uptime"},
		"entry of another file": {stateRoot, with(st, func(t *state.Table) { t.Fields = append(t.Fields, dev.Fields[1]) }), "Device.device_id"},
		"duplicate entry":       {stateRoot, with(st, func(t *state.Table) { t.Fields = append(t.Fields, t.Fields[1]) }), "State.route"},
		"pattern on boolean": {stateRoot, with(st, func(t *state.Table) {
			t.Fields = replaced(t.Fields, bundle.Constraint{Object: "State", Field: "auto_check", Pattern: "^x$"})
		}), "State.auto_check"},
		"range on string": {stateRoot, with(st, func(t *state.Table) {
			t.Fields = replaced(t.Fields, bundle.Constraint{Object: "State", Field: "route", Minimum: &one})
		}), "State.route"},
		"pattern on a map": {recordRoot, with(rec, func(t *state.Table) {
			t.Fields = replaced(t.Fields, bundle.Constraint{Object: "AntiRollback", Field: "issued_at", Pattern: "^x$"})
		}), "AntiRollback.issued_at"},
		"missing map entry": {recordRoot, with(rec, func(t *state.Table) { t.Maps = nil }), "AntiRollback.issued_at"},
		"extra map entry": {recordRoot, with(rec, func(t *state.Table) {
			t.Maps = append(t.Maps, state.MapConstraint{Object: "AntiRollback", Field: "highest_release"})
		}), "AntiRollback.highest_release"},
		"duplicate map entry": {recordRoot, with(rec, func(t *state.Table) { t.Maps = append(t.Maps, t.Maps[0]) }), "AntiRollback.issued_at"},
		"range on map keys":   {recordRoot, with(rec, func(t *state.Table) { t.Maps[0].Key.Minimum = &one }), "AntiRollback.issued_at"},
		"items on map values": {recordRoot, with(rec, func(t *state.Table) { t.Maps[0].Value.MinItems = &one }), "AntiRollback.issued_at"},
		"missing kind":        {stateRoot, with(st, func(t *state.Table) { t.Kinds = t.Kinds[1:] }), `"uid"`},
		"no kinds":            {stateRoot, with(st, func(t *state.Table) { t.Kinds = nil }), `"uid"`},
		"unknown kind": {stateRoot, with(st, func(t *state.Table) {
			t.Kinds = append(t.Kinds, state.KindConstraint{Kind: "gid"})
		}), `"gid"`},
		"duplicate kind":        {stateRoot, with(st, func(t *state.Table) { t.Kinds = append(t.Kinds, t.Kinds[0]) }), `"uid"`},
		"range on a kind rule":  {stateRoot, with(st, func(t *state.Table) { t.Kinds[1].StateDir.Maximum = &one }), `"sid"`},
		"kinds in another file": {deviceRoot, with(dev, func(t *state.Table) { t.Kinds = st.Kinds }), "Device"},
		"kind without an enum": {stateRoot, with(st, func(t *state.Table) {
			t.Fields = replaced(t.Fields, bundle.Constraint{Object: "Employee", Field: "kind", Description: "d"})
		}), "Employee.kind"},
	} {
		if _, err := render(stateDocument("t", tc.root, tc.table, nil)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want it to name %s", name, err, tc.want)
		}
	}
}

// TestStateSourceChangesChangeTheSchema proves the drift check sees a change
// of a field's type and of the tables without regeneration: the rendering
// fails or differs from the committed file.
func TestStateSourceChangesChangeTheSchema(t *testing.T) {
	committed := func(path string) []byte {
		data, err := os.ReadFile(repoFile(t, path))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	s, d, a := state.Examples()
	changed := func(name, path string, doc document) {
		t.Helper()
		data, err := render(doc)
		if err == nil && bytes.Equal(data, committed(path)) {
			t.Errorf("%s: the schema did not change", name)
		}
	}
	// The committed file is what the unchanged sources render.
	unchanged := func(path string, doc document) {
		t.Helper()
		data, err := render(doc)
		if err != nil || !bytes.Equal(data, committed(path)) {
			t.Fatalf("%s: unchanged sources render something else: %v", path, err)
		}
	}
	unchanged(statePath, stateDocument("remotecc state file state.json v1", reflect.TypeFor[state.State](), state.StateConstraints(), []any{s}))
	unchanged(devicePath, stateDocument("remotecc state file device.json v1", reflect.TypeFor[state.Device](), state.DeviceConstraints(), []any{d}))
	unchanged(antiRollbackPath, stateDocument("remotecc state file antirollback.json v1", reflect.TypeFor[state.AntiRollback](), state.AntiRollbackConstraints(), []any{a}))

	{
		type State struct {
			SchemaVersion    int            `json:"schema_version"`
			Route            string         `json:"route"`
			AutoCheck        string         `json:"auto_check"` // was bool
			Employee         state.Employee `json:"employee"`
			EmployeeStateDir string         `json:"employee_state_dir"`
		}
		changed("auto_check a string", statePath, stateDocument("remotecc state file state.json v1", reflect.TypeFor[State](), state.StateConstraints(), []any{s}))
	}
	{
		type State struct {
			SchemaVersion    int            `json:"schema_version"`
			Route            int            `json:"route"` // was string
			AutoCheck        bool           `json:"auto_check"`
			Employee         state.Employee `json:"employee"`
			EmployeeStateDir string         `json:"employee_state_dir"`
		}
		changed("route an integer", statePath, stateDocument("remotecc state file state.json v1", reflect.TypeFor[State](), state.StateConstraints(), []any{s}))
	}
	{
		type Device struct {
			SchemaVersion   int               `json:"schema_version"`
			DeviceID        string            `json:"device_id"`
			VMHostname      string            `json:"vm_hostname"`
			HubPublicKey    string            `json:"hub_public_key"`
			ClientPublicKey string            `json:"client_public_key"`
			DeviceAddress   string            `json:"device_address"`
			Gateway         string            `json:"gateway"`
			Endpoints       []bundle.Endpoint `json:"endpoints"`
			MTU             int               `json:"mtu,omitempty"` // was required
		}
		changed("mtu optional", devicePath, stateDocument("remotecc state file device.json v1", reflect.TypeFor[Device](), state.DeviceConstraints(), []any{d}))
	}
	{
		type AntiRollback struct {
			SchemaVersion    int               `json:"schema_version"`
			HighestRelease   string            `json:"highest_release"`
			RejectedReleases map[string]string `json:"rejected_releases"` // was []string
			IssuedAt         map[string]string `json:"issued_at"`
		}
		changed("releases a map", antiRollbackPath, stateDocument("remotecc state file antirollback.json v1", reflect.TypeFor[AntiRollback](), state.AntiRollbackConstraints(), []any{a}))
	}
	{
		type AntiRollback struct {
			SchemaVersion    int            `json:"schema_version"`
			HighestRelease   string         `json:"highest_release"`
			RejectedReleases []string       `json:"rejected_releases"`
			IssuedAt         map[string]int `json:"issued_at"` // was map[string]string
		}
		changed("times integers", antiRollbackPath, stateDocument("remotecc state file antirollback.json v1", reflect.TypeFor[AntiRollback](), state.AntiRollbackConstraints(), []any{a}))
	}

	looser := state.StateConstraints()
	looser.Fields = slices.Clone(looser.Fields)
	for i := range looser.Fields {
		if looser.Fields[i].Field == "route" {
			looser.Fields[i].MaxLength++
		}
	}
	changed("looser route", statePath, stateDocument("remotecc state file state.json v1", reflect.TypeFor[state.State](), looser, []any{s}))
	kinds := state.StateConstraints()
	kinds.Kinds = slices.Clone(kinds.Kinds)
	kinds.Kinds[0].Value.Pattern = `^[0-9]+$`
	changed("another uid rule", statePath, stateDocument("remotecc state file state.json v1", reflect.TypeFor[state.State](), kinds, []any{s}))
	maps := state.AntiRollbackConstraints()
	maps.Maps = slices.Clone(maps.Maps)
	maps.Maps[0].Key.Pattern = `^[a-z]+$`
	changed("another key rule", antiRollbackPath, stateDocument("remotecc state file antirollback.json v1", reflect.TypeFor[state.AntiRollback](), maps, []any{a}))
}

// ---- release manifest ----

// releaseSample is the sample manifest of releases.md, byte for byte.
func releaseSample(t *testing.T) []byte {
	t.Helper()
	doc, err := os.ReadFile(repoFile(t, "docs/contracts/releases.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(doc), "<!-- sample:manifest -->\n```json\n")
	text, _, end := strings.Cut(rest, "```")
	if !ok || !end {
		t.Fatal("releases.md has no sample manifest")
	}
	return []byte(text)
}

func TestReleaseSchemaAcceptsAndRejects(t *testing.T) {
	schema, sample := mustRender(t, renderRelease), releaseSample(t)
	if err := schemacheck.Validate(schema, sample); err != nil {
		t.Errorf("the sample of releases.md: %v", err)
	}
	var fromDoc update.ReleaseManifest
	if err := json.Unmarshal(sample, &fromDoc); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(fromDoc, releaseExample()) {
		t.Errorf("the example of the schema is not the sample of releases.md:\n%+v\n%+v", releaseExample(), fromDoc)
	}

	first := func(m map[string]any) map[string]any { return m["artifacts"].([]any)[0].(map[string]any) }
	for name, edit := range map[string]func(m map[string]any){
		"unknown field":             func(m map[string]any) { m["later"] = 1 },
		"unknown field of artifact": func(m map[string]any) { first(m)["later"] = nil },
		"unknown platform":          func(m map[string]any) { first(m)["os"], first(m)["arch"] = "plan9", "riscv64" },
	} {
		if err := schemacheck.Validate(schema, edited(t, sample, edit)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, tc := range map[string]struct {
		edit func(m map[string]any)
		path string
	}{
		"version 2":        {func(m map[string]any) { m["schema_version"] = 2 }, "$/schema_version"},
		"missing field":    {func(m map[string]any) { delete(m, "expires_at") }, "$"},
		"pre-release":      {func(m map[string]any) { m["version"] = "1.2.3-rc.1" }, "$/version"},
		"v prefix":         {func(m map[string]any) { m["version"] = "v1.2.3" }, "$/version"},
		"time with offset": {func(m map[string]any) { m["issued_at"] = "2026-12-28T08:00:00+00:00" }, "$/issued_at"},
		"no artifacts":     {func(m map[string]any) { m["artifacts"] = []any{} }, "$/artifacts"},
		"upper-case hash":  {func(m map[string]any) { first(m)["sha256"] = strings.Repeat("0A", 32) }, "$/artifacts/0/sha256"},
		"size 0":           {func(m map[string]any) { first(m)["size"] = 0 }, "$/artifacts/0/size"},
		"size as text":     {func(m map[string]any) { first(m)["size"] = "1" }, "$/artifacts/0/size"},
		"path as os":       {func(m map[string]any) { first(m)["os"] = "../x" }, "$/artifacts/0/os"},
	} {
		var violation *schemacheck.Error
		if err := schemacheck.Validate(schema, edited(t, sample, tc.edit)); !errors.As(err, &violation) || violation.Path != tc.path {
			t.Errorf("%s: %v, want a violation at %s", name, err, tc.path)
		}
	}
}

// TestReleaseDocumentNamesEveryField keeps the hand-written contract in step
// with the types.
func TestReleaseDocumentNamesEveryField(t *testing.T) {
	doc, err := os.ReadFile(repoFile(t, "docs/contracts/releases.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range update.ReleaseConstraints() {
		if !bytes.Contains(doc, []byte("| `"+c.Field+"` |")) {
			t.Errorf("releases.md has no row for %s.%s", c.Object, c.Field)
		}
	}
}
