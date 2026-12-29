package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/port/fake"
)

// secretMarker stands for secret material (a private key, raw bundle
// bytes). Fixtures plant it in the fake ports they hand to subcommands; it
// must never show up on stdout.
const secretMarker = "SECRET-MARKER-9f2d7c"

// fixtureDeps returns Deps backed by fakes. Every field must be set (the
// test below enforces it), except those in unsetFixtureDeps, and every fake
// port that can hold secret material must hold secretMarker: the leaf
// certificate and what ssh prints on stderr hold it.
func fixtureDeps() Deps {
	d := newConnectDeps(fixtureStatus()).deps()
	d.Install = fixtureInstall
	d.Uninstall = fixtureUninstall
	d.Env, d.Stdin, d.LookupEnv = fixtureEnter()
	d.Screen = testScreen(d.Control, new([]screenRun))
	d.Browser = &fake.Browser{}
	return d
}

// unsetFixtureDeps are the fields of Deps that fixtureDeps leaves unset, and
// why.
var unsetFixtureDeps = map[string]string{
	// The daemon role would run until a signal; unset, it fails at once.
	"Daemon": "the contract test must not block",
	// The contract is the JSON line written when stdout is not a terminal;
	// human_test.go covers the terminal.
	"StdoutIsTerminal": "the contract covers the JSON line",
	// HandOver runs before Main; handover_test.go covers it.
	"Exec":       "no subcommand uses it",
	"PrivFS":     "no subcommand uses it",
	"Roots":      "no subcommand uses it",
	"Executable": "no subcommand uses it",
}

// fixture describes how the contract test runs one subcommand.
type fixture struct {
	// args follow the subcommand name.
	args []string
	// want is the result code the run must produce.
	want codes.Code
}

// fixtures has one entry per subcommand in Commands(). A subcommand
// without an entry fails the contract test.
var fixtures = map[string]fixture{
	"version":      {want: codes.OK},
	"daemon":       {want: codes.InternalError},
	"status":       {want: codes.OK},
	"verify":       {want: codes.ConnectionVerified},
	"check-update": {want: codes.OK},
	// The daemon of the fixtures has no update that waits.
	"apply-update": {want: codes.UpdateBusy},
	"install":      {want: codes.NeedsAdmin},
	"uninstall":    {want: codes.NeedsAdmin},
}

// ---- minimal JSON Schema validator ----

// validateSchema checks inst against schema. It understands only the
// keywords used by cli-output.schema.json and fails on any other keyword,
// so the schema cannot grow a constraint this test silently ignores.
func validateSchema(root map[string]any, schema, inst any, at string) error {
	if b, ok := schema.(bool); ok {
		if !b {
			return fmt.Errorf("%s: not allowed", at)
		}
		return nil
	}
	s, ok := schema.(map[string]any)
	if !ok {
		return fmt.Errorf("%s: schema is %T, want object or boolean", at, schema)
	}
	keys := make([]string, 0, len(s))
	for k := range s {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := s[k]
		switch k {
		case "$schema", "$comment", "title", "description", "$defs":
			// Annotations and definitions constrain nothing by themselves.
		case "properties", "additionalProperties":
			// Handled together below.
		case "$ref":
			ref, _ := v.(string)
			name, ok := strings.CutPrefix(ref, "#/$defs/")
			defs, _ := root["$defs"].(map[string]any)
			target, found := defs[name]
			if !ok || !found {
				return fmt.Errorf("%s: unresolved $ref %q", at, ref)
			}
			if err := validateSchema(root, target, inst, at); err != nil {
				return err
			}
		case "type":
			var match bool
			switch v {
			case "object":
				_, match = inst.(map[string]any)
			case "string":
				_, match = inst.(string)
			case "array":
				_, match = inst.([]any)
			default:
				return fmt.Errorf("%s: unsupported type %v in schema", at, v)
			}
			if !match {
				return fmt.Errorf("%s: value %v is not of type %v", at, inst, v)
			}
		case "const":
			if !reflect.DeepEqual(v, inst) {
				return fmt.Errorf("%s: value %v is not the constant %v", at, inst, v)
			}
		case "enum":
			list, _ := v.([]any)
			if !slices.ContainsFunc(list, func(e any) bool { return reflect.DeepEqual(e, inst) }) {
				return fmt.Errorf("%s: value %v is not in the enum", at, inst)
			}
		case "items":
			list, _ := inst.([]any)
			for i, item := range list {
				if err := validateSchema(root, v, item, fmt.Sprintf("%s/%d", at, i)); err != nil {
					return err
				}
			}
		case "required":
			obj, _ := inst.(map[string]any)
			list, _ := v.([]any)
			for _, r := range list {
				name, _ := r.(string)
				if _, ok := obj[name]; !ok {
					return fmt.Errorf("%s: required field %q is missing", at, name)
				}
			}
		default:
			return fmt.Errorf("%s: unknown schema keyword %q", at, k)
		}
	}
	obj, isObj := inst.(map[string]any)
	if !isObj {
		return nil
	}
	props, _ := s["properties"].(map[string]any)
	if raw, has := s["properties"]; has && props == nil {
		return fmt.Errorf("%s: properties is %T, want object", at, raw)
	}
	names := make([]string, 0, len(obj))
	for name := range obj {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if sub, ok := props[name]; ok {
			if err := validateSchema(root, sub, obj[name], at+"/"+name); err != nil {
				return err
			}
		} else if extra, has := s["additionalProperties"]; has {
			if err := validateSchema(root, extra, obj[name], at+"/"+name); err != nil {
				return err
			}
		}
	}
	return nil
}

func loadSchema(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "contracts", "cli-output.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatalf("schema is not JSON: %v", err)
	}
	return schema
}

// ---- contract assertions ----

// contractProblems checks one finished run against the CLI output contract
// and returns what is wrong with it. want is the expected result code.
func contractProblems(schema map[string]any, stdout, stderr string, exit int, want codes.Code) []string {
	var problems []string
	bad := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }

	if !strings.HasSuffix(stdout, "\n") || strings.Count(stdout, "\n") != 1 {
		bad("stdout is not exactly one line: %q", stdout)
		return problems
	}
	var line any
	if err := json.Unmarshal([]byte(stdout), &line); err != nil {
		bad("stdout is not JSON: %v: %q", err, stdout)
		return problems
	}
	if err := validateSchema(schema, schema, line, "$"); err != nil {
		bad("stdout does not conform to cli-output.schema.json: %v", err)
		return problems
	}
	code := codes.Code(line.(map[string]any)["code"].(string))
	if code != want {
		bad("code = %s, want %s", code, want)
	}
	entry, ok := codes.Lookup(code)
	if !ok {
		bad("code %s is not registered", code)
		return problems
	}
	if exit != entry.Exit {
		bad("exit code = %d, want %d for %s", exit, entry.Exit, code)
	}
	for name, text := range map[string]string{"explanation": entry.CLI.Meaning, "next step": entry.CLI.NextStep} {
		if !strings.Contains(stderr, text) {
			bad("stderr lacks the %s of %s: %q", name, code, stderr)
		}
		if strings.Contains(stdout, text) {
			bad("stdout contains the %s of %s: %q", name, code, stdout)
		}
	}
	if strings.Contains(stdout, secretMarker) {
		bad("stdout contains secret material: %q", stdout)
	}
	return problems
}

// runCLI runs the CLI role over cmds and captures its output.
func runCLI(cmds []Command, deps Deps, args ...string) (stdout, stderr string, exit int) {
	var out, errOut bytes.Buffer
	exit = run(cmds, args, &out, &errOut, deps)
	return out.String(), errOut.String(), exit
}

func assertContract(t *testing.T, schema map[string]any, stdout, stderr string, exit int, want codes.Code) {
	t.Helper()
	for _, p := range contractProblems(schema, stdout, stderr, exit, want) {
		t.Error(p)
	}
}

// ---- tests ----

func TestEverySubcommandHonoursTheContract(t *testing.T) {
	schema := loadSchema(t)
	seen := map[string]bool{}
	for _, c := range Commands() {
		if c.Name == "" || c.Summary == "" || c.Run == nil {
			t.Errorf("command %q is incomplete", c.Name)
			continue
		}
		if seen[c.Name] || slices.Contains(helpNames, c.Name) || strings.HasPrefix(c.Name, "-") {
			t.Errorf("command name %q is duplicated or reserved", c.Name)
		}
		seen[c.Name] = true
		fx, ok := fixtures[c.Name]
		if !ok {
			t.Errorf("subcommand %q has no fixture in the contract test", c.Name)
			continue
		}
		t.Run(c.Name, func(t *testing.T) {
			if c.Name == "verify" {
				needsSSH(t)
			}
			var out, errOut bytes.Buffer
			exit := Main(append([]string{c.Name}, fx.args...), &out, &errOut, fixtureDeps())
			assertContract(t, schema, out.String(), errOut.String(), exit, fx.want)
		})
	}
	for name := range fixtures {
		if !seen[name] {
			t.Errorf("fixture %q matches no subcommand", name)
		}
	}
}

func TestFixtureDepsSetEveryField(t *testing.T) {
	v := reflect.ValueOf(fixtureDeps())
	for i := range v.NumField() {
		name := v.Type().Field(i).Name
		_, exempt := unsetFixtureDeps[name]
		switch unset := v.Field(i).IsZero(); {
		case unset && !exempt:
			t.Errorf("fixtureDeps leaves Deps.%s unset", name)
		case !unset && exempt:
			t.Errorf("fixtureDeps sets Deps.%s, which unsetFixtureDeps lists as unset", name)
		}
	}
	for name := range unsetFixtureDeps {
		if _, ok := v.Type().FieldByName(name); !ok {
			t.Errorf("Deps has no field %s", name)
		}
	}
}

func TestVersionOutput(t *testing.T) {
	stdout, _, exit := runCLI(Commands(), Deps{Version: "4.5.6"}, "version")
	const want = `{"schema_version":1,"code":"OK","version":"4.5.6"}` + "\n"
	if stdout != want || exit != 0 {
		t.Errorf("stdout = %q, exit = %d; want %q, 0", stdout, exit, want)
	}
}

func TestInvalidArguments(t *testing.T) {
	schema := loadSchema(t)
	cases := []struct {
		name   string
		args   []string
		reason string
	}{
		{"extra argument", []string{"version", "extra"}, "version takes no arguments"},
		{"unknown subcommand", []string{"dial"}, `unknown command "dial"`},
		{"help with argument", []string{"help", "version"}, "help takes no arguments"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stdout, stderr, exit := runCLI(Commands(), fixtureDeps(), tc.args...)
			assertContract(t, schema, stdout, stderr, exit, codes.InvalidArgument)
			if exit != 2 {
				t.Errorf("exit code = %d, want 2", exit)
			}
			if stdout != `{"schema_version":1,"code":"INVALID_ARGUMENT"}`+"\n" {
				t.Errorf("stdout = %q", stdout)
			}
			if !strings.Contains(stderr, tc.reason) {
				t.Errorf("stderr lacks the reason %q: %q", tc.reason, stderr)
			}
			if !strings.Contains(stderr, "usage: remotecc") {
				t.Errorf("stderr lacks the usage text: %q", stderr)
			}
		})
	}
}

func TestHelp(t *testing.T) {
	schema := loadSchema(t)
	for _, name := range []string{"help", "--help", "-h"} {
		t.Run(name, func(t *testing.T) {
			stdout, stderr, exit := runCLI(Commands(), fixtureDeps(), name)
			assertContract(t, schema, stdout, stderr, exit, codes.OK)
			if exit != 0 {
				t.Errorf("exit code = %d, want 0", exit)
			}
			if stdout != `{"schema_version":1,"code":"OK"}`+"\n" {
				t.Errorf("stdout = %q", stdout)
			}
			if !strings.Contains(stderr, "usage: remotecc") {
				t.Errorf("stderr lacks the usage text: %q", stderr)
			}
			for _, c := range Commands() {
				if !strings.Contains(stderr, c.Name) || !strings.Contains(stderr, c.Summary) {
					t.Errorf("usage text lacks subcommand %q: %q", c.Name, stderr)
				}
			}
		})
	}
}

// failingWriter is a stdout that cannot be written to.
type failingWriter struct{ calls int }

func (w *failingWriter) Write([]byte) (int, error) {
	w.calls++
	return 0, errors.New("stdout closed " + secretMarker)
}

func TestStdoutWriteFailure(t *testing.T) {
	entry, _ := codes.Lookup(codes.InternalError)
	for _, tc := range []struct {
		args   []string
		code   codes.Code // the result that could not be written
		detail string
	}{
		{[]string{"version"}, codes.OK, ""},
		{[]string{"dial"}, codes.InvalidArgument, `unknown command "dial"`},
		{[]string{"help"}, codes.OK, ""},
	} {
		args := tc.args
		w := &failingWriter{}
		var stderr bytes.Buffer
		exit := run(Commands(), args, w, &stderr, fixtureDeps())
		if exit != 1 || exit != entry.Exit {
			t.Errorf("%v: exit code = %d, want 1 (INTERNAL_ERROR)", args, exit)
		}
		if w.calls != 1 {
			t.Errorf("%v: stdout written %d times, want 1", args, w.calls)
		}
		got := stderr.String()
		if !strings.Contains(got, "result was "+string(tc.code)+" but could not be written to stdout") ||
			!strings.Contains(got, entry.CLI.Meaning) || !strings.Contains(got, entry.CLI.NextStep) {
			t.Errorf("%v: stderr does not explain the failure: %q", args, got)
		}
		if !strings.Contains(got, tc.detail) {
			t.Errorf("%v: stderr lacks the original reason %q: %q", args, tc.detail, got)
		}
		if strings.Contains(got, secretMarker) {
			t.Errorf("%v: stderr shows the raw write error: %q", args, got)
		}
	}
}

// leaks returns what out, of either stream, gives away of a failure: secret
// material, the text of a panic or an error, the name of a type, a stack.
func leaks(out string) []string {
	var found []string
	for _, s := range []string{
		secretMarker, "leaky", "cli.", "json: ", "runtime error", "interface conversion", "unsupported",
		"func()", "chan int", "nil map", "0x", "goroutine ", ".go:", "MarshalJSON",
	} {
		if strings.Contains(out, s) {
			found = append(found, s)
		}
	}
	return found
}

// leakyError is an error whose text and value show secret material.
type leakyError struct{ key string }

func (e leakyError) Error() string { return "cannot read " + e.key }

// leakyField is a field value whose JSON encoding panics with v, or fails.
type leakyField struct{ v any }

func (f leakyField) MarshalJSON() ([]byte, error) {
	if err, ok := f.v.(error); ok {
		return nil, err
	}
	panic(f.v)
}

func TestFailuresDoNotLeak(t *testing.T) {
	schema := loadSchema(t)
	const (
		panicked     = "remotecc: panic\n"
		rejected     = "remotecc: subcommand result rejected: field cannot be encoded as JSON\n"
		collides     = "remotecc: subcommand result rejected: field collides with the output envelope\n"
		unregistered = "remotecc: subcommand returned an unregistered result code\n"
	)
	panics := func(f func()) func(Deps, []string) Result {
		return func(Deps, []string) Result { f(); return Result{Code: codes.OK} }
	}
	returns := func(name string, v any) func(Deps, []string) Result {
		return func(Deps, []string) Result {
			return Result{Code: codes.OK, Fields: map[string]any{name: v}, Detail: secretMarker}
		}
	}
	for name, tc := range map[string]struct {
		run    func(Deps, []string) Result
		detail string
	}{
		"panic, string": {panics(func() { panic(secretMarker) }), "remotecc: panic in x\n"},
		"panic, error":  {panics(func() { panic(leakyError{secretMarker}) }), "remotecc: panic in x\n"},
		"panic, struct": {panics(func() { panic(leakyField{secretMarker}) }), "remotecc: panic in x\n"},
		"panic, nil":    {panics(func() { panic(nil) }), "remotecc: panic in x\n"},
		"panic, conversion": {panics(func() {
			var v any = leakyError{secretMarker}
			_ = v.(fmt.Stringer)
		}), "remotecc: panic in x\n"},
		"panic, nil map": {panics(func() { var m map[string]string; m[secretMarker] = "" }), "remotecc: panic in x\n"},

		"MarshalJSON panics, string": {returns("f", leakyField{secretMarker}), panicked},
		"MarshalJSON panics, struct": {returns(secretMarker, leakyField{leakyField{secretMarker}}), panicked},
		"MarshalJSON panics, nested": {returns(secretMarker, map[string]any{secretMarker: []any{leakyField{secretMarker}}}), panicked},

		"MarshalJSON fails":   {returns(secretMarker, leakyField{leakyError{secretMarker}}), rejected},
		"MarshalJSON, syntax": {returns(secretMarker, json.RawMessage(secretMarker)), rejected},
		"func":                {returns(secretMarker, func() {}), rejected},
		"chan":                {returns(secretMarker, struct{ F chan int }{}), rejected},
		"number":              {returns(secretMarker, json.Number(secretMarker)), rejected},
		"map key":             {returns(secretMarker, map[leakyField]string{{secretMarker}: secretMarker}), rejected},
		"reserved field":      {returns("Code", secretMarker), collides},

		"unregistered code": {func(Deps, []string) Result {
			return Result{Code: secretMarker, Detail: secretMarker, Fields: map[string]any{secretMarker: secretMarker}}
		}, unregistered},
	} {
		t.Run(name, func(t *testing.T) {
			cmds := []Command{{Name: "x", Summary: "s", Run: tc.run}}
			stdout, stderr, exit := runCLI(cmds, Deps{Version: secretMarker}, "x")
			assertContract(t, schema, stdout, stderr, exit, codes.InternalError)
			if stdout != `{"schema_version":1,"code":"INTERNAL_ERROR"}`+"\n" || exit != 1 {
				t.Errorf("stdout = %q, exit = %d", stdout, exit)
			}
			if want := tc.detail + explanation(codes.InternalError); stderr != want {
				t.Errorf("stderr = %q, want %q", stderr, want)
			}
			if l := leaks(stdout + stderr); l != nil {
				t.Errorf("leaked %q", l)
			}

			// The same when stdout cannot be written to.
			var errOut bytes.Buffer
			if exit := run(cmds, []string{"x"}, &failingWriter{}, &errOut, Deps{Version: secretMarker}); exit != 1 {
				t.Errorf("stdout fails: exit = %d", exit)
			}
			if l := leaks(errOut.String()); l != nil {
				t.Errorf("stdout fails: leaked %q", l)
			}
		})
	}
}

// TestLeaksAreFound proves that the check above is not vacuous: it finds each
// text that a failure could give away.
func TestLeaksAreFound(t *testing.T) {
	recovered := func(f func()) (v any) {
		defer func() { v = recover() }()
		f()
		return nil
	}
	encoding := func(v any) error {
		_, err := json.Marshal(v)
		return err
	}
	for name, text := range map[string]string{
		"secret":          fmt.Sprint(recovered(func() { panic(secretMarker) })),
		"struct":          fmt.Sprintf("%v", leakyField{secretMarker}),
		"type of a value": fmt.Sprintf("%T", leakyField{}),
		"conversion":      fmt.Sprint(recovered(func() { var v any = 1; _ = v.(fmt.Stringer) })),
		"nil map":         fmt.Sprint(recovered(func() { var m map[string]string; m["a"] = "" })),
		"index":           fmt.Sprint(recovered(func() { var a []int; _ = a[len(os.Args)] })),
		"func":            encoding(func() {}).Error(),
		"chan":            encoding(make(chan int)).Error(),
		"MarshalJSON":     encoding(leakyField{errors.New("no")}).Error(),
		"field name":      fmt.Sprintf("field %q cannot be encoded as JSON", secretMarker),
		"pointer":         fmt.Sprintf("%v", new(int)),
		"stack":           string(debug.Stack()),
	} {
		if leaks("remotecc: "+text+"\n"+explanation(codes.InternalError)) == nil {
			t.Errorf("%s: not found in %q", name, text)
		}
	}
	if l := leaks(explanation(codes.InternalError)); l != nil {
		t.Errorf("%q found in the explanation", l)
	}

	// The former texts, through the real exit.
	for name, detail := range map[string]string{
		"value": fmt.Sprintf("panic in x: %v", secretMarker),
		"field": fmt.Sprintf("subcommand result rejected: field %q cannot be encoded as JSON", secretMarker),
		"code":  fmt.Sprintf("subcommand returned unregistered result code %q", secretMarker),
	} {
		cmds := []Command{{Name: "x", Summary: "s", Run: func(Deps, []string) Result {
			return Result{Code: codes.InternalError, Detail: detail}
		}}}
		if stdout, stderr, _ := runCLI(cmds, Deps{}, "x"); leaks(stdout+stderr) == nil {
			t.Errorf("%s: not found in %q", name, stderr)
		}
	}
}

// panickyWriter is an output stream whose Write panics.
type panickyWriter struct{}

func (panickyWriter) Write([]byte) (int, error) { panic("write-boom") }

func TestPanickingWritersDoNotEscape(t *testing.T) {
	var buf bytes.Buffer
	if exit := run(Commands(), []string{"version"}, panickyWriter{}, &buf, fixtureDeps()); exit != 1 {
		t.Errorf("panicking stdout: exit code = %d, want 1", exit)
	}
	buf.Reset()
	// stdout already holds the OK line, so the exit code must match it.
	if exit := run(Commands(), []string{"version"}, &buf, panickyWriter{}, fixtureDeps()); exit != 0 {
		t.Errorf("panicking stderr: exit code = %d, want 0 (OK is on stdout)", exit)
	}
	if !strings.Contains(buf.String(), `"code":"OK"`) {
		t.Errorf("panicking stderr: stdout = %q, want the OK line", buf.String())
	}
}

func TestBadResultsBecomeInternalError(t *testing.T) {
	schema := loadSchema(t)
	results := map[string]Result{
		"unregistered code":            {Code: "NOT_A_REGISTERED_CODE"},
		"empty code":                   {},
		"reserved field":               {Code: codes.OK, Fields: map[string]any{"code": "INSTALLED"}},
		"reserved version":             {Code: codes.OK, Fields: map[string]any{"schema_version": 2}},
		"reserved field, other case":   {Code: codes.OK, Fields: map[string]any{"Code": "INSTALLED"}},
		"reserved version, other case": {Code: codes.OK, Fields: map[string]any{"SCHEMA_VERSION": 2}},
		"unencodable field":            {Code: codes.OK, Fields: map[string]any{"f": func() {}}},
	}
	for name, res := range results {
		t.Run(name, func(t *testing.T) {
			cmds := []Command{{Name: "x", Summary: "s", Run: func(Deps, []string) Result { return res }}}
			stdout, stderr, exit := runCLI(cmds, fixtureDeps(), "x")
			assertContract(t, schema, stdout, stderr, exit, codes.InternalError)
			if stdout != `{"schema_version":1,"code":"INTERNAL_ERROR"}`+"\n" || exit != 1 {
				t.Errorf("stdout = %q, exit = %d", stdout, exit)
			}
		})
	}
}

func TestFieldsFollowTheEnvelopeInKeyOrder(t *testing.T) {
	schema := loadSchema(t)
	cmds := []Command{{Name: "x", Summary: "s", Run: func(Deps, []string) Result {
		return Result{
			Code:   codes.ConnectionVerified,
			Fields: map[string]any{"vm_hostname": "host", "device_id": "dev", "checks": []string{"a\nb"}, "hint": "--user <id> & more"},
			Detail: "detail for people",
		}
	}}}
	stdout, stderr, exit := runCLI(cmds, fixtureDeps(), "x")
	assertContract(t, schema, stdout, stderr, exit, codes.ConnectionVerified)
	const want = `{"schema_version":1,"code":"CONNECTION_VERIFIED","checks":["a\nb"],"device_id":"dev","hint":"--user <id> & more","vm_hostname":"host"}` + "\n"
	if stdout != want {
		t.Errorf("stdout = %q, want %q", stdout, want)
	}
	if !strings.Contains(stderr, "detail for people") || strings.Contains(stdout, "detail for people") {
		t.Errorf("detail is not confined to stderr: stdout %q, stderr %q", stdout, stderr)
	}
}

// TestContractCheckCatchesViolations proves the assertions used above are
// not vacuous: each broken run must be reported.
func TestContractCheckCatchesViolations(t *testing.T) {
	schema := loadSchema(t)
	ok, _ := codes.Lookup(codes.OK)
	goodErr := ok.CLI.Meaning + "\n" + ok.CLI.NextStep + "\n"
	cases := map[string]struct {
		stdout, stderr string
		exit           int
	}{
		"secret on stdout":     {`{"schema_version":1,"code":"OK","key":"` + secretMarker + `"}` + "\n", goodErr, 0},
		"two lines":            {`{"schema_version":1,"code":"OK"}` + "\n\n", goodErr, 0},
		"no newline":           {`{"schema_version":1,"code":"OK"}`, goodErr, 0},
		"not json":             {"OK\n", goodErr, 0},
		"wrong schema version": {`{"schema_version":2,"code":"OK"}` + "\n", goodErr, 0},
		"missing code":         {`{"schema_version":1}` + "\n", goodErr, 0},
		"unregistered code":    {`{"schema_version":1,"code":"NOPE"}` + "\n", goodErr, 0},
		"wrong exit code":      {`{"schema_version":1,"code":"OK"}` + "\n", goodErr, 2},
		"silent stderr":        {`{"schema_version":1,"code":"OK"}` + "\n", "", 0},
		"explanation on stdout": {
			`{"schema_version":1,"code":"OK","text":"` + ok.CLI.Meaning + `"}` + "\n", goodErr, 0,
		},
	}
	for name, tc := range cases {
		if len(contractProblems(schema, tc.stdout, tc.stderr, tc.exit, codes.OK)) == 0 {
			t.Errorf("%s: the contract check reported nothing", name)
		}
	}
	if p := contractProblems(schema, `{"schema_version":1,"code":"OK","extra":[1]}`+"\n", goodErr, 0, codes.OK); len(p) != 0 {
		t.Errorf("a conforming run with an extra field was rejected: %v", p)
	}
}

func TestSchemaValidatorRejectsUnknownKeywords(t *testing.T) {
	inst := map[string]any{"schema_version": float64(1), "code": "OK"}
	for name, mutate := range map[string]func(s map[string]any){
		"top level":   func(s map[string]any) { s["minProperties"] = float64(1) },
		"in property": func(s map[string]any) { s["properties"].(map[string]any)["code"].(map[string]any)["pattern"] = "^O" },
		"in $defs":    func(s map[string]any) { s["$defs"].(map[string]any)["code"].(map[string]any)["minLength"] = float64(1) },
		"bad type":    func(s map[string]any) { s["$defs"].(map[string]any)["code"].(map[string]any)["type"] = "integer" },
		"bad $ref": func(s map[string]any) {
			s["properties"].(map[string]any)["code"].(map[string]any)["$ref"] = "#/$defs/nope"
		},
	} {
		schema := loadSchema(t)
		if err := validateSchema(schema, schema, inst, "$"); err != nil {
			t.Fatalf("pristine schema rejected a valid line: %v", err)
		}
		mutate(schema)
		if err := validateSchema(schema, schema, inst, "$"); err == nil {
			t.Errorf("%s: validator accepted a schema it does not fully understand", name)
		}
	}
	closed := loadSchema(t)
	closed["additionalProperties"] = false
	extra := map[string]any{"schema_version": float64(1), "code": "OK", "version": "1"}
	if err := validateSchema(closed, closed, extra, "$"); err == nil {
		t.Error("validator ignored additionalProperties: false")
	}
}

// TestEnvelopeMatchesSchemaRequired ties the Go envelope to the generated
// schema, which the generator renders without importing this package.
func TestEnvelopeMatchesSchemaRequired(t *testing.T) {
	var fields []string
	typ := reflect.TypeFor[Envelope]()
	for i := range typ.NumField() {
		name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		if name == "" || name == "-" {
			t.Errorf("Envelope.%s has no JSON name", typ.Field(i).Name)
		}
		fields = append(fields, name)
	}
	var required []string
	for _, r := range loadSchema(t)["required"].([]any) {
		required = append(required, r.(string))
	}
	if !slices.Equal(fields, required) {
		t.Errorf("Envelope JSON fields %v differ from schema required %v", fields, required)
	}
	props := loadSchema(t)["properties"].(map[string]any)
	for _, f := range fields {
		if _, ok := props[f]; !ok {
			t.Errorf("schema has no property for envelope field %q", f)
		}
	}
	// Of the fields of subcommands only the log of status --logs is declared.
	if _, ok := props["logs"]; !ok || len(props) != len(fields)+1 {
		t.Errorf("schema declares %d properties, envelope has %d fields", len(props), len(fields))
	}
	schema := loadSchema(t)
	for logs, ok := range map[string]bool{`[]`: true, `["a","b"]`: true, `["a",1]`: false, `"a"`: false} {
		var inst any
		if err := json.Unmarshal([]byte(`{"schema_version":1,"code":"OK","logs":`+logs+`}`), &inst); err != nil {
			t.Fatal(err)
		}
		if err := validateSchema(schema, schema, inst, "$"); (err == nil) != ok {
			t.Errorf("logs %s: %v", logs, err)
		}
	}
}

func TestEveryRegisteredCodeEncodesToAConformingLine(t *testing.T) {
	schema := loadSchema(t)
	for _, e := range codes.All() {
		cmds := []Command{{Name: "x", Summary: "s", Run: func(Deps, []string) Result { return Result{Code: e.Code} }}}
		stdout, stderr, exit := runCLI(cmds, fixtureDeps(), "x")
		assertContract(t, schema, stdout, stderr, exit, e.Code)
	}
}
