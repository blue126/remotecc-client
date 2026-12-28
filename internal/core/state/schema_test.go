package state

import (
	"math/rand/v2"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/blue126/remotecc-client/internal/core/bundle"
	"github.com/blue126/remotecc-client/internal/port"
)

// entry returns the field entry of object.field in table.
func entry(t *testing.T, table Table, object, field string) bundle.Constraint {
	t.Helper()
	for _, c := range table.Fields {
		if c.Object == object && c.Field == field {
			return c
		}
	}
	t.Fatalf("no constraint entry for %s.%s", object, field)
	return bundle.Constraint{}
}

// kindEntry returns the kind entry of kind.
func kindEntry(t *testing.T, kind port.IdentityKind) KindConstraint {
	t.Helper()
	for _, k := range StateConstraints().Kinds {
		if k.Kind == kind {
			return k
		}
	}
	t.Fatalf("no kind entry for %s", kind)
	return KindConstraint{}
}

// accepts reports whether the string rules of c accept s, the way a JSON
// Schema validator applies them: maxLength in code points.
func accepts(c bundle.Constraint, s string) bool {
	if c.Pattern != "" && !regexp.MustCompile(c.Pattern).MatchString(s) {
		return false
	}
	if c.MaxLength != 0 && utf8.RuneCountInString(s) > c.MaxLength {
		return false
	}
	if c.Enum != nil && !slices.Contains(c.Enum, s) {
		return false
	}
	return c.Const == nil || c.Const == any(s)
}

// acceptsInt reports whether the integer rules of c accept n.
func acceptsInt(c bundle.Constraint, n int) bool {
	return (c.Minimum == nil || n >= *c.Minimum) && (c.Maximum == nil || n <= *c.Maximum)
}

// acceptsItems reports whether the item count rules of c accept n items.
func acceptsItems(c bundle.Constraint, n int) bool {
	return (c.MinItems == nil || n >= *c.MinItems) && (c.MaxItems == nil || n <= *c.MaxItems)
}

// samples returns the boundary values plus random strings over alphabet,
// up to maxRunes code points long. The seed is fixed so that a failure
// repeats.
func samples(boundary []string, alphabet []rune, maxRunes int) []string {
	r := rand.New(rand.NewPCG(1, 2))
	out := slices.Clone(boundary)
	for range 20000 {
		b := make([]rune, r.IntN(maxRunes+1))
		for i := range b {
			b[i] = alphabet[r.IntN(len(alphabet))]
		}
		out = append(out, string(b))
	}
	return out
}

// mixed is an alphabet of every kind of character the checks treat apart.
var mixed = []rune{
	0, '\t', '\n', '\r', 0x1f, ' ', '!', '"', '-', '.', '/', '\\', ':', '?', '0', '1', '9', 'A', 'C', 'S', 'Z', '_', 'a', 'c', 'z', '~', 0x7f,
	0x80, 0x85, 0x9f, 0xa0, 0x2028, 0x3000, 0xfeff, '线', '路', 0x1f600,
}

// assertWider fails for every value the check accepts and the rule does not,
// and when the check accepts none, which would prove nothing.
func assertWider(t *testing.T, name string, rule func(string) bool, values []string, check func(string) bool) {
	t.Helper()
	accepted := 0
	for _, v := range values {
		if !check(v) {
			continue
		}
		accepted++
		if !rule(v) {
			t.Errorf("%s: the code accepts %q, the schema rule does not", name, v)
		}
	}
	if accepted == 0 {
		t.Errorf("%s: no sample is accepted; the test proves nothing", name)
	}
}

// assertRefused fails for every value the rule accepts.
func assertRefused(t *testing.T, name string, rule func(string) bool, values ...string) {
	t.Helper()
	for _, v := range values {
		if rule(v) {
			t.Errorf("%s: the schema rule accepts %q", name, v)
		}
	}
}

func TestRouteRule(t *testing.T) {
	c := entry(t, StateConstraints(), "State", "route")
	boundary := []string{
		"", "x", "主线路", strings.Repeat("线", maxRouteRunes), strings.Repeat("线", maxRouteRunes+1),
		strings.Repeat("\U0001f600", maxRouteRunes), strings.Repeat("\U0001f600", maxRouteRunes+1),
		"a b", " ", "a\tb", "a\u00a0b", "a\u3000b", "a\u2028b", "a\u0085", "\x7f", "a\x00", "a\n", "/etc/hosts",
	}
	rule := func(v string) bool { return accepts(c, v) }
	assertWider(t, "route", rule, samples(boundary, mixed, maxRouteRunes+3), validRoute)
	// White space other than controls is allowed, unlike a route name of
	// the control protocol.
	for _, v := range []string{"a b", " ", "a\u3000b", strings.Repeat("线", maxRouteRunes)} {
		if !validRoute(v) || !rule(v) {
			t.Errorf("route %q: code %v, schema %v; want both to accept", v, validRoute(v), rule(v))
		}
	}
	assertRefused(t, "route", rule, "", strings.Repeat("线", maxRouteRunes+1), "a\tb", "a\x00", "\x7f", "a\u0085")
}

func TestKindRule(t *testing.T) {
	c := entry(t, StateConstraints(), "Employee", "kind")
	values := []string{"uid", "sid", "gid", "UID", "", " uid", "uid\n"}
	assertWider(t, "kind", func(v string) bool { return accepts(c, v) }, values, func(v string) bool {
		k := port.IdentityKind(v)
		return port.Identity{Kind: k, Value: map[port.IdentityKind]string{port.IdentityUID: "0", port.IdentitySID: "S-1-5-18"}[k]}.WellFormed()
	})
	assertRefused(t, "kind", func(v string) bool { return accepts(c, v) }, values[2:]...)
	var kinds []string
	for _, k := range StateConstraints().Kinds {
		kinds = append(kinds, string(k.Kind))
	}
	if !slices.Equal(kinds, c.Enum) {
		t.Errorf("kind entries %v, want one for each of %v", kinds, c.Enum)
	}
}

func TestAccountRules(t *testing.T) {
	digits := []rune("0123456789-S+ a")
	uid := kindEntry(t, port.IdentityUID).Value
	uidBoundary := []string{"0", "1", "501", "4294967294", "4294967295", "9999999999", "10000000000", "00", "01", "-1", "+1", " 1", "1\n", "", "１"}
	wellFormed := func(kind port.IdentityKind) func(string) bool {
		return func(v string) bool { return port.Identity{Kind: kind, Value: v}.WellFormed() }
	}
	assertWider(t, "uid", func(v string) bool { return accepts(uid, v) }, samples(uidBoundary, digits, 12), wellFormed(port.IdentityUID))
	assertRefused(t, "uid", func(v string) bool { return accepts(uid, v) }, "00", "01", "-1", "+1", "", "10000000000", "1\n", "S-1-5-18")

	sid := kindEntry(t, port.IdentitySID).Value
	sub := strings.Repeat("-4294967295", 15)
	sidBoundary := []string{
		"S-1-5-18", "S-1-5-21-1-2-3-1001", "S-1-0-0", "S-1-281474976710655-4294967295", "S-1-281474976710656-1", "S-1-5-4294967296",
		"S-1-5" + sub, "S-1-5" + sub + "-1", "S-1-5", "S-1-05-18", "S-1-5-018", "S-2-5-18", "s-1-5-18", "S-1-5-18-", "S-1--5", "S-1-5-18\n",
		"S-1-999999999999999-9999999999", "S-1-1000000000000000-1", "S-1-5-10000000000",
	}
	sidSamples := samples(sidBoundary, digits, 24)
	for i := range 2000 { // shaped values are rare among random strings
		sidSamples = append(sidSamples, "S-1-"+strconv.Itoa(i%7)+strings.Repeat("-"+strconv.Itoa(i), 1+i%17))
	}
	assertWider(t, "sid", func(v string) bool { return accepts(sid, v) }, sidSamples, wellFormed(port.IdentitySID))
	assertRefused(t, "sid", func(v string) bool { return accepts(sid, v) }, "S-1-5", "S-1-05-18", "S-1-5-018", "S-1-5"+sub+"-1", "S-1-5-18\n", "501")
}

func TestStateDirRules(t *testing.T) {
	for _, tc := range []struct {
		kind     port.IdentityKind
		boundary []string
		refused  []string
	}{
		{port.IdentityUID, []string{
			"/", "/a", "/Users/e/EmployeeWorkspace/remotecc/demo", "/a\n", "/a b", "/" + strings.Repeat("a", maxStateDirLen-1),
			"/" + strings.Repeat("a", maxStateDirLen), "/" + strings.Repeat("目", 341), "/" + strings.Repeat("目", 342),
			"", "a/b", "~/a", `C:\x`, `\\srv\share`, "/a\x00",
		}, []string{"", "a/b", "~/a", `C:\x`, "/a\x00"}},
		{port.IdentitySID, []string{
			`C:\x`, `c:/e`, `Z:\`, `C:\` + strings.Repeat("a", maxStateDirLen-3), `C:\` + strings.Repeat("a", maxStateDirLen-2),
			`\\srv\home\e`, `//srv/share`, `\\srv\s`, `\\..\s`, `\\??\s`, `\\.x\s`,
			`\\?\C:\e`, `\\.\pipe\x`, `\\srv`, `\\srv\`, `\\srv\\x`, `\\\s`, `C:e`, `\e`, `/e`, "", `1:\x`, `C:\a` + "\x00", "/" + strings.Repeat("a", 5),
		}, []string{`\\?\C:\e`, `\\.\pipe\x`, `\\srv`, `\\srv\`, `\\srv\\x`, `C:e`, `\e`, "/e", "", `1:\x`, `C:\a` + "\x00"}},
	} {
		c := kindEntry(t, tc.kind).StateDir
		rule := func(v string) bool { return accepts(c, v) }
		check := func(v string) bool { return validStateDir(tc.kind, v) }
		assertWider(t, string(tc.kind)+" state dir", rule, samples(tc.boundary, mixed, 12), check)
		// Prefixes make shaped values likely.
		var shaped []string
		for _, v := range samples(nil, mixed, 8) {
			shaped = append(shaped, "/"+v, `C:\`+v, `\\`+v, `\\s\`+v, `\\`+v+`\x`)
		}
		assertWider(t, string(tc.kind)+" state dir", rule, shaped, check)
		assertRefused(t, string(tc.kind)+" state dir", rule, tc.refused...)
	}
}

// TestDeviceRules varies one field of a valid device at a time: every value
// that Device.valid accepts, the rule of the field accepts too.
func TestDeviceRules(t *testing.T) {
	table := DeviceConstraints()
	_, base, _ := Examples()
	if !base.valid() {
		t.Fatal("the example device is not valid")
	}
	keyAlphabet := []rune("AEIMQUYcgkosw048+/=Bh\n ")
	addrAlphabet := []rune("0123456789./ :a")
	for _, tc := range []struct {
		field    string
		set      func(d *Device, v string)
		boundary []string
		alphabet []rune
		maxRunes int
	}{
		{"device_id", func(d *Device, v string) { d.DeviceID = v }, []string{"a", "demo", "a" + strings.Repeat("-", 27), "a" + strings.Repeat("-", 28), "9a", "A", ""},
			[]rune("az09-A_"), 30},
		{"vm_hostname", func(d *Device, v string) { d.VMHostname = v }, []string{"oci-hub-a", "oci-hub-a" + strings.Repeat("9", 19), "oci-hub-a" + strings.Repeat("9", 20), "oci-hub-", "vm1"},
			[]rune("oci-hubaz09"), 30},
		{"hub_public_key", func(d *Device, v string) { d.HubPublicKey = v }, []string{key32(1), key32(255), key32(0), key32(8)[:42] + "h=", key32(9) + "\n"},
			keyAlphabet, 46},
		{"client_public_key", func(d *Device, v string) { d.ClientPublicKey = v }, []string{key32(1), key32(254), key32(0)},
			keyAlphabet, 46},
		{"device_address", func(d *Device, v string) { d.DeviceAddress = v }, []string{"0.0.0.0/32", "255.255.255.255/32", "198.51.100.020/32", "198.51.100.20", "192.0.2.10/32"},
			addrAlphabet, 20},
		{"gateway", func(d *Device, v string) { d.Gateway = v }, []string{"0.0.0.0", "255.255.255.255", "198.51.100.20", "192.0.2.256", "192.0.2.010"},
			addrAlphabet, 17},
	} {
		c := entry(t, table, "Device", tc.field)
		values := samples(tc.boundary, tc.alphabet, tc.maxRunes)
		if tc.alphabet[0] == 'A' { // keys: random canonical keys too
			r := rand.New(rand.NewPCG(3, 4))
			for range 2000 {
				var raw [keySize]byte
				for i := range raw {
					raw[i] = byte(r.IntN(256))
				}
				values = append(values, b64(raw[:]))
			}
		}
		assertWider(t, tc.field, func(v string) bool { return accepts(c, v) }, values, func(v string) bool {
			d := base
			tc.set(&d, v)
			return d.valid()
		})
	}

	mtu := entry(t, table, "Device", "mtu")
	accepted := 0
	for n := -1; n <= 70000; n++ {
		d := base
		d.MTU = n
		if d.valid() {
			accepted++
			if !acceptsInt(mtu, n) {
				t.Errorf("mtu: the code accepts %d, the schema rule does not", n)
			}
		}
	}
	if accepted == 0 || acceptsInt(mtu, 1279) || acceptsInt(mtu, 1501) {
		t.Errorf("mtu: %d accepted; rule %+v", accepted, mtu)
	}

	endpoints := entry(t, table, "Device", "endpoints")
	name := entry(t, table, "Endpoint", "name")
	host := entry(t, table, "Endpoint", "host")
	for n := range 12 {
		d := base
		d.Endpoints = nil
		for i := range n {
			d.Endpoints = append(d.Endpoints, bundle.Endpoint{Name: "n" + strconv.Itoa(i), Host: "hub.example.com"})
		}
		if d.valid() && !acceptsItems(endpoints, n) {
			t.Errorf("endpoints: the code accepts %d items, the schema rule does not", n)
		}
	}
	if acceptsItems(endpoints, 0) || acceptsItems(endpoints, 9) {
		t.Errorf("endpoints: rule %+v accepts 0 or 9 items", endpoints)
	}
	long := strings.Repeat("a", 63)
	for _, tc := range []struct {
		field    string
		c        bundle.Constraint
		set      func(e *bundle.Endpoint, v string)
		boundary []string
		alphabet []rune
	}{
		{"name", name, func(e *bundle.Endpoint, v string) { e.Name = v }, []string{
			"主线路", strings.Repeat("线", 32), strings.Repeat("线", 33), "a b", "a\tb", "a\u3000b", "", "/etc/hosts",
		}, mixed},
		{"host", host, func(e *bundle.Endpoint, v string) { e.Host = v }, []string{
			"a.b", "hub.example.com", "203.0.113.30", "203.0.113.256", "a.1", "A.b", "a.b.", "a.b:1", "a", "",
			strings.Repeat(long+".", 3) + strings.Repeat("a", 61), strings.Repeat(long+".", 3) + strings.Repeat("a", 62), long + ".a", "a" + long + ".a",
		}, []rune("ab09.-A:")},
	} {
		assertWider(t, "endpoint "+tc.field, func(v string) bool { return accepts(tc.c, v) }, samples(tc.boundary, tc.alphabet, 34), func(v string) bool {
			d := base
			d.Endpoints = []bundle.Endpoint{{Name: "主线路", Host: "hub.example.com"}}
			tc.set(&d.Endpoints[0], v)
			return d.valid()
		})
	}
}

// TestDeviceRulesAreTheManifestRules proves that device.json reuses the rules
// of bundle.Constraints and that the entries of Endpoint are the manifest
// entries themselves.
func TestDeviceRulesAreTheManifestRules(t *testing.T) {
	manifest := map[string]bundle.Constraint{}
	for _, c := range bundle.Constraints() {
		manifest[c.Object+"."+c.Field] = c
	}
	from := map[string]string{
		"device_id": "device_id", "vm_hostname": "vm_hostname", "hub_public_key": "wireguard_public_key",
		"client_public_key": "client_wireguard_public_key", "device_address": "wireguard_address",
		"gateway": "ssh_gateway", "endpoints": "endpoints", "mtu": "mtu",
		"desktop_url": "desktop_url", "tls_certificate_sha256": "tls_certificate_sha256",
	}
	rulesOf := func(c bundle.Constraint) bundle.Constraint {
		c.Object, c.Field, c.Description = "", "", ""
		return c
	}
	for _, c := range DeviceConstraints().Fields {
		switch {
		case c.Object == "Endpoint":
			if !reflect.DeepEqual(c, manifest["Endpoint."+c.Field]) {
				t.Errorf("Endpoint.%s differs from the manifest entry", c.Field)
			}
		case c.Field == "schema_version":
		default:
			m, ok := manifest["ManifestV3."+from[c.Field]]
			if !ok || !reflect.DeepEqual(rulesOf(c), rulesOf(m)) {
				t.Errorf("Device.%s: %+v, want the rules of ManifestV3.%s", c.Field, rulesOf(c), from[c.Field])
			}
		}
	}
	m := AntiRollbackConstraints().Maps[0]
	if !reflect.DeepEqual(rulesOf(m.Key), rulesOf(manifest["ManifestV3.device_id"])) ||
		!reflect.DeepEqual(rulesOf(m.Value), rulesOf(manifest["ManifestV3.issued_at"])) {
		t.Errorf("issued_at: keys %+v, values %+v; want the manifest rules of device_id and issued_at", m.Key, m.Value)
	}
}

func TestIssuedAtRules(t *testing.T) {
	m := AntiRollbackConstraints().Maps
	if len(m) != 1 || m[0].Object != "AntiRollback" || m[0].Field != "issued_at" {
		t.Fatalf("map entries = %+v", m)
	}
	key, value := m[0].Key, m[0].Value
	const at = "2026-11-20T08:00:00Z"
	keys := samples([]string{"a", "demo", "a" + strings.Repeat("-", 27), "a" + strings.Repeat("-", 28), "", "A", "9a"}, []rune("az09-A"), 30)
	assertWider(t, "issued_at key", func(v string) bool { return accepts(key, v) }, keys, func(v string) bool {
		return AntiRollback{IssuedAt: map[string]string{v: at}}.valid()
	})
	times := samples([]string{
		at, "0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "2024-02-29T00:00:00Z", "0000-12-31T23:59:59Z",
		"2026-11-20T08:00:00.5Z", "2026-11-20T08:00:00+00:00", "2026-02-29T00:00:00Z", "2026-11-20T24:00:00Z", "",
	}, []rune("0123456789-T:Z.+"), 22)
	r := rand.New(rand.NewPCG(5, 6))
	for range 5000 { // shaped values are rare among random strings
		times = append(times, strconv.Itoa(1000+r.IntN(9000))+"-"+two(r.IntN(14))+"-"+two(r.IntN(33))+"T"+two(r.IntN(26))+":"+two(r.IntN(61))+":"+two(r.IntN(62))+"Z")
	}
	assertWider(t, "issued_at value", func(v string) bool { return accepts(value, v) }, times, func(v string) bool {
		return AntiRollback{IssuedAt: map[string]string{"demo": v}}.valid()
	})
	assertRefused(t, "issued_at value", func(v string) bool { return accepts(value, v) }, "2026-11-20T08:00:00.5Z", "2026-11-20T08:00:00+00:00", "")
	assertRefused(t, "issued_at key", func(v string) bool { return accepts(key, v) }, "", "A", "9a")
}

func two(n int) string { return string([]byte{byte('0' + n/10%10), byte('0' + n%10)}) }

// TestVersionRule matches readable: version 1 and every later one.
func TestVersionRule(t *testing.T) {
	for _, table := range []Table{StateConstraints(), DeviceConstraints(), AntiRollbackConstraints()} {
		c := table.Fields[0]
		if c.Field != "schema_version" {
			t.Fatalf("%s: the first entry is %s", c.Object, c.Field)
		}
		for _, v := range []int{0, 1, 2, 100} {
			if got, want := acceptsInt(c, v), (document{version: v}).readable(); got != want {
				t.Errorf("%s: version %d: schema %v, code %v", c.Object, v, got, want)
			}
		}
	}
}

// TestExamplesAreValid proves the examples, encoded as the schemas show them, are
// files the code reads back as they are.
func TestExamplesAreValid(t *testing.T) {
	s, d, a := Examples()
	for name, tc := range map[string]struct {
		encode func() ([]byte, error)
		decode func(document) (any, bool)
		want   any
	}{
		"state":        {func() ([]byte, error) { return marshal(s) }, func(doc document) (any, bool) { return decodeState(doc) }, s},
		"device":       {func() ([]byte, error) { return marshal(d) }, func(doc document) (any, bool) { return decodeDevice(doc) }, d},
		"antirollback": {func() ([]byte, error) { return marshal(a) }, func(doc document) (any, bool) { return decodeAntiRollback(doc) }, a},
	} {
		data, err := tc.encode()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, ok := tc.decode(parseDocument(data))
		if !ok || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: read back %+v, %v; want %+v", name, got, ok, tc.want)
		}
	}
	if len(a.RejectedReleases) == 0 || len(a.IssuedAt) == 0 || d.HubPublicKey == d.ClientPublicKey {
		t.Error("the examples should show every kind of value")
	}
}

// TestTablesCoverTheTypes keeps the tables in step with the types; the
// generator refuses a mismatch as well.
func TestTablesCoverTheTypes(t *testing.T) {
	for _, tc := range []struct {
		table Table
		types []reflect.Type
	}{
		{StateConstraints(), []reflect.Type{reflect.TypeFor[State](), reflect.TypeFor[Employee](), reflect.TypeFor[Switch]()}},
		{DeviceConstraints(), []reflect.Type{reflect.TypeFor[Device](), reflect.TypeFor[bundle.Endpoint]()}},
		{AntiRollbackConstraints(), []reflect.Type{reflect.TypeFor[AntiRollback]()}},
	} {
		var want, got []string
		for _, typ := range tc.types {
			for _, name := range jsonFields(typ) {
				name, _, _ = strings.Cut(name, ",")
				want = append(want, typ.Name()+"."+name)
			}
		}
		for _, c := range tc.table.Fields {
			got = append(got, c.Object+"."+c.Field)
			if c.Description == "" {
				t.Errorf("%s.%s has no description", c.Object, c.Field)
			}
		}
		slices.Sort(want)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("entries %v, want %v", got, want)
		}
		if tc.table.Description == "" {
			t.Errorf("%v: no description", tc.types[0])
		}
	}
}
