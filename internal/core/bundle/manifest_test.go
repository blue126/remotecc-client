package bundle

import (
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// constraintProblems checks that table has exactly one type-compatible entry
// for every field of root and of the structs nested in it.
func constraintProblems(root reflect.Type, table []Constraint) []string {
	var problems []string
	bad := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }

	fields := map[string]reflect.Type{}
	var collect func(t reflect.Type)
	collect = func(t reflect.Type) {
		for i := range t.NumField() {
			f := t.Field(i)
			name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name == "" || name == "-" {
				bad("%s.%s has no JSON name", t.Name(), f.Name)
				continue
			}
			if (f.Type.Kind() == reflect.Pointer) != (opts == "omitempty") {
				bad("%s.%s: an optional field is a pointer with omitempty", t.Name(), name)
			}
			ft := f.Type
			if ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			fields[t.Name()+"."+name] = ft
			if ft.Kind() == reflect.Slice {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				collect(ft)
			}
		}
	}
	collect(root)

	seen := map[string]bool{}
	for _, c := range table {
		at := c.Object + "." + c.Field
		ft, ok := fields[at]
		switch {
		case !ok:
			bad("%s: no such field", at)
			continue
		case seen[at]:
			bad("%s: duplicate entry", at)
		}
		seen[at] = true
		if c.Description == "" {
			bad("%s: no description", at)
		}
		isString, isInt, isSlice := ft.Kind() == reflect.String, ft.Kind() == reflect.Int, ft.Kind() == reflect.Slice
		if c.Const != nil && reflect.TypeOf(c.Const).Kind() != ft.Kind() {
			bad("%s: const %T does not fit %s", at, c.Const, ft)
		}
		if (c.Pattern != "" || c.MaxLength != 0) && !isString {
			bad("%s: pattern or length on %s", at, ft)
		}
		if (c.Minimum != nil || c.Maximum != nil) && !isInt {
			bad("%s: range on %s", at, ft)
		}
		if (c.MinItems != nil || c.MaxItems != nil) && !isSlice {
			bad("%s: item count on %s", at, ft)
		}
		if c.Pattern != "" {
			if _, err := regexp.Compile(c.Pattern); err != nil {
				bad("%s: %v", at, err)
			}
			if !strings.HasPrefix(c.Pattern, "^") || !strings.HasSuffix(c.Pattern, "$") {
				bad("%s: pattern is not anchored", at)
			}
		}
	}
	for at := range fields {
		if !seen[at] {
			bad("%s: no constraint entry", at)
		}
	}
	return problems
}

func TestConstraintsMatchTypes(t *testing.T) {
	for _, p := range constraintProblems(reflect.TypeFor[ManifestV3](), Constraints()) {
		t.Error(p)
	}
}

func TestConstraintCheckCatchesMismatches(t *testing.T) {
	one := 1
	drop := func(field string) []Constraint {
		var out []Constraint
		for _, c := range Constraints() {
			if c.Field != field {
				out = append(out, c)
			}
		}
		return out
	}
	with := func(c Constraint) []Constraint {
		c.Description = "d"
		return append(drop(c.Field), c)
	}
	for name, tc := range map[string]struct {
		table []Constraint
		want  string
	}{
		"unknown field":     {with(Constraint{Object: "ManifestV3", Field: "nope"}), "ManifestV3.nope: no such field"},
		"missing entry":     {drop("mtu"), "ManifestV3.mtu: no constraint entry"},
		"missing nested":    {drop("host"), "Endpoint.host: no constraint entry"},
		"pattern on int":    {with(Constraint{Object: "ManifestV3", Field: "mtu", Pattern: "^1$"}), "ManifestV3.mtu: pattern"},
		"range on string":   {with(Constraint{Object: "ManifestV3", Field: "profile", Minimum: &one}), "ManifestV3.profile: range"},
		"items on object":   {with(Constraint{Object: "ManifestV3", Field: "files_sha256", MaxItems: &one}), "ManifestV3.files_sha256: item count"},
		"const of bad type": {with(Constraint{Object: "ManifestV3", Field: "schema_version", Const: "3"}), "ManifestV3.schema_version: const"},
		"duplicate":         {append(Constraints(), Constraint{Object: "Endpoint", Field: "name", Description: "d"}), "Endpoint.name: duplicate"},
	} {
		got := strings.Join(constraintProblems(reflect.TypeFor[ManifestV3](), tc.table), "\n")
		if !strings.Contains(got, tc.want) {
			t.Errorf("%s: problems %q lack %q", name, got, tc.want)
		}
	}
}

func TestPatterns(t *testing.T) {
	patterns := map[string]*regexp.Regexp{}
	for _, c := range Constraints() {
		if c.Pattern != "" {
			patterns[c.Object+"."+c.Field] = regexp.MustCompile(c.Pattern)
		}
	}
	label63 := strings.Repeat("a", 63)
	digest := strings.Repeat("0a", 32)
	type samples struct{ good, bad []string }
	digests := samples{[]string{digest}, []string{"", strings.ToUpper(digest), digest[1:], digest + "0", digest + "\n", "g" + digest[1:]}}
	key := strings.Repeat("A", 42)
	keys := samples{[]string{key + "A=", "+/" + key[2:] + "8="}, []string{"", key + "AA", key + "B=", key + "A", key[1:] + "A=", key + "AA=", "-" + key[1:] + "A=", key + "A=\n"}}
	rows := map[string]samples{
		"ManifestV3.tool_version":                {[]string{"3.0.0", "1.2.3-rc.1+b.5", "1.0.0-0a"}, []string{"v3.0.0", "3.0", "01.0.0", "1.0.0-01", "3.0.0\n"}},
		"ManifestV3.device_id":                   {[]string{"a", "a" + strings.Repeat("b", 27)}, []string{"", "1a", "A", "a" + strings.Repeat("b", 28), "a_b", "a\n"}},
		"ManifestV3.vm_hostname":                 {[]string{"oci-hub-a", "oci-hub-a" + strings.Repeat("b", 19)}, []string{"a", "oci-hub-", "oci-hub-1", "oci-hub-A", "oci-hub-a" + strings.Repeat("b", 20), "x-oci-hub-a", "oci-hub-a\n"}},
		"ManifestV3.ssh_alias":                   {[]string{"oci-hub-a", "oci-hub-a" + strings.Repeat("b", 27)}, []string{"a", "oci-hub-", "oci-hub-1", "oci-hub-A", "oci-hub-a" + strings.Repeat("b", 28), "x-oci-hub-a", "oci-hub-a\n"}},
		"ManifestV3.ssh_gateway":                 {[]string{"192.0.2.1", "203.0.113.255"}, []string{"192.0.2.01", "192.0.2.256", "192.0.2", "192.0.2.1.1", "192.0.2.1/32", "192.0.2.1\n"}},
		"ManifestV3.wireguard_address":           {[]string{"192.0.2.1/32"}, []string{"192.0.2.1", "192.0.2.1/24", "192.0.2.256/32", "192.0.2.1/32\n"}},
		"ManifestV3.tunnel_name":                 {[]string{"wh-a4ec15df"}, []string{"a4ec15df", "wh-A4EC15DF", "wh-a4ec15d", "wh-a4ec15df0", "wh-a4ec15dg", "wh-a4ec15df\n"}},
		"ManifestV3.wireguard_public_key":        keys,
		"ManifestV3.client_wireguard_public_key": keys,
		"ManifestV3.desktop_url":                 {[]string{"https://192.0.2.1:8443/"}, []string{"http://192.0.2.1:8443/", "https://192.0.2.1:8443", "https://192.0.2.1:443/", "https://192.0.2.1/", "https://hub.example.com:8443/", "https://192.0.2.1:8443/x", "https://192.0.2.1:8443/\n"}},
		"ManifestV3.tls_certificate_sha256":      digests,
		"ManifestV3.issued_at":                   {[]string{"2026-11-20T08:00:00Z"}, []string{"2026-11-20T08:00:00.5Z", "2026-11-20T08:00:00+00:00", "2026-11-20 08:00:00Z", "2026-11-20T08:00:00z", "2026-11-20T08:00:00Z\n"}},
		"Endpoint.host": {
			[]string{"hub.example.com", "192.0.2.1", label63 + ".test"},
			[]string{"hub", "Hub.example.com", "hub.example.com:1", "hub.example.com.", "-a.test", "a-.test", "a..test", label63 + "a.test", "hub.example.com\n"},
		},
		"FilesSHA256.client-key":  digests,
		"FilesSHA256.known_hosts": digests,
		"FilesSHA256.wg.key":      digests,
	}
	for at := range patterns {
		if len(rows[at].good) == 0 || len(rows[at].bad) == 0 {
			t.Errorf("patterned field %s has no samples", at)
		}
	}
	for at, tc := range rows {
		re := patterns[at]
		if re == nil {
			t.Errorf("%s has no pattern", at)
			continue
		}
		for _, s := range tc.good {
			if !re.MatchString(s) {
				t.Errorf("%s rejects %q", at, s)
			}
		}
		for _, s := range tc.bad {
			if re.MatchString(s) {
				t.Errorf("%s accepts %q", at, s)
			}
		}
	}
	// ValidDeviceID is the pattern of device_id.
	ids := rows["ManifestV3.device_id"]
	for _, s := range ids.good {
		if !ValidDeviceID(s) {
			t.Errorf("ValidDeviceID rejects %q", s)
		}
	}
	for _, s := range append(ids.bad, ".archive", "a/b", "demo/") {
		if ValidDeviceID(s) {
			t.Errorf("ValidDeviceID accepts %q", s)
		}
	}
}

// TestLimits pins the exported numbers to the published contract.
func TestLimits(t *testing.T) {
	for name, v := range map[string][2]int{
		"MaxFileSize":          {MaxFileSize, 65536},
		"MaxTotalSize":         {MaxTotalSize, 131072},
		"MaxZipSize":           {MaxZipSize, 163840},
		"WireGuardPort":        {WireGuardPort, 51824},
		"DefaultMTU":           {DefaultMTU, 1280},
		"MaxEndpointNameRunes": {MaxEndpointNameRunes, 32},
	} {
		if v[0] != v[1] {
			t.Errorf("%s = %d, want %d", name, v[0], v[1])
		}
	}
}

func TestTunnelName(t *testing.T) {
	if got := TunnelName("demo"); got != "wh-a4ec15df" {
		t.Errorf("TunnelName(demo) = %q", got)
	}
}

func TestInnerFileNames(t *testing.T) {
	seen := map[string]bool{}
	for _, n := range InnerFileNames() {
		seen[n] = true
	}
	if len(seen) != 5 || len(InnerFileNames()) != 5 {
		t.Errorf("inner files = %v, want 5 distinct names", InnerFileNames())
	}
}
