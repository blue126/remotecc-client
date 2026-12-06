package bundle

import (
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/codes"
)

func TestRawJSONRules(t *testing.T) {
	const bad, layer = codes.ManifestInvalid, LayerRawJSON
	raw := func(f func(string) string) func(*draft) { return func(d *draft) { d.editRaw = f } }
	whole := func(text string) func(*draft) { return raw(func(string) string { return text }) }
	toolVersion := func(with string) func(*draft) { return raw(replace(t, `"tool_version": "3.0.0"`, with)) }
	name := func(with string) func(*draft) { return raw(replace(t, `"name": "主线路"`, `"name": "`+with+`"`)) }
	nested := func(depth int) string { return strings.Repeat("[", depth) + strings.Repeat("]", depth) }

	runCases(t, []ruleCase{
		{"white space around", 0, codes.OK, raw(func(r string) string { return " \t\r\n" + r + " \t\r\n" })},
		{"compact", 0, codes.OK, raw(func(r string) string { return strings.NewReplacer("\n", "", "  ", "").Replace(r) })},
		{"CRLF between tokens", 0, codes.OK, raw(func(r string) string { return strings.ReplaceAll(r, "\n", "\r\n") })},
		{"escaped key", 0, codes.OK, toolVersion(`"tool\u005fversion": "3.0.0"`)},
		{"escaped value", 0, codes.OK, toolVersion(`"tool_version": "\u0033.0.0"`)},
		{"surrogate pair", 0, codes.OK, name(`\ud83d\ude00`)},

		{"empty", layer, bad, whole("")},
		{"white space only", layer, bad, whole(" \n")},
		{"not JSON", layer, bad, whole(marker)},
		{"cut", layer, bad, raw(func(r string) string { return r[:len(r)/2] })},
		{"last brace missing", layer, bad, raw(func(r string) string { return strings.TrimSuffix(r, "}\n") })},
		{"root null", layer, bad, whole("null")},
		{"root number", layer, bad, whole("3")},
		{"root string", layer, bad, whole(`"` + marker + `"`)},
		{"root array", layer, bad, whole(`[{"schema_version": 3}]`)},
		{"second object", layer, bad, raw(func(r string) string { return r + r })},
		{"trailing brace", layer, bad, raw(func(r string) string { return r + "}" })},
		{"trailing comma", layer, bad, raw(func(r string) string { return strings.TrimSuffix(r, "}\n") + ",}" })},
		{"trailing NUL", layer, bad, raw(func(r string) string { return r + "\x00" })},
		{"trailing word", layer, bad, raw(func(r string) string { return r + marker })},
		{"BOM", layer, bad, raw(func(r string) string { return "\ufeff" + r })},
		{"BOM at the end", layer, bad, raw(func(r string) string { return r + "\ufeff" })},
		{"UTF-16", layer, bad, whole("{\x00}\x00")},
		{"form feed", layer, bad, raw(func(r string) string { return "\f" + r })},
		{"no-break space", layer, bad, raw(func(r string) string { return "\u00a0" + r })},
		{"comment", layer, bad, raw(func(r string) string { return r + "// " + marker })},
		{"single quotes", layer, bad, toolVersion(`'tool_version': "3.0.0"`)},
		{"bad escape", layer, bad, toolVersion(`"tool_version": "\x33.0.0"`)},
		{"line feed in a string", layer, bad, toolVersion("\"tool_version\": \"3.0.0\n\"")},
		{"control character in a string", layer, bad, name("a\x01b")},
		{"invalid UTF-8", layer, bad, name("a\xff")},
		{"UTF-8 of a surrogate", layer, bad, name("\xed\xa0\x80")},
		{"invalid UTF-8 in a key", layer, bad, toolVersion("\"tool_version\xff\": \"3.0.0\"")},
		{"NaN", layer, bad, raw(replace(t, `"mtu": 1420`, `"mtu": NaN`))},
		{"leading zero", layer, bad, raw(replace(t, `"mtu": 1420`, `"mtu": 01420`))},
		{"leading plus", layer, bad, raw(replace(t, `"mtu": 1420`, `"mtu": +1420`))},
		{"hex number", layer, bad, raw(replace(t, `"mtu": 1420`, `"mtu": 0x58c`))},

		{"duplicate key", layer, bad, toolVersion(`"tool_version": "3.0.0", "tool_version": "3.0.0"`)},
		{"duplicate escaped key", layer, bad, toolVersion(`"tool_version": "3.0.0", "tool\u005fversion": "3.0.0"`)},
		{"duplicate unknown key", layer, bad, toolVersion(`"tool_version": "3.0.0", "` + marker + `": 1, "` + marker + `": 1`)},
		{"duplicate key in an endpoint", layer, bad, raw(replace(t, `"host": "hub.example.com"`, `"host": "hub.example.com", "host": "hub.example.com"`))},
		{"duplicate key in files_sha256", layer, bad, raw(replace(t, `"known_hosts": "`, `"wg.key": "", "known_hosts": "`))},
		{"duplicate key deep in an unknown field", layer, bad, toolVersion(`"tool_version": "3.0.0", "x": [{"y": {"z": 1, "z": 1}}]`)},

		{"lone high surrogate", layer, bad, name(`\ud800`)},
		{"lone low surrogate", layer, bad, name(`\udc00`)},
		{"swapped surrogates", layer, bad, name(`\ude00\ud83d`)},
		{"lone surrogate in a key", layer, bad, toolVersion(`"tool_version": "3.0.0", "\ud800": 1`)},

		{"depth over the limit", layer, bad, toolVersion(`"tool_version": "3.0.0", "x": ` + nested(10000))},
		{"depth under the limit", LayerSchema, bad, toolVersion(`"tool_version": "3.0.0", "x": ` + nested(9000))},
		{"unclosed depth", layer, bad, whole(strings.Repeat("[", MaxFileSize))},
	})
}

func TestVersionRules(t *testing.T) {
	const layer = LayerRawJSON
	version := func(text string) func(*draft) {
		return func(d *draft) { d.editRaw = replace(t, `"schema_version": 3`, `"schema_version": `+text) }
	}
	cases := []ruleCase{
		{"3", 0, codes.OK, func(*draft) {}},
		{"escaped key", 0, codes.OK, func(d *draft) { d.editRaw = replace(t, `"schema_version": 3`, `"schema\u005fversion": 3`) }},
		{"missing", layer, codes.ManifestInvalid, func(d *draft) { d.editRaw = replace(t, `"schema_version": 3,`, "") }},
		{"only nested", layer, codes.ManifestInvalid, func(d *draft) {
			d.editRaw = replace(t, `"schema_version": 3,`, `"x": {"schema_version": 3},`)
		}},
		{"other case", layer, codes.ManifestInvalid, func(d *draft) {
			d.editRaw = replace(t, `"schema_version": 3`, `"Schema_Version": 3`)
		}},
		{"empty object", layer, codes.ManifestInvalid, func(d *draft) { d.editRaw = func(string) string { return "{}" } }},
	}
	for _, text := range []string{`"3"`, "3.0", "3e0", "30e-1", "1e40", "-1.0", "null", "true", "[3]", "{}", `""`} {
		cases = append(cases, ruleCase{"not an integer " + text, layer, codes.ManifestInvalid, version(text)})
	}
	for _, text := range []string{
		"-1", "0", "-0", "-3", "1", "2", "4", "33", "18446744073709551619", // 3 modulo 2^64
		strings.Repeat("9", 41), "-" + strings.Repeat("9", 41), "3" + strings.Repeat("0", 40),
	} {
		cases = append(cases, ruleCase{"unsupported " + text, layer, codes.ManifestUnsupported, version(text)})
	}
	runCases(t, cases)
}
