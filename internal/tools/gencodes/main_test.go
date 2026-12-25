package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/codes"
)

func render(t *testing.T) []output {
	t.Helper()
	outs, err := outputs()
	if err != nil {
		t.Fatal(err)
	}
	return outs
}

// TestGeneratedFilesAreUpToDate is the drift check: the files in the
// repository must equal what the generator renders from the registry.
func TestGeneratedFilesAreUpToDate(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root, err := findRoot(wd)
	if err != nil {
		t.Fatal(err)
	}
	var stale []string
	for _, o := range render(t) {
		got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(o.Path)))
		if err != nil {
			stale = append(stale, o.Path+" (unreadable: "+err.Error()+")")
			continue
		}
		if !bytes.Equal(got, o.Data) {
			stale = append(stale, o.Path)
		}
	}
	if len(stale) > 0 {
		t.Fatalf("generated files differ from the registry; run \"go generate ./...\" and commit the result:\n  %s",
			strings.Join(stale, "\n  "))
	}
}

func TestRenderingIsDeterministic(t *testing.T) {
	first, second := render(t), render(t)
	if len(first) != 3 || len(second) != len(first) {
		t.Fatalf("rendered %d and %d files, want 3", len(first), len(second))
	}
	for i := range first {
		if first[i].Path != second[i].Path || !bytes.Equal(first[i].Data, second[i].Data) {
			t.Errorf("%s: two renders differ", first[i].Path)
		}
	}
}

func TestOutputsCarryHeaderAndLFOnly(t *testing.T) {
	for _, o := range render(t) {
		s := string(o.Data)
		if strings.Contains(s, "\r") {
			t.Errorf("%s contains a carriage return", o.Path)
		}
		if !strings.HasSuffix(s, "\n") || strings.HasSuffix(s, "\n\n") {
			t.Errorf("%s does not end with exactly one newline", o.Path)
		}
		if !strings.Contains(s, "Code generated ") || !strings.Contains(s, "DO NOT EDIT.") {
			t.Errorf("%s lacks the generated-file marker", o.Path)
		}
		if strings.HasSuffix(o.Path, ".md") && !strings.HasPrefix(s, "<!-- Code generated ") {
			t.Errorf("%s does not start with the generated-file marker", o.Path)
		}
	}
}

func TestEveryCodeAppearsInEveryOutput(t *testing.T) {
	outs := render(t)
	for _, e := range codes.All() {
		for _, o := range outs {
			want := "`" + string(e.Code) + "`"
			if strings.HasSuffix(o.Path, ".json") {
				want = `"` + string(e.Code) + `"`
			}
			if !strings.Contains(string(o.Data), want) {
				t.Errorf("%s lacks %s", o.Path, e.Code)
			}
		}
	}
	md := string(outs[0].Data)
	for _, c := range codes.Categories() {
		if !strings.Contains(md, "| "+cell(c.Name)+" | "+cell(c.Meaning)+" |") {
			t.Errorf("%s lacks category %d", outs[0].Path, c.Exit)
		}
	}
	for _, e := range codes.All() {
		if !strings.Contains(md, "| "+cell(e.Meaning)+" | "+cell(e.NextStep)+" |") {
			t.Errorf("%s lacks the text of %s", outs[0].Path, e.Code)
		}
		if tui := string(outs[1].Data); !strings.Contains(tui, "| "+cell(e.Label)+" | "+cell(e.NextStep)+" |") {
			t.Errorf("%s lacks the text of %s", outs[1].Path, e.Code)
		}
	}
}

func TestSchemaShape(t *testing.T) {
	data, err := renderSchema()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Schema     string `json:"$schema"`
		Comment    string `json:"$comment"`
		Type       string `json:"type"`
		Properties struct {
			SchemaVersion struct {
				Const int `json:"const"`
			} `json:"schema_version"`
			Code struct {
				Ref string `json:"$ref"`
			} `json:"code"`
			Logs struct {
				Type  string `json:"type"`
				Items struct {
					Type string `json:"type"`
				} `json:"items"`
			} `json:"logs"`
		} `json:"properties"`
		Required             []string `json:"required"`
		AdditionalProperties *bool    `json:"additionalProperties"`
		Defs                 struct {
			Code struct {
				Type string   `json:"type"`
				Enum []string `json:"enum"`
			} `json:"code"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("schema is not JSON: %v", err)
	}
	if doc.Schema != "https://json-schema.org/draft/2020-12/schema" {
		t.Errorf("$schema = %q", doc.Schema)
	}
	if doc.Comment != generatedBy {
		t.Errorf("$comment = %q", doc.Comment)
	}
	if doc.Type != "object" || doc.Properties.Code.Ref != "#/$defs/code" || doc.Defs.Code.Type != "string" {
		t.Errorf("unexpected schema structure: %+v", doc)
	}
	if logs := doc.Properties.Logs; logs.Type != "array" || logs.Items.Type != "string" {
		t.Errorf("logs = %+v", logs)
	}
	if doc.Properties.SchemaVersion.Const != codes.SchemaVersion {
		t.Errorf("schema_version const = %d, want %d", doc.Properties.SchemaVersion.Const, codes.SchemaVersion)
	}
	if !slices.Equal(doc.Required, []string{"schema_version", "code"}) {
		t.Errorf("required = %v", doc.Required)
	}
	if doc.AdditionalProperties == nil || !*doc.AdditionalProperties {
		t.Error("schema does not allow additional fields")
	}
	var want []string
	for _, e := range codes.All() {
		want = append(want, string(e.Code))
	}
	if !slices.Equal(doc.Defs.Code.Enum, want) {
		t.Errorf("code enum differs from the registry:\n got %v\nwant %v", doc.Defs.Code.Enum, want)
	}
}

func TestCellEscapesMarkdown(t *testing.T) {
	for in, want := range map[string]string{
		"a|b":            `a\|b`,
		`a\b`:            `a\\b`,
		"a`b`":           "a\\`b\\`",
		"*a* _b_ ~c~":    `\*a\* \_b\_ \~c\~`,
		"--user <tag>":   `--user \<tag\>`,
		`\|`:             `\\\|`,
		"plain 文字 0.1-x": "plain 文字 0.1-x",
	} {
		if got := cell(in); got != want {
			t.Errorf("cell(%q) = %q, want %q", in, got, want)
		}
	}
	// A code is rendered as a code span and is not escaped.
	if got := codeCell(codes.InstalledVerifyFailed); got != "`INSTALLED_VERIFY_FAILED`" {
		t.Errorf("codeCell = %q", got)
	}
}
