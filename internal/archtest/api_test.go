package archtest

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// bundleAPI is the whole exported API of core/bundle. A change here is a
// change of what callers can do with untrusted bytes: Open has to stay the
// only way from bytes to a bundle.
var bundleAPI = []string{
	`const DefaultMTU = 1280`,
	`const DeliveryArchiveName = "remotecc-device-bundle.zip"`,
	`const DeliveryReadmeName = "README.md"`,
	`const FileClientKey = "client-key"`,
	`const FileKnownHosts = "known_hosts"`,
	`const FileManifest = "manifest.json"`,
	`const FileSignature = "manifest.json.minisig"`,
	`const FileWGKey = "wg.key"`,
	`const LayerContent`,
	`const LayerOuterDigest Layer = 1 + iota`,
	`const LayerRawJSON`,
	`const LayerSchema`,
	`const LayerSignature`,
	`const LayerZip`,
	`const MaxDeliverySize = MaxZipSize + 32<<10`,
	`const MaxEndpointNameRunes = 32`,
	`const MaxEndpoints = 8`,
	`const MaxFileSize = 64 << 10`,
	`const MaxTotalSize = 128 << 10`,
	`const MaxZipSize = 160 << 10`,
	`const OuterDigestName = "device-bundle.sha256"`,
	`const OuterZipName = "device-bundle.zip"`,
	`const RouteAccelerated = "加速"`,
	`const RouteDirect = "普通"`,
	`const SSHAliasPrefix = "oci-hub-"`,
	`const SchemaVersion = 3`,
	`const WireGuardPort = 51824`,
	`field Bundle.DesktopURL string`,
	`field Bundle.DeviceID string`,
	`field Bundle.Employee EmployeePart`,
	`field Bundle.IssuedAt time.Time`,
	`field Bundle.Root RootPart`,
	`field Bundle.TLSCertificateSHA256 [sha256.Size]byte`,
	`field Bundle.VMHostname string`,
	`field Constraint.Const any`,
	`field Constraint.Description string`,
	`field Constraint.Enum []string`,
	`field Constraint.Field string`,
	`field Constraint.MaxItems *int`,
	`field Constraint.MaxLength int`,
	`field Constraint.Maximum *int`,
	`field Constraint.MinItems *int`,
	`field Constraint.Minimum *int`,
	`field Constraint.Object string`,
	`field Constraint.Pattern string`,
	`field Constraint.Types []string`,
	`field EmployeePart.DeviceID string`,
	`field EmployeePart.Gateway netip.Addr`,
	`field EmployeePart.KnownHosts []byte`,
	`field EmployeePart.MoshPorts string`,
	`field EmployeePart.SSHAlias string`,
	`field EmployeePart.SSHKeyFile Secret`,
	`field EmployeePart.SSHUser string`,
	`field EmployeePart.VMHostname string`,
	"field Endpoint.Host string `json:\"host\"`",
	"field Endpoint.Name string `json:\"name\"`",
	`field Error.Code codes.Code`,
	`field Error.Layer Layer`,
	`field Error.Reason string`,
	`field Error.Where string`,
	"field FilesSHA256.ClientKey string `json:\"client-key\"`",
	"field FilesSHA256.KnownHosts string `json:\"known_hosts\"`",
	"field FilesSHA256.WGKey string `json:\"wg.key\"`",
	`field LegacyConf.Address netip.Prefix`,
	`field LegacyConf.AllowedIPs netip.Prefix`,
	`field LegacyConf.Endpoint string`,
	`field LegacyConf.PeerPublicKey string`,
	`field LegacyConf.PersistentKeepalive int`,
	`field LegacyConf.PrivateKey Secret`,
	`field LegacyConf.PublicKey string`,
	`field LegacyManifest.Address netip.Prefix`,
	`field LegacyManifest.DeviceID string`,
	`field LegacyManifest.Gateway netip.Addr`,
	`field LegacyManifest.PeerPublicKey string`,
	`field LegacyManifest.PublicKey string`,
	"field ManifestV3.AccessMode string `json:\"access_mode\"`",
	"field ManifestV3.ClientWireGuardPublicKey string `json:\"client_wireguard_public_key\"`",
	"field ManifestV3.DesktopURL string `json:\"desktop_url\"`",
	"field ManifestV3.DeviceID string `json:\"device_id\"`",
	"field ManifestV3.Endpoints []Endpoint `json:\"endpoints\"`",
	"field ManifestV3.FilesSHA256 FilesSHA256 `json:\"files_sha256\"`",
	"field ManifestV3.IssuedAt string `json:\"issued_at\"`",
	"field ManifestV3.MTU *int `json:\"mtu,omitempty\"`",
	"field ManifestV3.MoshPorts string `json:\"mosh_ports\"`",
	"field ManifestV3.Profile string `json:\"profile\"`",
	"field ManifestV3.SSHAlias string `json:\"ssh_alias\"`",
	"field ManifestV3.SSHGateway string `json:\"ssh_gateway\"`",
	"field ManifestV3.SSHUser string `json:\"ssh_user\"`",
	"field ManifestV3.SchemaVersion int `json:\"schema_version\"`",
	"field ManifestV3.TLSCertificateSHA256 string `json:\"tls_certificate_sha256\"`",
	"field ManifestV3.ToolVersion string `json:\"tool_version\"`",
	"field ManifestV3.TunnelName string `json:\"tunnel_name\"`",
	"field ManifestV3.VMHostname string `json:\"vm_hostname\"`",
	"field ManifestV3.WireGuardAddress string `json:\"wireguard_address\"`",
	"field ManifestV3.WireGuardPublicKey string `json:\"wireguard_public_key\"`",
	`field RootPart.DeviceAddress netip.Prefix`,
	`field RootPart.Endpoints []Endpoint`,
	`field RootPart.Gateway netip.Addr`,
	`field RootPart.HubPublicKey [key32Size]byte`,
	`field RootPart.MTU int`,
	`field RootPart.TunnelName string`,
	`field RootPart.WGKeyFile Secret`,
	`func Constraints() []Constraint`,
	`func InnerFileNames() []string`,
	`func NewSecret(data []byte) Secret`,
	`func Open(zipData, digest []byte, keys trust.BundleKeys) (*Bundle, error)`,
	`func OpenDelivery(archive []byte) (zipData, digest []byte, err error)`,
	`func ParseLegacyConf(raw []byte) (LegacyConf, error)`,
	`func ParseLegacyManifest(raw []byte) (LegacyManifest, error)`,
	`func TunnelName(deviceID string) string`,
	`func ValidDeviceID(id string) bool`,
	`func ValidEndpointName(name string) bool`,
	`method (e *Error) Error() string`,
	`method (l Layer) String() string`,
	`method (s Secret) Format(f fmt.State, verb rune)`,
	`method (s Secret) GoString() string`,
	`method (s Secret) LogValue() slog.Value`,
	`method (s Secret) MarshalJSON() ([]byte, error)`,
	`method (s Secret) MarshalText() ([]byte, error)`,
	`method (s Secret) Reveal() []byte`,
	`method (s Secret) String() string`,
	`type Bundle struct`,
	`type Constraint struct`,
	`type EmployeePart struct`,
	`type Endpoint struct`,
	`type Error struct`,
	`type FilesSHA256 struct`,
	`type Layer int`,
	`type LegacyConf struct`,
	`type LegacyManifest struct`,
	`type ManifestV3 struct`,
	`type RootPart struct`,
	`type Secret struct`,
	`var ErrLegacyConf = errors.New("legacy tunnel configuration")`,
	`var ErrLegacyManifest = errors.New("legacy manifest")`,
}

// trustAPI is the whole exported API of core/trust.
var trustAPI = []string{
	`func EmbeddedBundleKeys() BundleKeys`,
	`func EmbeddedReleaseKeys() ReleaseKeys`,
	`func NewBundleKeys(keys ...PublicKey) (BundleKeys, error)`,
	`func NewReleaseKeys(key PublicKey) (ReleaseKeys, error)`,
	`func ParsePublicKey(file []byte) (PublicKey, error)`,
	`func WithExtraBundleKeys(base BundleKeys, lines string) (BundleKeys, error)`,
	`method (id KeyID) String() string`,
	`method (k BundleKeys) Verify(message, signature []byte) error`,
	`method (k PublicKey) ID() KeyID`,
	`method (k ReleaseKeys) Verify(message, signature []byte) error`,
	`type BundleKeys struct`,
	`type KeyID [keyIDSize]byte`,
	`type PublicKey struct`,
	`type ReleaseKeys struct`,
	`var ErrDuplicateKeyID = errors.New("trust: duplicate key id in key set")`,
	`var ErrPublicKey = errors.New("trust: malformed minisign public key")`,
	`var ErrSignature = errors.New("trust: signature is not valid")`,
}

// exportedAPI lists every exported declaration of the production files in
// dir, whatever their build constraints, one line each and sorted. A struct
// contributes its exported and embedded fields; methods are listed on
// unexported types too, since a value of one can be handed out.
func exportedAPI(t *testing.T, dir string) []string {
	t.Helper()
	fset := token.NewFileSet()
	text := func(n any) string {
		var b strings.Builder
		cfg := printer.Config{Mode: printer.RawFormat}
		if err := cfg.Fprint(&b, fset, n); err != nil {
			t.Fatal(err)
		}
		return strings.Join(strings.Fields(b.String()), " ")
	}
	var out []string
	add := func(format string, a ...any) { out = append(out, fmt.Sprintf(format, a...)) }

	var typeSpec func(s *ast.TypeSpec)
	typeSpec = func(s *ast.TypeSpec) {
		name := s.Name.Name
		params := ""
		if s.TypeParams != nil {
			params = "[generic]"
		}
		sep := " "
		if s.Assign.IsValid() {
			sep = " = "
		}
		st, ok := s.Type.(*ast.StructType)
		if !ok {
			add("type %s%s%s%s", name, params, sep, text(s.Type))
			return
		}
		add("type %s%s%sstruct", name, params, sep)
		for _, f := range st.Fields.List {
			tag := ""
			if f.Tag != nil {
				tag = " " + f.Tag.Value
			}
			if len(f.Names) == 0 {
				add("field %s embeds %s%s", name, text(f.Type), tag)
			}
			for _, n := range f.Names {
				if n.IsExported() {
					add("field %s.%s %s%s", name, n.Name, text(f.Type), tag)
				}
			}
		}
	}

	for _, f := range parseDir(t, dir) {
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if !d.Name.IsExported() {
					continue
				}
				sig := strings.TrimPrefix(text(d.Type), "func")
				if d.Recv != nil {
					recv := d.Recv.List[0]
					name := ""
					if len(recv.Names) > 0 {
						name = recv.Names[0].Name + " "
					}
					add("method (%s%s) %s%s", name, text(recv.Type), d.Name.Name, sig)
				} else {
					add("func %s%s", d.Name.Name, sig)
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if s.Name.IsExported() {
							typeSpec(s)
						}
					case *ast.ValueSpec:
						for i, n := range s.Names {
							if !n.IsExported() {
								continue
							}
							line := d.Tok.String() + " " + n.Name
							if s.Type != nil {
								line += " " + text(s.Type)
							}
							if len(s.Values) == len(s.Names) {
								line += " = " + text(s.Values[i])
							} else if len(s.Values) > 0 {
								line += " = ..."
							}
							add("%s", line)
						}
					}
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

// apiProblems compares the exported API of dir with the golden list and
// reports what no list may hold: readers, file systems, file handles, and
// parameters that are paths. Types are followed through unexported names.
func apiProblems(t *testing.T, dir string, golden []string) []string {
	t.Helper()
	var problems []string
	got := exportedAPI(t, dir)
	for _, g := range got {
		if !slices.Contains(golden, g) {
			problems = append(problems, "not in the golden list: "+g)
		}
	}
	for _, g := range golden {
		if !slices.Contains(got, g) {
			problems = append(problems, "missing: "+g)
		}
	}
	if len(got) != len(golden) {
		problems = append(problems, fmt.Sprintf("%d declarations, %d in the golden list", len(got), len(golden)))
	}

	files := parseDir(t, dir)
	type local struct {
		expr ast.Expr
		file *ast.File
	}
	locals := map[string]local{}
	for _, f := range files {
		for _, d := range f.Decls {
			if g, ok := d.(*ast.GenDecl); ok {
				for _, s := range g.Specs {
					if ts, ok := s.(*ast.TypeSpec); ok {
						locals[ts.Name.Name] = local{ts.Type, f}
					}
				}
			}
		}
	}
	// forbidden packages may not appear in a type that callers can see.
	forbidden := []string{"io", "io/fs", "os", "bufio", "archive/zip", "embed", "net/http", "mime/multipart"}
	var visit func(at string, e ast.Expr, f *ast.File, seen map[string]bool)
	visit = func(at string, e ast.Expr, f *ast.File, seen map[string]bool) {
		ast.Inspect(e, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.StructType:
				for _, fd := range n.Fields.List {
					exported := len(fd.Names) == 0
					for _, name := range fd.Names {
						exported = exported || name.IsExported()
					}
					if exported {
						visit(at, fd.Type, f, seen)
					}
				}
				return false
			case *ast.SelectorExpr:
				if x, ok := n.X.(*ast.Ident); ok {
					if imp := importOf(f, x.Name); slices.Contains(forbidden, imp) || isPort(imp) {
						problems = append(problems, fmt.Sprintf("%s: uses %s.%s", at, imp, n.Sel.Name))
					}
				}
				return false
			case *ast.FuncType:
				pathParams(at, n, &problems)
			case *ast.InterfaceType:
				for _, m := range n.Methods.List {
					for _, name := range m.Names {
						if slices.Contains([]string{"Read", "ReadAt", "Open", "ReadFile"}, name.Name) {
							problems = append(problems, fmt.Sprintf("%s: interface with %s", at, name.Name))
						}
					}
				}
			case *ast.Ident:
				if l, ok := locals[n.Name]; ok && !seen[n.Name] {
					seen[n.Name] = true
					visit(at, l.expr, l.file, seen)
				}
			}
			return true
		})
	}
	for _, f := range files {
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Name.IsExported() {
					visit(d.Name.Name, d.Type, f, map[string]bool{})
				}
			case *ast.GenDecl:
				for _, s := range d.Specs {
					switch s := s.(type) {
					case *ast.TypeSpec:
						if s.Name.IsExported() {
							visit(s.Name.Name, s.Type, f, map[string]bool{s.Name.Name: true})
						}
					case *ast.ValueSpec:
						for _, n := range s.Names {
							if !n.IsExported() || d.Tok != token.VAR {
								continue
							}
							if s.Type != nil {
								visit(n.Name, s.Type, f, map[string]bool{})
							}
							for _, v := range s.Values {
								if fl, ok := v.(*ast.FuncLit); ok {
									visit(n.Name, fl.Type, f, map[string]bool{})
								}
							}
						}
					}
				}
			}
		}
	}
	return problems
}

// isPort reports whether imp is internal/port of any module, or below it.
func isPort(imp string) bool {
	return strings.Contains(imp+"/", "/internal/port/")
}

// pathParams reports parameters of type string that are named like a path.
func pathParams(at string, ft *ast.FuncType, problems *[]string) {
	for _, p := range ft.Params.List {
		typ, ok := p.Type.(*ast.Ident)
		if !ok || typ.Name != "string" {
			continue
		}
		for _, n := range p.Names {
			low := strings.ToLower(n.Name)
			for _, word := range []string{"path", "file", "dir", "folder"} {
				if strings.Contains(low, word) {
					*problems = append(*problems, fmt.Sprintf("%s: path parameter %s", at, n.Name))
				}
			}
		}
	}
}

// importOf returns the import path that name refers to in f, or "".
func importOf(f *ast.File, name string) string {
	for _, spec := range f.Imports {
		imp, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		local := path.Base(imp)
		if spec.Name != nil {
			local = spec.Name.Name
		}
		if local == name {
			return imp
		}
	}
	return ""
}

func TestBundleAndTrustAPI(t *testing.T) {
	root := repoRoot(t)
	for dir, golden := range map[string][]string{bundlePkg: bundleAPI, trustPkg: trustAPI} {
		if !slices.IsSorted(golden) {
			t.Errorf("%s: the golden list is not sorted", dir)
		}
		for _, p := range apiProblems(t, filepath.Join(root, filepath.FromSlash(dir)), golden) {
			t.Errorf("%s: %s", dir, p)
		}
		// The list covers one package, so there must not be more of them.
		entries, err := os.ReadDir(filepath.Join(root, filepath.FromSlash(dir)))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if e.IsDir() && e.Name() != "testdata" {
				t.Errorf("%s/%s has no golden list", dir, e.Name())
			}
		}
	}
	// Every way to make a key set, except the embedded ones, is restricted.
	for _, line := range trustAPI {
		name, makesKeys := strings.CutPrefix(line, "func ")
		_, results, _ := strings.Cut(line, ") ")
		if makesKeys && (strings.Contains(results, "BundleKeys") || strings.Contains(results, "ReleaseKeys") || strings.Contains(results, "PublicKey")) {
			name, _, _ = strings.Cut(name, "(")
			if name != "EmbeddedBundleKeys" && name != "EmbeddedReleaseKeys" && !slices.Contains(keyMakers, name) {
				t.Errorf("trust.%s makes keys but is not in keyMakers", name)
			}
		}
	}
}

func TestAPICheckCatchesViolations(t *testing.T) {
	const base = "package p\n\nimport \"errors\"\n\n// Err is fixed.\nvar Err = errors.New(\"x\")\n\n" +
		"// Keys is opaque.\ntype Keys struct{ m map[string]int }\n\n// B is a bundle.\ntype B struct {\n\tID string\n\tn  int\n}\n\n" +
		"// Open opens.\nfunc Open(zip, digest []byte, keys Keys) (*B, error) { return nil, Err }\n\nfunc parse(b []byte) int { return 0 }\n"
	golden := []string{
		"field B.ID string", "func Open(zip, digest []byte, keys Keys) (*B, error)",
		"type B struct", "type Keys struct", `var Err = errors.New("x")`,
	}
	check := func(files map[string]string) []string {
		dir := t.TempDir()
		writeFiles(t, dir, files)
		return apiProblems(t, dir, golden)
	}
	if got := check(map[string]string{"a.go": base, "a_test.go": "package p\n\nfunc Helper() {}\n"}); len(got) != 0 {
		t.Fatalf("the base package: %v", got)
	}

	add := func(name, src string) map[string]string { return map[string]string{"a.go": base, name: src} }
	edit := func(old, with string) map[string]string {
		if !strings.Contains(base, old) {
			t.Fatalf("base lacks %q", old)
		}
		return map[string]string{"a.go": strings.Replace(base, old, with, 1)}
	}
	for name, tc := range map[string]struct {
		files map[string]string
		want  []string
	}{
		"exported reader alias": {add("b.go", "package p\n\nimport \"io\"\n\ntype Source = io.Reader\n"),
			[]string{"not in the golden list: type Source = io.Reader", "Source: uses io.Reader"}},
		"hidden reader alias": {add("b.go", "package p\n\nimport stream \"io\"\n\ntype source = stream.Reader\n\nfunc From(s source) error { return nil }\n"),
			[]string{"not in the golden list: func From(s source) error", "From: uses io.Reader"}},
		"hidden reader interface": {add("b.go", "package p\n\ntype source interface{ Read(p []byte) (int, error) }\n\nfunc From(s source) {}\n"),
			[]string{"not in the golden list: func From(s source)", "From: interface with Read"}},
		"reader parameter": {edit("digest []byte", "digest io.Reader"),
			[]string{"missing: func Open(zip, digest []byte, keys Keys)", "not in the golden list: func Open(zip, digest io.Reader, keys Keys) (*B, error)"}},
		"exported func field": {edit("ID string", "ID string\n\tParse func(b []byte) int"),
			[]string{"not in the golden list: field B.Parse func(b []byte) int"}},
		"exported func field with a path": {edit("ID string", "ID string\n\tLoad func(path string) int"),
			[]string{"B: path parameter path"}},
		"embedded field": {edit("ID string", "ID string\n\tinner"),
			[]string{"not in the golden list: field B embeds inner"}},
		"path factory": {add("b.go", "package p\n\nfunc FromPath(zipPath string) (*B, error) { return nil, nil }\n"),
			[]string{"not in the golden list: func FromPath(zipPath string) (*B, error)", "FromPath: path parameter zipPath"}},
		"path factory variable": {add("b.go", "package p\n\nvar Factory = func(file string) *B { return nil }\n"),
			[]string{"not in the golden list: var Factory", "Factory: path parameter file"}},
		"file system": {add("b.go", "package p\n\nimport \"io/fs\"\n\nfunc FromFS(f fs.FS) {}\n"),
			[]string{"not in the golden list: func FromFS(f fs.FS)", "FromFS: uses io/fs.FS"}},
		"file port": {add("b.go", "package p\n\nimport \"example.com/m/internal/port\"\n\nfunc FromPort(f port.PrivFS) {}\n"),
			[]string{"not in the golden list: func FromPort(f port.PrivFS)", "FromPort: uses example.com/m/internal/port.PrivFS"}},
		"hidden alias below port": {add("b.go", "package p\n\nimport x \"example.com/m/internal/port/sub\"\n\ntype source = x.UserFS\n\nfunc FromUser(s source) {}\n"),
			[]string{"not in the golden list: func FromUser(s source)", "FromUser: uses example.com/m/internal/port/sub.UserFS"}},
		"file handle": {add("b_windows.go", "package p\n\nimport \"os\"\n\nfunc FromFile(f *os.File) {}\n"),
			[]string{"not in the golden list: func FromFile(f *os.File)", "FromFile: uses os.File"}},
		"second byte entry": {add("b.go", "package p\n\nfunc Parse(manifest []byte) (*B, error) { return nil, nil }\n"),
			[]string{"not in the golden list: func Parse(manifest []byte) (*B, error)"}},
		"second entry under a build tag": {add("b.go", "//go:build never\n\npackage p\n\nfunc Parse(manifest []byte) (*B, error) { return nil, nil }\n"),
			[]string{"not in the golden list: func Parse(manifest []byte) (*B, error)"}},
		"entry as a method": {add("b.go", "package p\n\nfunc (b *B) Parse(manifest []byte) error { return nil }\n"),
			[]string{"not in the golden list: method (b *B) Parse(manifest []byte) error"}},
		"method on a hidden type": {add("b.go", "package p\n\ntype loader struct{}\n\nfunc (loader) Parse(manifest []byte) error { return nil }\n"),
			[]string{"not in the golden list: method (loader) Parse(manifest []byte) error"}},
		"exported parser variable": {add("b.go", "package p\n\nvar Parse = parse\n"),
			[]string{"not in the golden list: var Parse = parse"}},
		"exported constant": {add("b.go", "package p\n\nconst Max = 1\n"), []string{"not in the golden list: const Max = 1"}},
		"type alias":        {edit("type Keys struct{ m map[string]int }", "type Keys = map[string]int"), []string{"not in the golden list: type Keys = map[string]int"}},
		"exposed key map":   {edit("struct{ m map", "struct{ M map"), []string{"not in the golden list: field Keys.M map[string]int"}},
		"changed parameter": {edit("keys Keys", "keys ...Keys"), []string{"not in the golden list: func Open(zip, digest []byte, keys ...Keys)"}},
		"removed function":  {edit("func Open", "func open"), []string{"missing: func Open"}},
	} {
		got := strings.Join(check(tc.files), "\n")
		for _, w := range tc.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: problems lack %q:\n%s", name, w, got)
			}
		}
	}
}

// ---- use of the packages elsewhere ----

// keyMakers are the functions of core/trust that make keys or key sets from
// data. Only core/trust itself, tests and keyMakerUses may use them.
var keyMakers = []string{"ParsePublicKey", "NewBundleKeys", "NewReleaseKeys", "WithExtraBundleKeys"}

// keyMakerUses are the production files outside core/trust that may refer to
// one key maker, exactly once: install adds the keys injected into a
// development build. NewReleaseKeys has no use: the release key is the
// embedded one, always.
var keyMakerUses = map[string]string{
	"internal/app/install/verify.go": "WithExtraBundleKeys",
}

// trustProblems scans the production files under root for code that makes a
// key set outside core/trust, or opens a zip by path.
func trustProblems(root, module string) ([]string, error) {
	var problems []string
	trustImport := module + "/" + trustPkg
	fset := token.NewFileSet()
	err := walkGoFiles(root, func(p, rel string) error {
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		report := func(n ast.Node, what string) {
			problems = append(problems, fmt.Sprintf("%s:%d: %s", rel, fset.Position(n.Pos()).Line, what))
		}
		outside := !under(rel, trustPkg)
		allowed, uses := keyMakerUses[rel], 0
		for _, spec := range f.Imports {
			imp, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if spec.Name != nil && spec.Name.Name == "." && (imp == "archive/zip" || imp == trustImport && outside) {
				report(spec, "dot import of "+imp)
			}
		}
		refers := func(e ast.Expr) (imp, name string) {
			if s, ok := e.(*ast.SelectorExpr); ok {
				if x, ok := s.X.(*ast.Ident); ok {
					return importOf(f, x.Name), s.Sel.Name
				}
			}
			return "", ""
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.SelectorExpr:
				imp, name := refers(n)
				switch {
				case imp == "archive/zip" && name == "OpenReader":
					report(n, "uses zip.OpenReader")
				case imp == trustImport && outside && name == allowed && uses == 0:
					uses++
				case imp == trustImport && outside && slices.Contains(keyMakers, name):
					report(n, "uses trust."+name)
				}
			case *ast.CompositeLit:
				if imp, name := refers(n.Type); imp == trustImport && outside {
					report(n, "constructs trust."+name)
				}
			}
			return true
		})
		return nil
	})
	return problems, err
}

func TestKeySetsComeFromTrustOnly(t *testing.T) {
	root := repoRoot(t)
	mod, err := ModulePath(root)
	if err != nil {
		t.Fatal(err)
	}
	problems, err := trustProblems(root, mod)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
}

func TestTrustCheckCatchesViolations(t *testing.T) {
	const mod = "example.com/m"
	const imp = "import \"" + mod + "/internal/core/trust\"\n\n"
	root := t.TempDir()
	writeFiles(t, root, map[string]string{
		"go.mod":                         "module " + mod + "\n\ngo 1.27\n",
		"internal/app/install/call.go":   "package install\n\n" + imp + "func f(b []byte) { k, _ := trust.ParsePublicKey(b); _, _ = trust.NewBundleKeys(k) }\n",
		"internal/app/install/value.go":  "package install\n\n" + imp + "var make = trust.NewBundleKeys\n",
		"internal/app/install/alias.go":  "package install\n\nimport tr \"" + mod + "/internal/core/trust\"\n\nvar make2 = tr.ParsePublicKey\n",
		"internal/app/install/dot.go":    "package install\n\nimport . \"" + mod + "/internal/core/trust\"\n\nvar make3 = NewBundleKeys\n",
		"internal/app/install/lit.go":    "package install\n\n" + imp + "var none = trust.BundleKeys{}\nvar key = &trust.PublicKey{}\n",
		"internal/core/bundle/x.go":      "package bundle\n\n" + imp + "var parse = trust.ParsePublicKey\n",
		"internal/core/bundle/zip.go":    "package bundle\n\nimport z \"archive/zip\"\n\nvar open = z.OpenReader\n",
		"internal/core/trust/zip.go":     "package trust\n\nimport . \"archive/zip\"\n\nvar open = OpenReader\n",
		"internal/app/cli/zip.go":        "package cli\n\nimport \"archive/zip\"\n\nfunc f() { _, _ = zip.OpenReader(\"x\") }\n",
		"internal/app/install/verify.go": "package install\n\n" + imp + "func h(k trust.BundleKeys) {\n\t_, _ = trust.WithExtraBundleKeys(k, \"\")\n\t_, _ = trust.WithExtraBundleKeys(k, \"\")\n\t_, _ = trust.ParsePublicKey(nil)\n}\n",
		"internal/app/install/extra.go":  "package install\n\n" + imp + "var extra = trust.WithExtraBundleKeys\n",
		"internal/app/install/rel.go":    "package install\n\n" + imp + "var release = trust.NewReleaseKeys\nvar none2 = trust.ReleaseKeys{}\n",
		"internal/app/cli/extra.go":      "package cli\n\n" + imp + "var extra = trust.WithExtraBundleKeys\n",
		// Allowed.
		"internal/app/install/ok.go":      "package install\n\n" + imp + "func g(k trust.BundleKeys) trust.BundleKeys { _ = k.Verify(nil, nil); return trust.EmbeddedBundleKeys() }\n\nvar release = trust.EmbeddedReleaseKeys\n",
		"internal/app/install/ok_test.go": "package install\n\n" + imp + "var forTest = trust.NewBundleKeys\n",
		"internal/core/trust/ok.go":       "package trust\n\nvar set = BundleKeys{}\n\nvar make = NewBundleKeys\n",
		"internal/core/bundle/ok.go":      "package bundle\n\nimport \"archive/zip\"\n\nvar read = zip.NewReader\n",
		"internal/app/cli/other.go":       "package cli\n\nimport \"example.com/other/trust\"\n\nvar make = trust.NewBundleKeys\n",
	})
	want := []string{
		"internal/app/cli/extra.go:5: uses trust.WithExtraBundleKeys",
		"internal/app/cli/zip.go:5: uses zip.OpenReader",
		"internal/app/install/alias.go:5: uses trust.ParsePublicKey",
		"internal/app/install/call.go:5: uses trust.NewBundleKeys",
		"internal/app/install/call.go:5: uses trust.ParsePublicKey",
		"internal/app/install/dot.go:3: dot import of " + mod + "/internal/core/trust",
		"internal/app/install/extra.go:5: uses trust.WithExtraBundleKeys",
		"internal/app/install/lit.go:5: constructs trust.BundleKeys",
		"internal/app/install/lit.go:6: constructs trust.PublicKey",
		"internal/app/install/rel.go:5: uses trust.NewReleaseKeys",
		"internal/app/install/rel.go:6: constructs trust.ReleaseKeys",
		"internal/app/install/value.go:5: uses trust.NewBundleKeys",
		"internal/app/install/verify.go:7: uses trust.WithExtraBundleKeys",
		"internal/app/install/verify.go:8: uses trust.ParsePublicKey",
		"internal/core/bundle/x.go:5: uses trust.ParsePublicKey",
		"internal/core/bundle/zip.go:5: uses zip.OpenReader",
		"internal/core/trust/zip.go:3: dot import of archive/zip",
	}
	got, err := trustProblems(root, mod)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// ---- the release key ----

// releaseKeyConst is the constant that scripts/check-release-key looks for.
const releaseKeyConst = "embeddedReleaseKey"

// releaseKeyWord matches a name or text about the release key in any
// spelling, such as releaseKeys, RELEASE_KEY or release-key.
var releaseKeyWord = regexp.MustCompile(`(?i)release[-_ .]?(?:public[-_ .]?)?key`)

// releaseKeyTools are the packages outside core/trust that may name release
// keys: genvectors signs test vectors with one of its own. They are not part
// of the program.
var releaseKeyTools = []string{"internal/tools/genvectors"}

// releaseKeyProblems scans the production files under root for a way to
// change the release key set: the key has to be one constant with a literal
// value in core/trust, and elsewhere nothing may name a release key (a
// command, a field of a state file, a setting, a variable for the linker)
// except to get the embedded set or to name its type.
func releaseKeyProblems(root, module string) ([]string, error) {
	var problems []string
	trustImport := module + "/" + trustPkg
	declared := 0
	fset := token.NewFileSet()
	err := walkGoFiles(root, func(p, rel string) error {
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		report := func(n ast.Node, what string) {
			problems = append(problems, fmt.Sprintf("%s:%d: %s", rel, fset.Position(n.Pos()).Line, what))
		}
		if under(rel, trustPkg) {
			literal := map[*ast.Ident]bool{}
			for _, d := range f.Decls {
				g, ok := d.(*ast.GenDecl)
				if !ok || g.Tok != token.CONST {
					continue
				}
				for _, s := range g.Specs {
					if v := s.(*ast.ValueSpec); len(v.Names) == 1 && len(v.Values) == 1 {
						if l, ok := v.Values[0].(*ast.BasicLit); ok && l.Kind == token.STRING {
							literal[v.Names[0]] = true
						}
					}
				}
			}
			ast.Inspect(f, func(n ast.Node) bool {
				var names []*ast.Ident
				switch n := n.(type) {
				case *ast.ValueSpec:
					names = n.Names
				case *ast.AssignStmt:
					for _, e := range n.Lhs {
						if id, ok := e.(*ast.Ident); ok {
							names = append(names, id)
						}
					}
				case *ast.Field:
					names = n.Names
				}
				for _, id := range names {
					if id.Name != releaseKeyConst {
						continue
					}
					if declared++; !literal[id] {
						report(id, releaseKeyConst+" is not a constant with a literal value")
					}
				}
				return true
			})
			return nil
		}
		if slices.ContainsFunc(releaseKeyTools, func(dir string) bool { return under(rel, dir) }) {
			return nil
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.SelectorExpr:
				if x, ok := n.X.(*ast.Ident); ok && importOf(f, x.Name) == trustImport {
					// Everything else trust exports is up to trustProblems.
					return false
				}
			case *ast.Ident:
				if releaseKeyWord.MatchString(n.Name) {
					report(n, "names a release key: "+n.Name)
				}
			case *ast.BasicLit:
				if n.Kind == token.STRING && releaseKeyWord.MatchString(n.Value) {
					report(n, "text names a release key")
				}
			}
			return true
		})
		return nil
	})
	if err == nil && declared != 1 {
		problems = append(problems, fmt.Sprintf("%s: %d declarations of %s, want 1", trustPkg, declared, releaseKeyConst))
	}
	return problems, err
}

func TestReleaseKeyCannotBeChanged(t *testing.T) {
	root := repoRoot(t)
	mod, err := ModulePath(root)
	if err != nil {
		t.Fatal(err)
	}
	problems, err := releaseKeyProblems(root, mod)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
}

func TestReleaseKeyCheckCatchesViolations(t *testing.T) {
	const mod = "example.com/m"
	const good = "package trust\n\nconst embeddedReleaseKey = \"RW\"\n"
	for name, tc := range map[string]struct {
		files map[string]string
		want  string // "" for no problem
	}{
		"as it should be": {map[string]string{
			"internal/core/trust/k.go":            good,
			"internal/core/update/u.go":           "package update\n\nimport \"" + mod + "/internal/core/trust\"\n\nfunc f(k trust.ReleaseKeys) { _ = trust.EmbeddedReleaseKeys() }\n",
			"internal/tools/genvectors/v.go":      "package main\n\nvar releaseKey = 1\n",
			"internal/core/state/s.go":            "package state\n\n// A release key in a comment.\ntype T struct {\n\tR string `json:\"highest_release\"`\n}\n",
			"internal/app/install/verify_test.go": "package install\n\nvar releaseKeys = 1\n",
		}, ""},
		"variable": {map[string]string{"internal/core/trust/k.go": "package trust\n\nvar embeddedReleaseKey = \"RW\"\n"},
			"internal/core/trust/k.go:3: embeddedReleaseKey is not a constant with a literal value"},
		"computed": {map[string]string{"internal/core/trust/k.go": "package trust\n\nconst embeddedReleaseKey = a + \"RW\"\n"},
			"internal/core/trust/k.go:3: embeddedReleaseKey is not a constant with a literal value"},
		"shadowed": {map[string]string{"internal/core/trust/k.go": good + "\nfunc f() { embeddedReleaseKey := \"x\" }\n"},
			"internal/core/trust/k.go:5: embeddedReleaseKey is not a constant with a literal value"},
		"missing": {map[string]string{"internal/core/trust/k.go": "package trust\n"}, "internal/core/trust: 0 declarations of embeddedReleaseKey, want 1"},
		"build variable": {map[string]string{"internal/core/trust/k.go": good, "internal/buildinfo/b.go": "package buildinfo\n\nvar DevReleaseKeys = \"\"\n"},
			"internal/buildinfo/b.go:3: names a release key: DevReleaseKeys"},
		"state field": {map[string]string{"internal/core/trust/k.go": good, "internal/core/state/s.go": "package state\n\ntype T struct {\n\tK string `json:\"release_key\"`\n}\n"},
			"internal/core/state/s.go:4: text names a release key"},
		"command": {map[string]string{"internal/core/trust/k.go": good, "internal/core/control/c.go": "package control\n\nvar cmd = \"set-release-key\"\n"},
			"internal/core/control/c.go:3: text names a release key"},
	} {
		root := t.TempDir()
		tc.files["go.mod"] = "module " + mod + "\n\ngo 1.27\n"
		writeFiles(t, root, tc.files)
		got, err := releaseKeyProblems(root, mod)
		if err != nil {
			t.Fatal(err)
		}
		if tc.want == "" && len(got) > 0 || tc.want != "" && !slices.Contains(got, tc.want) {
			t.Errorf("%s: problems = %q, want %q", name, got, tc.want)
		}
	}
}
