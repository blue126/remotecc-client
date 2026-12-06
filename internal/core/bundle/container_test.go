package bundle

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"io"
	"strings"
	"testing"

	"github.com/blue126/remotecc-client/internal/core/codes"
)

// each returns an edit that changes every entry.
func each(f func(e *entry)) func([]entry) []entry {
	return func(list []entry) []entry {
		for i := range list {
			f(&list[i])
		}
		return list
	}
}

// one returns an edit that changes the entry called name.
func one(name string, f func(e *entry)) func([]entry) []entry {
	return each(func(e *entry) {
		if e.name == name {
			f(e)
		}
	})
}

func TestOuterRules(t *testing.T) {
	const bad = codes.BundleInvalid
	digest := func(f func(string) string) func(*draft) { return func(d *draft) { d.editDigest = f } }
	runCases(t, []ruleCase{
		{"as delivered", 0, codes.OK, func(*draft) {}},
		{"empty digest", LayerOuterDigest, bad, digest(func(string) string { return "" })},
		{"no LF", LayerOuterDigest, bad, digest(func(l string) string { return strings.TrimSuffix(l, "\n") })},
		{"CRLF", LayerOuterDigest, bad, digest(func(l string) string { return strings.TrimSuffix(l, "\n") + "\r\n" })},
		{"two LF", LayerOuterDigest, bad, digest(func(l string) string { return l + "\n" })},
		{"upper case", LayerOuterDigest, bad, digest(strings.ToUpper)},
		{"file name", LayerOuterDigest, bad, digest(func(l string) string { return strings.TrimSuffix(l, "\n") + "  device-bundle.zip\n" })},
		{"leading space", LayerOuterDigest, bad, digest(func(l string) string { return " " + l })},
		{"other digest", LayerOuterDigest, bad, digest(func(string) string { return sha([]byte(marker)) + "\n" })},
		{"not hex", LayerOuterDigest, bad, digest(func(l string) string { return "g" + l[1:] })},
	})
}

// sized edits a draft so that the zip has exactly size bytes and 128 KiB of
// content.
func sized(t *testing.T, d *draft, size int) {
	fillTotal(d, MaxTotalSize)
	d.editEntries = each(func(e *entry) { e.method = zip.Store })
	z, _ := d.build(t)
	d.comment = strings.Repeat("c", size-len(z))
}

// fillTotal pads the manifest to the file limit and the trusted comment so
// that the five files hold total bytes.
func fillTotal(d *draft, total int) {
	d.editRaw = func(raw string) string { return raw + strings.Repeat(" ", MaxFileSize-len(raw)) }
	d.sign = func(raw []byte) []byte {
		rest := total - len(raw)
		for _, f := range d.files {
			rest -= len(f)
		}
		rest -= len(signerA.sign(raw, signerA.id, ""))
		return signerA.sign(raw, signerA.id, strings.Repeat("x", rest))
	}
}

func TestZipSizeLimit(t *testing.T) {
	for size, layer := range map[int]Layer{MaxZipSize: 0, MaxZipSize + 1: LayerOuterDigest} {
		d := newDraft(t)
		sized(t, d, size)
		z, dg := d.build(t)
		if len(z) != size {
			t.Fatalf("zip has %d bytes, want %d", len(z), size)
		}
		b, err := Open(z, dg, keySet(t, signerA))
		expect(t, b, err, layer, codes.BundleInvalid)
	}
}

func TestContentSizeLimits(t *testing.T) {
	// A client-key of the file limit cannot be valid, so the manifest grows.
	pad := func(size int) func(string) string {
		return func(raw string) string { return raw + strings.Repeat("\n", size-len(raw)) }
	}
	for _, method := range []uint16{zip.Store, zip.Deflate} {
		runCases(t, []ruleCase{
			{"file at the limit", 0, codes.OK, func(d *draft) {
				d.editRaw = pad(MaxFileSize)
				d.editEntries = each(func(e *entry) { e.method = method })
			}},
			{"file over the limit", LayerZip, codes.BundleInvalid, func(d *draft) {
				d.editRaw = pad(MaxFileSize + 1)
				d.editEntries = each(func(e *entry) { e.method = method })
			}},
			{"total at the limit", 0, codes.OK, func(d *draft) {
				fillTotal(d, MaxTotalSize)
				d.editEntries = each(func(e *entry) { e.method = method })
			}},
			{"total over the limit", LayerZip, codes.BundleInvalid, func(d *draft) {
				fillTotal(d, MaxTotalSize+1)
				d.editEntries = each(func(e *entry) { e.method = method })
			}},
		})
	}
}

func TestEntryRules(t *testing.T) {
	const bad = codes.BundleInvalid
	type edit = func(list []entry) []entry
	with := func(e edit) func(*draft) { return func(d *draft) { d.editEntries = e } }
	attrs := func(creator uint16, attrs uint32) func(*draft) {
		return with(one(FileClientKey, func(e *entry) { e.creator, e.attrs = creator, attrs }))
	}
	flag := func(flags uint16) func(*draft) {
		return with(one(FileClientKey, func(e *entry) { e.flags = flags }))
	}
	method := func(m uint16) func(*draft) {
		return with(one(FileClientKey, func(e *entry) { e.method = m }))
	}
	rename := func(name string) func(*draft) {
		return with(one(FileClientKey, func(e *entry) { e.name = name }))
	}
	mode := func(m uint32) uint32 { return m << 16 }
	const dosDir = 0x10

	runCases(t, []ruleCase{
		{"any order", 0, codes.OK, with(func(l []entry) []entry { return []entry{l[4], l[2], l[0], l[3], l[1]} })},

		// Names and number.
		{"no entries", LayerZip, bad, with(func([]entry) []entry { return nil })},
		{"one missing", LayerZip, bad, with(func(l []entry) []entry { return l[:4] })},
		{"one extra", LayerZip, bad, with(func(l []entry) []entry { return append(l, plain(marker, nil)) })},
		{"extra directory", LayerZip, bad, with(func(l []entry) []entry {
			return append(l, entry{name: "keys/", creator: creatorUnix, attrs: mode(0o040755)})
		})},
		{"duplicate instead", LayerZip, bad, with(func(l []entry) []entry { l[4] = l[3]; return l })},
		{"duplicate extra", LayerZip, bad, with(func(l []entry) []entry { return append(l, l[3]) })},
		{"upper case name", LayerZip, bad, rename("Client-Key")},
		{"name in a directory", LayerZip, bad, rename("a/client-key")},
		{"dot name", LayerZip, bad, rename("./client-key")},
		{"parent name", LayerZip, bad, rename("../client-key")},
		{"absolute name", LayerZip, bad, rename("/client-key")},
		{"backslash name", LayerZip, bad, rename(`a\client-key`)},
		{"trailing slash", LayerZip, bad, with(one(FileClientKey, func(e *entry) { *e = entry{name: "client-key/", creator: creatorUnix} }))},
		{"NUL in name", LayerZip, bad, rename("client-key\x00")},

		// Compression.
		{"all stored", 0, codes.OK, with(each(func(e *entry) { e.method = zip.Store }))},
		{"all deflated", 0, codes.OK, with(each(func(e *entry) { e.method = zip.Deflate }))},
		{"method 1", LayerZip, bad, method(1)},
		{"method 9", LayerZip, bad, method(9)},
		{"method 14", LayerZip, bad, method(14)},
		{"method 99", LayerZip, bad, method(99)},

		// Encryption.
		{"encrypted", LayerZip, bad, flag(1 << 0)},
		{"strong encryption bit alone", LayerZip, bad, flag(1 << 6)},
		{"strong encryption", LayerZip, bad, flag(1<<0 | 1<<6)},
		{"masked headers", LayerZip, bad, flag(1 << 13)},
		{"UTF-8 flag", 0, codes.OK, flag(1 << 11)},

		// File types.
		{"Unix permission bits only", 0, codes.OK, attrs(creatorUnix, mode(0o600))},
		{"Unix regular file", 0, codes.OK, attrs(creatorUnix, mode(0o100644))},
		{"Unix no attributes", 0, codes.OK, attrs(creatorUnix, 0)},
		{"Unix set-uid regular file", 0, codes.OK, attrs(creatorUnix, mode(0o104755))},
		{"Unix regular file with the DOS bit", 0, codes.OK, attrs(creatorUnix, mode(0o100600)|dosDir)},
		{"Unix symlink", LayerZip, bad, attrs(creatorUnix, mode(0o120777))},
		{"Unix directory", LayerZip, bad, attrs(creatorUnix, mode(0o040755))},
		{"Unix pipe", LayerZip, bad, attrs(creatorUnix, mode(0o010600))},
		{"Unix socket", LayerZip, bad, attrs(creatorUnix, mode(0o140600))},
		{"Unix block device", LayerZip, bad, attrs(creatorUnix, mode(0o060600))},
		{"Unix character device", LayerZip, bad, attrs(creatorUnix, mode(0o020600))},
		{"Unix unknown type", LayerZip, bad, attrs(creatorUnix, mode(0o160600))},
		{"macOS permission bits only", 0, codes.OK, attrs(creatorMacOS, mode(0o600))},
		{"macOS regular file", 0, codes.OK, attrs(creatorMacOS, mode(0o100600))},
		{"macOS symlink", LayerZip, bad, attrs(creatorMacOS, mode(0o120777))},
		{"macOS pipe", LayerZip, bad, attrs(creatorMacOS, mode(0o010600))},
		{"FAT file", 0, codes.OK, attrs(0, 0x20)},
		{"FAT directory", LayerZip, bad, attrs(0, dosDir)},
		{"NTFS file", 0, codes.OK, attrs(10, 0)},
		{"NTFS directory", LayerZip, bad, attrs(10, 0x20|dosDir)},
		{"VFAT file with mode bits", 0, codes.OK, attrs(14, mode(0o120777))}, // no Unix type there
		{"other creator directory", LayerZip, bad, attrs(7, dosDir)},
		{"other creator file", 0, codes.OK, attrs(7, 0)},
	})
}

func TestEntryIntegrity(t *testing.T) {
	const bad = codes.BundleInvalid
	u32 := func(v uint32) *uint32 { return &v }
	u64 := func(v uint64) *uint64 { return &v }
	for name, method := range map[string]uint16{"store": zip.Store, "deflate": zip.Deflate} {
		edit := func(f func(e *entry)) func(*draft) {
			return func(d *draft) {
				d.editEntries = one(FileWGKey, func(e *entry) { e.method = method; f(e) })
			}
		}
		// cut removes bytes from the end of the last member, the data
		// descriptor included, and moves the directory accordingly.
		cut := func(n int) func(*draft) {
			return func(d *draft) {
				edit(func(e *entry) { e.descriptor = true })(d)
				d.editZip = func(z []byte) []byte {
					end := len(z) - 22
					if string(z[end:end+4]) != "PK\x05\x06" {
						t.Fatal("no end of central directory")
					}
					dir := binary.LittleEndian.Uint32(z[end+16:])
					out := append(bytes.Clone(z[:int(dir)-n]), z[dir:]...)
					binary.LittleEndian.PutUint32(out[len(out)-6:], dir-uint32(n))
					return out
				}
			}
		}
		t.Run(name, func(t *testing.T) {
			runCases(t, []ruleCase{
				{"plain", 0, codes.OK, edit(func(*entry) {})},
				{"descriptor", 0, codes.OK, edit(func(e *entry) { e.descriptor = true })},
				{"descriptor cut off", LayerZip, bad, cut(16)},
				{"descriptor cut after its signature", LayerZip, bad, cut(12)},
				{"descriptor and wrong CRC", LayerZip, bad, edit(func(e *entry) { e.descriptor, e.crc = true, u32(1) })},
				{"descriptor and CRC 0", LayerZip, bad, edit(func(e *entry) { e.descriptor, e.crc = true, u32(0) })},
				{"wrong CRC", LayerZip, bad, edit(func(e *entry) { e.crc = u32(1) })},
				{"CRC 0", LayerZip, bad, edit(func(e *entry) { e.crc = u32(0) })},
				{"size too small", LayerZip, bad, edit(func(e *entry) { e.size = u64(1) })},
				{"size 0", LayerZip, bad, edit(func(e *entry) { e.size = u64(0) })},
				{"size too large", LayerZip, bad, edit(func(e *entry) { e.size = u64(uint64(len(e.data)) + 1) })},
				{"size far too large", LayerZip, bad, edit(func(e *entry) { e.size = u64(1 << 40) })},
			})
		})
	}

	// Damage that shows only while reading or opening.
	damage := func(f func(z []byte) []byte) func(*draft) { return func(d *draft) { d.editZip = f } }
	runCases(t, []ruleCase{
		{"not a zip", LayerZip, bad, damage(func([]byte) []byte { return []byte(marker) })},
		{"empty", LayerZip, bad, damage(func([]byte) []byte { return []byte{} })},
		{"cut in the middle", LayerZip, bad, damage(func(z []byte) []byte { return z[:len(z)/2] })},
		{"local header destroyed", LayerZip, bad, damage(func(z []byte) []byte { z[0] = 'X'; return z })},
		{"compressed data destroyed", LayerZip, bad, damage(func(z []byte) []byte {
			at := 30 + len(FileManifest)
			for i := range 40 {
				z[at+i] = 0xFF
			}
			return z
		})},
		{"deflate stream cut", LayerZip, bad, func(d *draft) {
			d.editEntries = func(list []entry) []entry {
				var b bytes.Buffer
				w, _ := flate.NewWriter(&b, flate.DefaultCompression)
				_, _ = w.Write(list[0].data)
				_ = w.Flush() // no final block
				list[0].data, list[0].method = b.Bytes(), 0
				return list
			}
			d.editZip = func(z []byte) []byte { // mark the stored bytes as deflated
				dir := bytes.Index(z, []byte("PK\x01\x02"))
				binary.LittleEndian.PutUint16(z[dir+10:], zip.Deflate)
				return z
			}
		}},
	})
}

// openCounting counts what every member hands out.
func openCounting(open func(*zip.File) (io.ReadCloser, error), readers map[string]*countingReader) func(*zip.File) (io.ReadCloser, error) {
	return func(f *zip.File) (io.ReadCloser, error) {
		r, err := open(f)
		if err != nil {
			return nil, err
		}
		c := &countingReader{r: r}
		readers[f.Name] = c
		return c, nil
	}
}

// inflate opens a member without the size and CRC checks of archive/zip, so
// that only the reading limit can stop it.
func inflate(f *zip.File) (io.ReadCloser, error) {
	r, err := f.OpenRaw()
	if err != nil {
		return nil, err
	}
	return flate.NewReader(r), nil
}

func TestReadingStopsAtTheLimit(t *testing.T) {
	const huge = 8 << 20
	small := uint64(10)
	bomb := func(size int, declared *uint64) entry {
		e := plain(FileManifest, make([]byte, size))
		e.size = declared
		return e
	}
	rest := func(list []entry) []entry { return list[1:] }

	for _, tc := range []struct {
		name     string
		open     func(*zip.File) (io.ReadCloser, error)
		edit     func(list []entry) []entry
		at       string
		n        int // exact number of bytes read from the member
		max      int // or an upper bound
		opened   int
		accepted bool
	}{
		{"honest header", (*zip.File).Open, func(l []entry) []entry { return append([]entry{bomb(huge, nil)}, rest(l)...) },
			FileManifest, MaxFileSize + 1, 0, 1, false},
		{"small header, nothing but the limit", inflate, func(l []entry) []entry { return append([]entry{bomb(huge, &small)}, rest(l)...) },
			FileManifest, MaxFileSize + 1, 0, 1, false},
		{"small header", (*zip.File).Open, func(l []entry) []entry { return append([]entry{bomb(huge, &small)}, rest(l)...) },
			FileManifest, 0, MaxFileSize + 1, 1, false},
		{"one byte over", (*zip.File).Open, func(l []entry) []entry { return append([]entry{bomb(MaxFileSize+1, nil)}, rest(l)...) },
			FileManifest, MaxFileSize + 1, 0, 1, false},
		{"at the file limit", (*zip.File).Open, func(l []entry) []entry { return append([]entry{bomb(MaxFileSize, nil)}, rest(l)...) },
			FileManifest, MaxFileSize, 0, 5, true},
		// Two members use up all but 100 bytes of the total.
		{"remaining total, small header", inflate, func(l []entry) []entry {
			l[2].data, l[1].data = make([]byte, MaxFileSize), make([]byte, MaxFileSize-100)
			e := bomb(huge, &small)
			return []entry{l[2], l[1], e, l[3], l[4]}
		}, FileManifest, 101, 0, 3, false},
		{"remaining total, honest header", (*zip.File).Open, func(l []entry) []entry {
			l[2].data, l[1].data = make([]byte, MaxFileSize), make([]byte, MaxFileSize-100)
			return []entry{l[2], l[1], bomb(MaxFileSize, nil), l[3], l[4]}
		}, FileManifest, 101, 0, 3, false},
		// Nothing is left for the third member.
		{"total used up", (*zip.File).Open, func(l []entry) []entry {
			l[2].data, l[1].data = make([]byte, MaxFileSize), make([]byte, MaxFileSize)
			return []entry{l[2], l[1], l[0], l[3], l[4]}
		}, FileManifest, 1, 0, 3, false},
		{"empty members after the total", (*zip.File).Open, func(l []entry) []entry {
			l[2].data, l[1].data, l[0].data, l[3].data, l[4].data = make([]byte, MaxFileSize), make([]byte, MaxFileSize), nil, nil, nil
			return []entry{l[2], l[1], l[0], l[3], l[4]}
		}, FileManifest, 0, 0, 5, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newDraft(t)
			d.editEntries = tc.edit
			z, _ := d.build(t)
			readers := map[string]*countingReader{}
			files, err := readContainer(z, openCounting(tc.open, readers))
			if (err == nil) != tc.accepted || (files == nil) == tc.accepted {
				t.Errorf("error = %v, accepted = %v", err, files != nil)
			}
			if err != nil && (err.Layer != LayerZip || err.Code != codes.BundleInvalid || err.Where != tc.at) {
				t.Errorf("error = %v", err)
			}
			r := readers[tc.at]
			if tc.max != 0 && r.n > tc.max || tc.max == 0 && r.n != tc.n {
				t.Errorf("read %d bytes, want %d (or at most %d)", r.n, tc.n, tc.max)
			}
			if len(readers) != tc.opened {
				t.Errorf("opened %d members, want %d", len(readers), tc.opened)
			}
			if tc.accepted {
				for n, r := range readers {
					if !r.ended {
						t.Errorf("%s was not read to its end", n)
					}
				}
			}
		})
	}
}

// TestLastByteOfTheBudgetIsChecked: a member that fills the budget exactly
// is still read to its end, so damage that shows there is found.
func TestLastByteOfTheBudgetIsChecked(t *testing.T) {
	for _, method := range []uint16{zip.Store, zip.Deflate} {
		for _, crc := range []*uint32{nil, new(uint32)} {
			for _, descriptor := range []bool{false, true} {
				d := newDraft(t)
				fillTotal(d, MaxTotalSize)
				d.editEntries = func(list []entry) []entry {
					list[4].method, list[4].crc, list[4].descriptor = method, crc, descriptor
					return list
				}
				z, dg := d.build(t)
				readers := map[string]*countingReader{}
				o := newOpener()
				o.openEntry = openCounting(o.openEntry, readers)
				b, err := o.open(z, dg, keySet(t, signerA))
				total := 0
				for _, r := range readers {
					total += r.n
				}
				if total != MaxTotalSize {
					t.Fatalf("read %d bytes in total", total)
				}
				if crc == nil && (err != nil || b == nil || !readers[FileWGKey].ended) {
					t.Errorf("rejected: %v", err)
				}
				if crc != nil && (err == nil || err.Layer != LayerZip || err.Where != FileWGKey) {
					t.Errorf("method %d, descriptor %v: wrong CRC: %v", method, descriptor, err)
				}
			}
		}
	}
}
