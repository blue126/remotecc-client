package fake

import (
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"sync"
	"time"
)

// memFS is a minimal in-memory file tree shared by PrivFS and UserFS.
// Paths must be absolute ("/x" or a Windows drive path such as `C:\x`) and
// are cleaned with forward slashes; there are no symbolic links.
type memFS struct {
	mu    sync.Mutex
	nodes map[string]*memNode
}

type memNode struct {
	data []byte
	mode fs.FileMode
}

func newMemFS() *memFS {
	return &memFS{nodes: map[string]*memNode{"/": {mode: fs.ModeDir | 0o755}}}
}

// clean returns the canonical key for p, or fs.ErrInvalid wrapped in a
// PathError when p is not absolute.
func clean(op, p string) (string, error) {
	s := strings.ReplaceAll(p, `\`, "/")
	isDrive := len(s) >= 3 && s[1] == ':' && s[2] == '/' &&
		(('a' <= s[0] && s[0] <= 'z') || ('A' <= s[0] && s[0] <= 'Z'))
	if !strings.HasPrefix(s, "/") && !isDrive {
		return "", &fs.PathError{Op: op, Path: p, Err: fs.ErrInvalid}
	}
	return path.Clean("/" + s), nil
}

func (m *memFS) pathErr(op, p string, err error) error {
	return &fs.PathError{Op: op, Path: p, Err: err}
}

func (m *memFS) readFile(p string) ([]byte, error) {
	c, err := clean("read", p)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[c]
	if !ok {
		return nil, m.pathErr("read", p, fs.ErrNotExist)
	}
	if n.mode.IsDir() {
		return nil, m.pathErr("read", p, fmt.Errorf("is a directory"))
	}
	return append([]byte(nil), n.data...), nil
}

func (m *memFS) writeFileAtomic(p string, data []byte, perm fs.FileMode) error {
	c, err := clean("write", p)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	parent, ok := m.nodes[path.Dir(c)]
	if !ok || !parent.mode.IsDir() {
		return m.pathErr("write", p, fs.ErrNotExist)
	}
	if n, ok := m.nodes[c]; ok && n.mode.IsDir() {
		return m.pathErr("write", p, fmt.Errorf("is a directory"))
	}
	m.nodes[c] = &memNode{data: append([]byte(nil), data...), mode: perm.Perm()}
	return nil
}

func (m *memFS) mkdirAll(p string, perm fs.FileMode) error {
	c, err := clean("mkdir", p)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var parts []string
	for d := c; d != "/"; d = path.Dir(d) {
		parts = append(parts, d)
	}
	for i := len(parts) - 1; i >= 0; i-- {
		d := parts[i]
		if n, ok := m.nodes[d]; ok {
			if !n.mode.IsDir() {
				return m.pathErr("mkdir", p, fmt.Errorf("not a directory"))
			}
			continue
		}
		m.nodes[d] = &memNode{mode: fs.ModeDir | perm.Perm()}
	}
	return nil
}

func (m *memFS) readDir(p string) ([]fs.DirEntry, error) {
	c, err := clean("readdir", p)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[c]
	if !ok {
		return nil, m.pathErr("readdir", p, fs.ErrNotExist)
	}
	if !n.mode.IsDir() {
		return nil, m.pathErr("readdir", p, fmt.Errorf("not a directory"))
	}
	var out []fs.DirEntry
	for name, child := range m.nodes {
		if name != c && path.Dir(name) == c {
			out = append(out, fs.FileInfoToDirEntry(memInfo{name: path.Base(name), node: child}))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, nil
}

func (m *memFS) remove(p string) error {
	c, err := clean("remove", p)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if c == "/" {
		return m.pathErr("remove", p, fs.ErrPermission)
	}
	if _, ok := m.nodes[c]; !ok {
		return m.pathErr("remove", p, fs.ErrNotExist)
	}
	for name := range m.nodes {
		if name != c && path.Dir(name) == c {
			return m.pathErr("remove", p, fmt.Errorf("directory not empty"))
		}
	}
	delete(m.nodes, c)
	return nil
}

func (m *memFS) lstat(p string) (fs.FileInfo, error) {
	c, err := clean("lstat", p)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[c]
	if !ok {
		return nil, m.pathErr("lstat", p, fs.ErrNotExist)
	}
	return memInfo{name: path.Base(c), node: n}, nil
}

type memInfo struct {
	name string
	node *memNode
}

func (i memInfo) Name() string       { return i.name }
func (i memInfo) Size() int64        { return int64(len(i.node.data)) }
func (i memInfo) Mode() fs.FileMode  { return i.node.mode }
func (i memInfo) ModTime() time.Time { return time.Time{} }
func (i memInfo) IsDir() bool        { return i.node.mode.IsDir() }
func (i memInfo) Sys() any           { return nil }
