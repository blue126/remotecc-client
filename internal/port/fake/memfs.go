package fake

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/blue126/remotecc-client/internal/port"
)

// maxLinks is how many symbolic links one path may pass through.
const maxLinks = 40

// errLoop is the error of a path that passes through too many links.
var errLoop = errors.New("too many levels of symbolic links")

// memFS is a minimal in-memory file tree shared by PrivFS and UserFS.
// Paths must be absolute ("/x" or a Windows drive path such as `C:\x`) and
// are cleaned with forward slashes.
//
// Every node has an owner, root (0, 0) unless set otherwise. Symbolic links
// are followed like the system does, except a final one where the call
// describes the link itself; with noFollow set, a link in any component
// fails with port.ErrSymlink instead.
type memFS struct {
	mu       sync.Mutex
	nodes    map[string]*memNode
	noFollow bool
	// newUID and newGID own the files and directories that the port
	// methods create.
	newUID, newGID uint32
}

type memNode struct {
	data     []byte
	mode     fs.FileMode
	uid, gid uint32
	// target is the target of a symbolic link.
	target string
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

// resolve returns the key of the node that p, cleaned to c, names after its
// symbolic links. A final link is followed only when followFinal is set. A
// part that does not exist ends the resolution: the rest is kept as it is.
// The caller holds m.mu.
func (m *memFS) resolve(op, p, c string, followFinal bool) (string, error) {
	parts := split(c)
	cur, links := "/", 0
	for i := 0; i < len(parts); i++ {
		next := path.Join(cur, parts[i])
		n, ok := m.nodes[next]
		if !ok {
			return path.Join(append([]string{next}, parts[i+1:]...)...), nil
		}
		if n.mode&fs.ModeSymlink == 0 {
			cur = next
			continue
		}
		if m.noFollow {
			return "", m.pathErr(op, p, port.ErrSymlink)
		}
		last := i == len(parts)-1
		if last && !followFinal {
			return next, nil
		}
		if links++; links > maxLinks {
			return "", m.pathErr(op, p, errLoop)
		}
		target := n.target
		if !strings.HasPrefix(target, "/") {
			target = path.Join(cur, target)
		}
		parts = append(split(path.Clean(target)), parts[i+1:]...)
		cur, i = "/", -1
	}
	return cur, nil
}

// split returns the components of the clean absolute path c.
func split(c string) []string {
	if c == "/" {
		return nil
	}
	return strings.Split(strings.TrimPrefix(c, "/"), "/")
}

// key cleans and resolves p for op.
func (m *memFS) key(op, p string, followFinal bool) (string, error) {
	c, err := clean(op, p)
	if err != nil {
		return "", err
	}
	return m.resolve(op, p, c, followFinal)
}

func (m *memFS) readFile(p string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.key("read", p, true)
	if err != nil {
		return nil, err
	}
	n, ok := m.nodes[c]
	if !ok {
		return nil, m.pathErr("read", p, fs.ErrNotExist)
	}
	if n.mode.IsDir() {
		return nil, m.pathErr("read", p, fmt.Errorf("is a directory"))
	}
	return append([]byte(nil), n.data...), nil
}

// readRegular reads the regular file p of at most limit bytes, without
// following a final link.
func (m *memFS) readRegular(p string, limit int64) ([]byte, error) {
	_, n, err := m.node("read", p)
	switch {
	case err != nil:
		return nil, err
	case n.mode&fs.ModeSymlink != 0:
		return nil, m.pathErr("read", p, port.ErrSymlink)
	case !n.mode.IsRegular():
		return nil, m.pathErr("read", p, port.ErrNotRegular)
	case int64(len(n.data)) > limit:
		return nil, m.pathErr("read", p, port.ErrFileTooLarge)
	}
	return append([]byte(nil), n.data...), nil
}

func (m *memFS) writeFileAtomic(p string, data []byte, perm fs.FileMode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.key("write", p, false) // the rename replaces a final link, as the real adapter does
	if err != nil {
		return err
	}
	parent, ok := m.nodes[path.Dir(c)]
	if !ok || !parent.mode.IsDir() {
		return m.pathErr("write", p, fs.ErrNotExist)
	}
	if n, ok := m.nodes[c]; ok && n.mode.IsDir() {
		return m.pathErr("write", p, fmt.Errorf("is a directory"))
	}
	m.nodes[c] = &memNode{data: append([]byte(nil), data...), mode: perm.Perm(), uid: m.newUID, gid: m.newGID}
	return nil
}

func (m *memFS) mkdirAll(p string, perm fs.FileMode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.key("mkdir", p, true)
	if err != nil {
		return err
	}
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
		m.nodes[d] = &memNode{mode: fs.ModeDir | perm.Perm(), uid: m.newUID, gid: m.newGID}
	}
	return nil
}

func (m *memFS) readDir(p string) ([]fs.DirEntry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.key("readdir", p, true)
	if err != nil {
		return nil, err
	}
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
			out = append(out, fs.FileInfoToDirEntry(memInfo{name: path.Base(name), node: *child}))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, nil
}

func (m *memFS) remove(p string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.key("remove", p, false)
	if err != nil {
		return err
	}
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

// rename moves the directory from, with everything below it, to to; the
// parent of to must exist. Anything at to, a symbolic link included, is
// fs.ErrExist, and a source that is not a directory syscall.ENOTDIR. Links
// are not followed: with noFollow a link on the way to either path, or at
// from itself, is port.ErrSymlink; from must not be a link either way.
func (m *memFS) rename(from, to string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	src, err := m.key("rename", from, false)
	if err != nil {
		return err
	}
	// Only the parent of to is resolved: its final component is never
	// followed, so a link there counts as an entry that exists.
	ct, err := clean("rename", to)
	if err != nil {
		return err
	}
	parentKey, err := m.resolve("rename", to, path.Dir(ct), true)
	if err != nil {
		return err
	}
	dst := path.Join(parentKey, path.Base(ct))
	n, ok := m.nodes[src]
	switch {
	case !ok:
		return m.pathErr("rename", from, fs.ErrNotExist)
	case n.mode&fs.ModeSymlink != 0:
		return m.pathErr("rename", from, port.ErrSymlink)
	case !n.mode.IsDir():
		return m.pathErr("rename", from, syscall.ENOTDIR)
	case src == "/" || dst == src || strings.HasPrefix(dst, src+"/"):
		return m.pathErr("rename", to, fs.ErrInvalid)
	}
	if parent, ok := m.nodes[path.Dir(dst)]; !ok || !parent.mode.IsDir() {
		return m.pathErr("rename", to, fs.ErrNotExist)
	}
	if _, ok := m.nodes[dst]; ok {
		return m.pathErr("rename", to, fs.ErrExist)
	}
	moved := map[string]*memNode{}
	for name, node := range m.nodes {
		if name == src || strings.HasPrefix(name, src+"/") {
			moved[dst+strings.TrimPrefix(name, src)] = node
			delete(m.nodes, name)
		}
	}
	for name, node := range moved {
		m.nodes[name] = node
	}
	return nil
}

// node returns a copy of the node p names, without following a final link.
func (m *memFS) node(op, p string) (string, memNode, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.key(op, p, false)
	if err != nil {
		return "", memNode{}, err
	}
	n, ok := m.nodes[c]
	if !ok {
		return "", memNode{}, m.pathErr(op, p, fs.ErrNotExist)
	}
	return c, *n, nil
}

func (m *memFS) lstat(p string) (fs.FileInfo, error) {
	c, n, err := m.node("lstat", p)
	if err != nil {
		return nil, err
	}
	return memInfo{name: path.Base(c), node: n}, nil
}

// inspect describes p with its owner and its number of names, without
// following a final link.
func (m *memFS) inspect(p string) (port.FileStat, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.key("inspect", p, false)
	if err != nil {
		return port.FileStat{}, err
	}
	n, ok := m.nodes[c]
	if !ok {
		return port.FileStat{}, m.pathErr("inspect", p, fs.ErrNotExist)
	}
	var links uint64
	for _, other := range m.nodes {
		if other == n {
			links++
		}
	}
	info := memInfo{name: path.Base(c), node: *n}
	return port.FileStat{Mode: n.mode, UID: n.uid, GID: n.gid, Links: links, Size: info.Size(), ModTime: info.ModTime()}, nil
}

// hardlink gives the file at existing the second name p: both name the same
// node. The parent of p must exist and p must not. Directories cannot be
// linked.
func (m *memFS) hardlink(existing, p string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	from, err := m.key("link", existing, false)
	if err != nil {
		return err
	}
	n, ok := m.nodes[from]
	if !ok {
		return m.pathErr("link", existing, fs.ErrNotExist)
	}
	if n.mode.IsDir() {
		return m.pathErr("link", existing, fs.ErrPermission)
	}
	to, err := m.key("link", p, false)
	if err != nil {
		return err
	}
	if parent, ok := m.nodes[path.Dir(to)]; !ok || !parent.mode.IsDir() {
		return m.pathErr("link", p, fs.ErrNotExist)
	}
	if _, ok := m.nodes[to]; ok {
		return m.pathErr("link", p, fs.ErrExist)
	}
	m.nodes[to] = n
	return nil
}

// mknod makes the special file p of mode, such as fs.ModeNamedPipe|0o644.
// The parent must exist and p must not.
func (m *memFS) mknod(p string, mode fs.FileMode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.key("mknod", p, false)
	if err != nil {
		return err
	}
	if parent, ok := m.nodes[path.Dir(c)]; !ok || !parent.mode.IsDir() {
		return m.pathErr("mknod", p, fs.ErrNotExist)
	}
	if _, ok := m.nodes[c]; ok {
		return m.pathErr("mknod", p, fs.ErrExist)
	}
	m.nodes[c] = &memNode{mode: mode}
	return nil
}

// createAs makes uid and gid the owner of what the port methods create.
func (m *memFS) createAs(uid, gid uint32) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.newUID, m.newGID = uid, gid
}

func (m *memFS) owner(p string) (uid, gid uint32, err error) {
	_, n, err := m.node("owner", p)
	return n.uid, n.gid, err
}

func (m *memFS) readlink(p string) (string, error) {
	_, n, err := m.node("readlink", p)
	if err != nil {
		return "", err
	}
	if n.mode&fs.ModeSymlink == 0 {
		return "", m.pathErr("readlink", p, fs.ErrInvalid)
	}
	return n.target, nil
}

// symlink makes a symbolic link at p to target. The parent must exist and p
// must not.
func (m *memFS) symlink(target, p string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	noFollow := m.noFollow
	m.noFollow = false // the setup itself may pass through links
	defer func() { m.noFollow = noFollow }()
	c, err := m.key("symlink", p, false)
	if err != nil {
		return err
	}
	if parent, ok := m.nodes[path.Dir(c)]; !ok || !parent.mode.IsDir() {
		return m.pathErr("symlink", p, fs.ErrNotExist)
	}
	if _, ok := m.nodes[c]; ok {
		return m.pathErr("symlink", p, fs.ErrExist)
	}
	m.nodes[c] = &memNode{mode: fs.ModeSymlink | 0o777, target: target}
	return nil
}

// symlinkAtomic makes p a symbolic link to target, replacing what is at p
// unless it is a directory. The parent must exist.
func (m *memFS) symlinkAtomic(target, p string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.key("symlink", p, false)
	if err != nil {
		return err
	}
	if parent, ok := m.nodes[path.Dir(c)]; !ok || !parent.mode.IsDir() {
		return m.pathErr("symlink", p, fs.ErrNotExist)
	}
	if n, ok := m.nodes[c]; ok && n.mode.IsDir() {
		return m.pathErr("symlink", p, fmt.Errorf("is a directory"))
	}
	m.nodes[c] = &memNode{mode: fs.ModeSymlink | 0o777, target: target}
	return nil
}

// createExclusive makes the file p with data, or fails with fs.ErrExist when
// anything, a link included, is at p. The parent must exist.
func (m *memFS) createExclusive(p string, data []byte, perm fs.FileMode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.key("create", p, false)
	if err != nil {
		return err
	}
	if parent, ok := m.nodes[path.Dir(c)]; !ok || !parent.mode.IsDir() {
		return m.pathErr("create", p, fs.ErrNotExist)
	}
	if _, ok := m.nodes[c]; ok {
		return m.pathErr("create", p, fs.ErrExist)
	}
	m.nodes[c] = &memNode{data: append([]byte(nil), data...), mode: perm.Perm(), uid: m.newUID, gid: m.newGID}
	return nil
}

// set changes the node p names, without following a final link.
func (m *memFS) set(op, p string, change func(*memNode)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, err := m.key(op, p, false)
	if err != nil {
		return err
	}
	n, ok := m.nodes[c]
	if !ok {
		return m.pathErr(op, p, fs.ErrNotExist)
	}
	change(n)
	return nil
}

func (m *memFS) chown(p string, uid, gid uint32) error {
	return m.set("chown", p, func(n *memNode) { n.uid, n.gid = uid, gid })
}

// chmod replaces the permission and special bits of p; its type stays.
func (m *memFS) chmod(p string, mode fs.FileMode) error {
	const bits = fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky
	return m.set("chmod", p, func(n *memNode) { n.mode = n.mode&^bits | mode&bits })
}

type memInfo struct {
	name string
	node memNode
}

func (i memInfo) Name() string { return i.name }
func (i memInfo) Size() int64 {
	if i.node.mode&fs.ModeSymlink != 0 {
		return int64(len(i.node.target))
	}
	return int64(len(i.node.data))
}
func (i memInfo) Mode() fs.FileMode  { return i.node.mode }
func (i memInfo) ModTime() time.Time { return time.Time{} }
func (i memInfo) IsDir() bool        { return i.node.mode.IsDir() }
func (i memInfo) Sys() any           { return nil }
