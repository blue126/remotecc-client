package daemon

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"sync"

	"github.com/blue126/remotecc-client/internal/core/paths"
)

// LogReader reads what Log writes. It is the other side of the same log
// file, and no port (AD-13), as OpenTUN and Bind are none.
//
// The files of the log are numbered from 1 on in the order in which they were
// written, without gaps. A file keeps its number when it is rotated, and is
// not changed any more then; once it is gone, its number gives fs.ErrNotExist.
type LogReader interface {
	// End returns the number of the file that is written and its length.
	End() (file uint32, size int64)
	// Size returns the length of a file.
	Size(file uint32) (int64, error)
	// ReadAt is the ReadAt of io.ReaderAt for a file.
	ReadAt(file uint32, p []byte, off int64) (int, error)
}

// logStore is the log file of the daemon role, from both sides.
type logStore interface {
	io.WriteCloser
	LogReader
}

// rotatingLog is a log file that is rotated before a write would make it
// longer than limit. One lock is held for every write, rotation and read, so
// that no read sees a rotation half done. It calls nothing of the daemon: a
// line may be written under locks of the daemon.
type rotatingLog struct {
	file  paths.File
	limit int64
	// open opens a log file for appending, and creates it if needed;
	// openRead opens one for reading; rename is os.Rename.
	open     func(f paths.File) (*os.File, error)
	openRead func(path string) (*os.File, error)
	rename   func(from, to string) error

	mu sync.Mutex
	// w is the file that is written, number last, and size its length.
	w    *os.File
	last uint32
	size int64
	// numbers are those of the log itself and of its rotated files, 0 for one
	// that is not there. Normally the first is last.
	numbers [1 + paths.LogBackups]uint32
}

// openRotating opens the log f with open. It rotates nothing yet.
func openRotating(f paths.File, open func(paths.File) (*os.File, error), openRead func(string) (*os.File, error)) (*rotatingLog, error) {
	l := &rotatingLog{file: f, limit: paths.LogMaxSize, open: open, openRead: openRead, rename: os.Rename}
	var err error
	if l.w, l.size, err = l.start(); err != nil {
		return nil, err
	}
	for i := paths.LogBackups; i > 0; i-- {
		if _, err := os.Lstat(l.path(i)); err == nil {
			l.last++
			l.numbers[i] = l.last
		}
	}
	l.last++
	l.numbers[0] = l.last
	return l, nil
}

// start opens the log itself and returns its length.
func (l *rotatingLog) start() (*os.File, int64, error) {
	w, err := l.open(l.file)
	if err != nil {
		return nil, 0, err
	}
	info, err := w.Stat()
	if err != nil {
		_ = w.Close()
		return nil, 0, err
	}
	return w, info.Size(), nil
}

func (l *rotatingLog) path(i int) string { return paths.RotatedLog(l.file, i).Path }

// Write writes p, one or more whole lines, into one file. When the rotation
// fails, p goes into the same file as before, and the next write tries again.
func (l *rotatingLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.recheck()
	if l.size > 0 && l.size+int64(len(p)) > l.limit {
		l.rotate()
	}
	n, err := l.w.Write(p)
	if err != nil && n > 0 && l.w.Truncate(l.size) == nil {
		n = 0 // no torn line stays for the next one to go on with
	}
	l.size += int64(n)
	return n, err
}

// recheck makes up for someone who removed, replaced or emptied the log: it
// starts a new file when w is not the one at the path any more, and takes the
// real length of w. When a step fails, all stays as it is. mu is held.
func (l *rotatingLog) recheck() {
	if l.numbers[0] == 0 {
		return // w is not at the path: see rotate
	}
	held, err := l.w.Stat()
	if err != nil {
		return
	}
	there, err := os.Lstat(l.path(0))
	switch {
	case err == nil && os.SameFile(held, there):
		l.size = held.Size()
	case err == nil || errors.Is(err, fs.ErrNotExist):
		if w, size, err := l.start(); err == nil {
			_ = l.w.Close()
			l.last++
			l.w, l.size, l.numbers[0] = w, size, l.last
		}
	}
}

// rotate renames the files and starts a new one. When a step fails, it leaves
// the rest for the next write; w stays open and is written until then. mu is
// held.
func (l *rotatingLog) rotate() {
	// Not when only the new file could not be opened last time, nor put back.
	if l.numbers[0] != 0 {
		for i := paths.LogBackups; i > 0; i-- {
			if l.numbers[i-1] == 0 {
				continue
			}
			switch err := l.rename(l.path(i-1), l.path(i)); {
			case err == nil:
				l.numbers[i] = l.numbers[i-1]
			case !errors.Is(err, fs.ErrNotExist): // else someone removed it
				return
			}
			l.numbers[i-1] = 0
		}
	}
	w, size, err := l.start()
	if err != nil {
		if l.numbers[1] == l.last && l.rename(l.path(1), l.path(0)) == nil {
			l.numbers[0], l.numbers[1] = l.last, 0
		}
		return
	}
	_ = l.w.Close()
	l.last++
	l.w, l.size, l.numbers[0] = w, size, l.last
}

// Close closes the file that is written.
func (l *rotatingLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Close()
}

// End implements LogReader.
func (l *rotatingLog) End() (uint32, int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.recheck()
	return l.last, l.size
}

// Size implements LogReader.
func (l *rotatingLog) Size(file uint32) (int64, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	name, err := l.find(file)
	if err != nil {
		return 0, err
	}
	info, err := os.Lstat(name)
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}

// ReadAt implements LogReader.
func (l *rotatingLog) ReadAt(file uint32, p []byte, off int64) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	name, err := l.find(file)
	if err != nil {
		return 0, err
	}
	r, err := l.openRead(name)
	if err != nil {
		return 0, err
	}
	defer r.Close()
	return r.ReadAt(p, off)
}

// find returns the path of a file. mu is held.
func (l *rotatingLog) find(file uint32) (string, error) {
	for i, n := range l.numbers {
		if n == file && n != 0 {
			return l.path(i), nil
		}
	}
	return "", fs.ErrNotExist
}
