package daemon

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/blue126/remotecc-client/internal/core/codes"
	"github.com/blue126/remotecc-client/internal/core/control"
)

const (
	// logTail is how much of the end of the log can be read with CmdLogs.
	logTail = 256 << 10
	// logChunk is how much of a file is read at a time. A line as long
	// as this does not fit in a page.
	logChunk = 2 * control.MaxLine
)

// logPos is a place in the log: an offset in a file of a LogReader.
type logPos struct {
	file uint32
	off  int64
}

func (p logPos) before(q logPos) bool {
	return p.file < q.file || p.file == q.file && p.off < q.off
}

// logPager handles control.CmdLogs.
type logPager struct {
	src LogReader
	// run tells the cursors of this run of the daemon from others: the
	// numbers of the files start anew with it.
	run [8]byte
}

func newLogPager(src LogReader) *logPager {
	p := &logPager{src: src}
	_, _ = rand.Read(p.run[:]) // never fails
	return p
}

// cursorEncoding uses only characters that a cursor may have.
var cursorEncoding = base64.RawURLEncoding.Strict()

// cursorSize is the length of a cursor before it is encoded: the run, and a
// file and an offset each for the next page and the end.
const cursorSize = 8 + 2*(4+8)

func (p *logPager) cursor(at, end logPos) string {
	b := make([]byte, 0, cursorSize)
	b = append(b, p.run[:]...)
	for _, q := range []logPos{at, end} {
		b = binary.BigEndian.AppendUint32(b, q.file)
		b = binary.BigEndian.AppendUint64(b, uint64(q.off))
	}
	return cursorEncoding.EncodeToString(b)
}

// parse takes a cursor apart. It accepts only one of this run with a place
// in the log that a page can start at.
func (p *logPager) parse(cursor string) (at, end logPos, err error) {
	b, err := cursorEncoding.DecodeString(cursor)
	if err != nil || len(b) != cursorSize || !bytes.Equal(b[:8], p.run[:]) {
		return logPos{}, logPos{}, fs.ErrNotExist
	}
	pos := func(b []byte) logPos {
		return logPos{binary.BigEndian.Uint32(b), int64(binary.BigEndian.Uint64(b[4:]))}
	}
	at, end = pos(b[8:]), pos(b[20:])
	last := logPos{}
	last.file, last.off = p.src.End()
	if at.off < 0 || end.off < 0 || !at.before(end) || last.before(end) {
		return logPos{}, logPos{}, fs.ErrNotExist
	}
	if at.off > 0 {
		var before [1]byte
		if n, err := p.src.ReadAt(at.file, before[:], at.off-1); n == 0 {
			return logPos{}, logPos{}, err
		}
		if before[0] != '\n' {
			return logPos{}, logPos{}, fs.ErrNotExist
		}
	}
	return at, end, nil
}

// logs handles control.CmdLogs: it returns the lines from the cursor on, as
// many as fit in a response. A cursor is refused that is not one of this run,
// or whose file is not there any more. Nothing is written to the log.
func (p *logPager) logs(_ context.Context, args control.LogsArgs) (control.Result, error) {
	res, err := p.page(args.Cursor)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, io.EOF) {
		return control.Result{Code: codes.CommandRejected}, nil
	}
	return res, err
}

func (p *logPager) page(cursor string) (control.Result, error) {
	var at, end logPos
	var err error
	if cursor == "" {
		end.file, end.off = p.src.End()
		at, err = p.first(end)
	} else {
		at, end, err = p.parse(cursor)
	}
	if err != nil {
		return control.Result{}, err
	}
	result := func(next logPos, truncated bool, lines ...string) control.Result {
		res := control.Result{Code: codes.OK, Data: control.LogsData{Lines: lines, Truncated: truncated}}
		if next != end {
			res.Next = p.cursor(next, end)
		}
		return res
	}
	scan := &logScan{src: p.src, end: end}
	lines := []string{} // not null
	res := result(at, false, lines...)
	for at != end {
		text, next, err := scan.line(at)
		if err == errNoLine {
			return result(end, false, lines...), nil
		}
		if err != nil {
			return control.Result{}, err
		}
		line := strings.ToValidUTF8(string(text), string(utf8.RuneError))
		longer := result(next, false, append(lines, line)...)
		if !control.Fits(longer) {
			if len(lines) > 0 {
				break
			}
			// The longest beginning of it that fits, and never all of it:
			// "truncated":true is a byte shorter than false.
			cut := func(n int) string {
				for n > 0 && n < len(line) && !utf8.RuneStart(line[n]) {
					n--
				}
				return line[:n]
			}
			n := sort.Search(len(line)-1, func(n int) bool { return !control.Fits(result(next, true, cut(n+1))) })
			return result(next, true, cut(n)), nil
		}
		lines, res, at = append(lines, line), longer, next
	}
	return res, nil
}

// first returns where the first whole line of the last logTail bytes before
// end starts.
func (p *logPager) first(end logPos) (logPos, error) {
	at, left := end, int64(logTail)
	for at.off < left {
		size, err := p.src.Size(at.file - 1)
		if errors.Is(err, fs.ErrNotExist) {
			return logPos{at.file, 0}, nil
		}
		if err != nil {
			return logPos{}, err
		}
		left -= at.off
		at = logPos{at.file - 1, size}
	}
	at.off -= left
	if at.off == 0 {
		return at, nil
	}
	// What the byte before belongs to is not whole, unless it ends there.
	scan := &logScan{src: p.src, end: end}
	_, next, err := scan.line(logPos{at.file, at.off - 1})
	return next, err
}

// errNoLine says that there is no line before the end.
var errNoLine = errors.New("daemon: no more lines")

// logScan reads the lines of the log before end, with a part of a file in
// memory.
type logScan struct {
	src LogReader
	end logPos

	at  logPos // of buf
	buf []byte
	// last says that the file, or what is before end, stops with buf.
	last bool
}

// line returns the line at a place, without its newline, and the place after
// it. Of a line that is longer than logChunk it returns at least that
// much. The last line of a file need not have a newline.
func (s *logScan) line(at logPos) ([]byte, logPos, error) {
	for at != s.end {
		rest, err := s.from(at)
		if err != nil {
			return nil, at, err
		}
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			return rest[:i], logPos{at.file, at.off + int64(i) + 1}, nil
		}
		if len(rest) > 0 {
			next, err := s.skip(logPos{at.file, at.off + int64(len(rest))})
			return rest, next, err
		}
		if at.file == s.end.file {
			return nil, at, fs.ErrNotExist // the file is shorter than it was
		}
		at = logPos{at.file + 1, 0}
	}
	return nil, at, errNoLine
}

// skip returns the place after the line that goes on at a place.
func (s *logScan) skip(at logPos) (logPos, error) {
	for at != s.end {
		rest, err := s.from(at)
		if err != nil {
			return at, err
		}
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			return logPos{at.file, at.off + int64(i) + 1}, nil
		}
		at.off += int64(len(rest))
		if len(rest) == 0 {
			if at.file < s.end.file {
				at = logPos{at.file + 1, 0}
			}
			break
		}
	}
	return at, nil
}

// from returns what is in the file from a place on: up to a newline at least,
// or logChunk bytes, or all there is. A slice it returned stays valid.
func (s *logScan) from(at logPos) ([]byte, error) {
	if skip := at.off - s.at.off; at.file == s.at.file && skip >= 0 && skip <= int64(len(s.buf)) {
		if rest := s.buf[skip:]; s.last || bytes.IndexByte(rest, '\n') >= 0 {
			return rest, nil
		}
	}
	size := int64(logChunk)
	if at.file == s.end.file {
		size = min(size, s.end.off-at.off)
	}
	buf := make([]byte, size)
	n, err := s.src.ReadAt(at.file, buf, at.off)
	if err != nil && err != io.EOF {
		return nil, err
	}
	s.at, s.buf = at, buf[:n]
	s.last = err == io.EOF || size < logChunk
	return s.buf, nil
}
