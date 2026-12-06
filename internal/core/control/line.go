package control

import (
	"bytes"
	"errors"
	"io"
)

// errLineTooLong reports MaxLine bytes without a newline.
var errLineTooLong = errors.New("control: line too long")

// lineReader splits a stream into lines of at most MaxLine bytes. It never
// holds more than that.
type lineReader struct {
	r          io.Reader
	buf        [MaxLine]byte
	start, end int // unread part of buf
}

// next returns the next line without its newline. The line is valid until
// the following call. A line without a newline before the end of the stream
// is dropped.
func (l *lineReader) next() ([]byte, error) {
	for scanned := 0; ; {
		pending := l.buf[l.start:l.end]
		if i := bytes.IndexByte(pending[scanned:], '\n'); i >= 0 {
			line := pending[:scanned+i]
			l.start += scanned + i + 1
			return line, nil
		}
		if len(pending) == MaxLine {
			return nil, errLineTooLong
		}
		scanned = len(pending)
		if l.start > 0 {
			copy(l.buf[:], pending)
			l.start, l.end = 0, len(pending)
		}
		n, err := l.r.Read(l.buf[l.end:])
		l.end += n
		if n == 0 && err != nil {
			return nil, err
		}
	}
}
