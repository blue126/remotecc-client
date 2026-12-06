package control

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

// readLines returns every line of r and the error that ended them.
func readLines(r io.Reader) (lines []string, err error) {
	l := &lineReader{r: r}
	for {
		line, err := l.next()
		if err != nil {
			return lines, err
		}
		lines = append(lines, string(line))
	}
}

func TestLineReader(t *testing.T) {
	a := func(n int) string { return strings.Repeat("a", n) }
	for name, tc := range map[string]struct {
		in   string
		want []string
		err  error
	}{
		"empty":              {"", nil, io.EOF},
		"lines":              {"a\n\nbc\r\n", []string{"a", "", "bc\r"}, io.EOF},
		"half line":          {"a\nbc", []string{"a"}, io.EOF},
		"longest":            {a(MaxLine-1) + "\n", []string{a(MaxLine - 1)}, io.EOF},
		"longest, offset":    {"b\n" + a(MaxLine-1) + "\nc\n", []string{"b", a(MaxLine - 1), "c"}, io.EOF},
		"no newline":         {a(MaxLine), nil, errLineTooLong},
		"newline too late":   {a(MaxLine) + "\n", nil, errLineTooLong},
		"too long at offset": {"b\n" + a(MaxLine) + "\n", []string{"b"}, errLineTooLong},
		"half of the limit":  {a(MaxLine - 1), nil, io.EOF},
	} {
		for how, r := range map[string]io.Reader{
			"at once":       strings.NewReader(tc.in),
			"byte by byte":  iotest.OneByteReader(strings.NewReader(tc.in)),
			"half reads":    iotest.HalfReader(strings.NewReader(tc.in)),
			"data with EOF": iotest.DataErrReader(strings.NewReader(tc.in)),
		} {
			got, err := readLines(r)
			if !slices.Equal(got, tc.want) || !errors.Is(err, tc.err) {
				t.Errorf("%s, %s: %d lines, %v", name, how, len(got), err)
			}
		}
	}
}

// TestLineReaderDoesNotWait checks that a line is found too long as soon as
// it is, without asking for more.
func TestLineReaderDoesNotWait(t *testing.T) {
	l := &lineReader{r: io.MultiReader(
		bytes.NewReader(make([]byte, MaxLine)),
		iotest.ErrReader(errors.New("read past the limit")),
	)}
	if _, err := l.next(); !errors.Is(err, errLineTooLong) {
		t.Errorf("got %v", err)
	}
}
