package tui

import (
	"strings"
	"unicode/utf8"

	"charm.land/lipgloss/v2"
)

// Punctuation that a line does not start with, and that a line does not
// end with.
const (
	noStart = "，。；、：！？）”」"
	noEnd   = "（“「"
	// phraseEnd ends a phrase: a line breaks after it before it breaks
	// between two characters.
	phraseEnd = "，。；、：！？"
)

// wrap returns s wrapped to width cells; s may hold SGR sequences, which
// go on on the next line. A line breaks, from the most to the least
// wanted: at a space or after the end of a phrase, between two characters
// of which one is wide, anywhere. Spaces at a break are dropped; a line
// does not start with closing punctuation nor end with opening one or with
// " ·" (it breaks before the dot), and a number keeps its unit (35 秒前).
// Width 0 or less, or a line that fits, leaves it as it is.
func wrap(s string, width int) string {
	if width <= 0 {
		return s
	}
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if lipgloss.Width(l) > width {
			lines[i] = wrapLine(l, width)
		}
	}
	return strings.Join(lines, "\n")
}

// token is an SGR sequence (sgr) or a rune of the text and its width.
type token struct {
	text string
	r    rune
	w    int
	sgr  bool
}

func tokens(s string) []token {
	var out []token
	for len(s) > 0 {
		if strings.HasPrefix(s, "\x1b[") {
			if end := strings.IndexByte(s, 'm'); end > 0 {
				out = append(out, token{text: s[:end+1], sgr: true})
				s = s[end+1:]
				continue
			}
		}
		r, n := utf8.DecodeRuneInString(s)
		out = append(out, token{text: s[:n], r: r, w: lipgloss.Width(s[:n])})
		s = s[n:]
	}
	return out
}

// breakAt returns where line may break, before line[i]: the last place
// after a space or the end of a phrase, else the last place between two
// characters of which one is wide; -1 for none.
func breakAt(line []token) int {
	phrase, char := -1, -1
	var p, pp rune // the two visible runes before line[i]
	for i, t := range line {
		if t.sgr {
			continue
		}
		if p != 0 && t.r != ' ' && !strings.ContainsRune(noStart, t.r) && !strings.ContainsRune(noEnd, p) {
			switch {
			case p == ' ' && pp != '·' && pp != ' ' && !(pp >= '0' && pp <= '9' && t.w > 1):
				phrase = i // not between a number and its unit: 35 秒前
			case strings.ContainsRune(phraseEnd, p):
				phrase = i
			case p != ' ' && (t.w > 1 || lipgloss.Width(string(p)) > 1):
				char = i
			}
		}
		pp, p = p, t.r
	}
	if phrase > 0 {
		return phrase
	}
	return char
}

func wrapLine(s string, width int) string {
	var (
		out   []string
		cur   []token
		used  int
		start string // the SGR in effect at the start of cur
	)
	// emit ends a line before cur[n]; the rest, without its leading
	// spaces, starts the next one.
	emit := func(n int) {
		m := n
		for m > 0 && cur[m-1].sgr {
			m-- // a style that starts at the break starts the next line
		}
		if m > 0 {
			n = m
		}
		line, end := start, start
		for _, t := range cur[:n] {
			line += t.text
			if t.sgr {
				end = sgrAfter(end, t.text)
			}
		}
		line = strings.TrimRight(line, " ")
		if end != "" {
			line += "\x1b[m"
		}
		out = append(out, line)
		start = end
		rest := cur[n:]
		for len(rest) > 0 && !rest[0].sgr && rest[0].r == ' ' {
			rest = rest[1:]
		}
		cur, used = append([]token(nil), rest...), 0
		for _, t := range cur {
			used += t.w
		}
	}
	for _, t := range tokens(s) {
		cur = append(cur, t)
		used += t.w
		for used-trailing(cur) > width {
			n := breakAt(cur)
			if n <= 0 {
				n = lastVisible(cur) // anywhere
			}
			if n <= 0 {
				break // one character wider than the line
			}
			emit(n)
		}
	}
	if len(cur) > 0 {
		emit(len(cur))
	}
	return strings.Join(out, "\n")
}

// trailing is the width of the spaces at the end of line, which a break
// drops.
func trailing(line []token) int {
	n := 0
	for i := len(line) - 1; i >= 0; i-- {
		switch {
		case line[i].sgr:
		case line[i].r == ' ':
			n += line[i].w
		default:
			return n
		}
	}
	return n
}

// lastVisible is the index of the last rune of line, 0 without one.
func lastVisible(line []token) int {
	for i := len(line) - 1; i >= 0; i-- {
		if !line[i].sgr {
			return i
		}
	}
	return 0
}

// sgrAfter is the SGR in effect after seq when active was: none after a
// reset, both otherwise.
func sgrAfter(active, seq string) string {
	if seq == "\x1b[m" || seq == "\x1b[0m" {
		return ""
	}
	return active + seq
}
