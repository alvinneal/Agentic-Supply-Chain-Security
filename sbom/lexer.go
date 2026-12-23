package sbom

import (
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

type language int

const (
	jsCode language = iota
	pyCodeText
	shellCode
	agentText // Markdown and the like: nothing is a comment
)

// program is source code without its comments, with strings joined and escapes
// resolved, so that 'child_' + 'pro\x63ess' reads child_process.
type program struct {
	text  string
	marks []mark // where lines start
	strs  []int  // where strings start and end, in turn
}

type mark struct{ pos, line int }

func (s *program) line(pos int) int {
	i := sort.Search(len(s.marks), func(i int) bool { return s.marks[i].pos > pos })
	if i == 0 {
		return 1
	}
	return s.marks[i-1].line
}

func (s *program) inString(pos int) bool { return sort.SearchInts(s.strs, pos+1)%2 == 1 }

// lex is no parser. If it takes a regular expression for a division or the
// reverse, it is back in step at the end of the line.
func lex(src string, lang language) *program {
	s := &program{}
	if lang == agentText {
		for i := range len(src) {
			if src[i] == '\n' {
				s.marks = append(s.marks, mark{i + 1, len(s.marks) + 2})
			}
		}
		s.text = src
		return s
	}
	out := make([]byte, 0, len(src))
	line, i, n := 1, 0, len(src)
	newline := func() { line++; s.marks = append(s.marks, mark{len(out), line}) }
	at := func(p string) bool { return strings.HasPrefix(src[i:], p) }
	joined := -1     // position in out after a string that the next one may continue
	var braces []int // open ${ of JavaScript templates, with the depth of { inside

	// text copies a string up to its end mark.
	text := func(end string, raw, multi bool) {
		if joined >= 0 && len(s.strs) > 0 {
			out = out[:joined]
			for k := len(s.marks) - 1; k >= 0 && s.marks[k].pos > joined; k-- {
				s.marks[k].pos = joined
			}
			s.strs = s.strs[:len(s.strs)-1]
		} else {
			out = append(out, '"')
			s.strs = append(s.strs, len(out))
		}
		joined = -1
		for i < n {
			c := src[i]
			switch {
			case at(end):
				i += len(end)
				s.strs = append(s.strs, len(out))
				joined = len(out)
				out = append(out, '"')
				return
			case end == "`" && at("${"):
				i += 2
				s.strs = append(s.strs, len(out))
				out = append(out, "${"...)
				braces = append(braces, 0)
				return
			case c == '\\' && i+1 < n && src[i+1] == '\n':
				i += 2
				newline()
			case c == '\\' && i+1 < n && !raw:
				var b string
				b, i = unescape(src, i)
				out = append(out, b...)
			case c == '\\' && i+1 < n:
				out = append(out, src[i:i+2]...)
				i += 2
			case c == '\n':
				if !multi { // not closed: go on as code
					s.strs = append(s.strs, len(out))
					return
				}
				out = append(out, c)
				i++
				newline()
			default:
				out = append(out, c)
				i++
			}
		}
		s.strs = append(s.strs, len(out))
	}
	skipTo := func(end string) {
		j := strings.Index(src[i:], end)
		if j < 0 {
			j = n - i
		}
		for _, c := range []byte(src[i : i+j]) {
			if c == '\n' {
				out = append(out, '\n')
				newline()
			}
		}
		i = min(n, i+j)
	}

	for i < n {
		c := src[i]
		switch {
		case c == '\n':
			out = append(out, c)
			i++
			newline()
			continue // a string can go on in the next line
		case c == ' ' || c == '\t' || c == '\r':
			out = append(out, c)
			i++
			continue
		case c == '#' && (lang == pyCodeText || lang == shellCode && (i == 0 || strings.IndexByte(" \t\n;", src[i-1]) >= 0)) || c == '#' && i == 0:
			skipTo("\n")
			continue
		case lang == jsCode && at("//"):
			skipTo("\n")
			continue
		case lang == jsCode && at("/*"):
			skipTo("*/")
			i = min(n, i+2)
			continue
		case joined >= 0 && lang != shellCode && c == '+':
			out = append(out, c)
			i++
			continue // "a" + "b"
		case joined >= 0 && lang == pyCodeText && (c == 'f' || c == 'r' || c == 'b') && i+1 < n && (src[i+1] == '"' || src[i+1] == '\''):
			i++ // f"a" f"b"
			continue
		case lang == pyCodeText && (at(`"""`) || at("'''")):
			end := src[i : i+3]
			raw := i > 0 && (src[i-1] == 'r' || src[i-1] == 'R')
			i += 3
			text(end, raw, true)
			continue
		case c == '"' || c == '\'' || c == '`' && lang == jsCode:
			if lang == jsCode && joined >= 0 && !strings.Contains(string(out[joined+1:]), "+") {
				joined = -1 // only Python joins strings without a plus
			}
			if lang == shellCode {
				// commands hide in quotes here, so leave them as they are
				out = append(out, c)
				i++
				continue
			}
			raw := lang == pyCodeText && i > 0 && (src[i-1] == 'r' || src[i-1] == 'R')
			i++
			text(string(c), raw, c == '`')
			continue
		case lang == jsCode && c == ']' && joined >= 0 && joined == len(out)-1 && len(s.strs) >= 2:
			// Buffer["from"] is Buffer.from
			from := s.strs[len(s.strs)-2] // after the quote
			if from >= 3 && out[from-2] == '[' && word(out[from-3]) && from < joined && !slices.ContainsFunc(out[from:joined], func(b byte) bool { return !word(b) }) {
				name := string(out[from:joined])
				out = append(append(out[:from-2], '.'), name...)
				s.strs = s.strs[:len(s.strs)-2]
				for k := len(s.marks) - 1; k >= 0 && s.marks[k].pos > len(out); k-- {
					s.marks[k].pos = len(out)
				}
				joined = -1
				i++
				continue
			}
		case lang == jsCode && c == '/' && regexCanStart(out):
			j, class := i+1, false
			for j < n && src[j] != '\n' && (src[j] != '/' || class) {
				switch src[j] {
				case '\\':
					j++
				case '[':
					class = true
				case ']':
					class = false
				}
				j++
			}
			if j < n && src[j] == '/' {
				s.strs = append(s.strs, len(out))
				out = append(out, src[i:j+1]...)
				s.strs = append(s.strs, len(out))
				i = j + 1
				joined = -1
				continue
			}
		case len(braces) > 0 && c == '{':
			braces[len(braces)-1]++
		case len(braces) > 0 && c == '}':
			if braces[len(braces)-1]--; braces[len(braces)-1] < 0 {
				braces = braces[:len(braces)-1]
				out = append(out, c)
				i++
				joined = -1
				text("`", false, true)
				continue
			}
		case lang == shellCode && c == '\\' && i+1 < n && src[i+1] == '\n':
			i += 2
			newline()
			continue
		}
		joined = -1
		out = append(out, c)
		i++
	}
	s.text = string(out)
	return s
}

func word(b byte) bool {
	return b == '_' || b == '$' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// regexCanStart tells a regular expression from a division by what is before.
func regexCanStart(out []byte) bool {
	i := len(out) - 1
	for i >= 0 && (out[i] == ' ' || out[i] == '\t' || out[i] == '\n' || out[i] == '\r') {
		i--
	}
	if i < 0 || strings.IndexByte("(,=:[!&|?{};+-*%~^<>", out[i]) >= 0 {
		return true
	}
	j := i
	for j >= 0 && out[j] >= 'a' && out[j] <= 'z' {
		j--
	}
	switch string(out[j+1 : i+1]) {
	case "return", "typeof", "case", "in", "of", "do", "else", "void", "delete", "throw", "await", "yield":
		return true
	}
	return false
}

func unescape(src string, i int) (string, int) {
	c := src[i+1]
	hex := func(from, digits int) (string, int) {
		if from+digits <= len(src) {
			if v, err := strconv.ParseUint(src[from:from+digits], 16, 32); err == nil && unicode.IsPrint(rune(v)) {
				return string(rune(v)), from + digits
			} else if err == nil {
				return " ", from + digits
			}
		}
		return src[i : i+2], i + 2
	}
	switch c {
	case 'x':
		return hex(i+2, 2)
	case 'u':
		if i+2 < len(src) && src[i+2] == '{' {
			if j := strings.IndexByte(src[i:min(len(src), i+12)], '}'); j > 3 {
				b, _ := hex(i+3, j-3)
				return b, i + j + 1
			}
		}
		return hex(i+2, 4)
	case 'n', 'r', 't', 'b', 'f', 'v', '0':
		return " ", i + 2
	}
	return string(c), i + 2
}
