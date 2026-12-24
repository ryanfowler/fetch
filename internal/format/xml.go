package format

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/ryanfowler/fetch/internal/core"
)

// FormatXML formats the provided XML to the Printer.
func FormatXML(buf []byte, w *core.Printer) error {
	out := w.NewBoundedWriter(io.Discard, core.MaxFormattedBodyBytes, "XML formatted output")
	err := formatXML(buf, out)
	if err == nil {
		err = out.Err()
	}
	if err != nil {
		w.Discard()
		return err
	}
	_, err = w.Write(out.Bytes())
	if err != nil {
		w.Discard()
	}
	return err
}

func formatXML(buf []byte, w *core.Printer) error {
	dec := xml.NewDecoder(bytes.NewReader(buf))

	// RawToken keeps namespace prefixes, which Token replaces with URLs. It
	// does not check that the tags match, so the stack does.
	type element struct {
		name     string
		hasChild bool
	}
	var stack []element
	for {
		tok, err := dec.RawToken()
		if errors.Is(err, io.EOF) {
			if len(stack) > 0 {
				return fmt.Errorf("invalid XML: element <%s> is not closed", stack[len(stack)-1].name)
			}
			return nil
		}
		if err != nil {
			w.Discard()
			return err
		}

		switch t := tok.(type) {
		case xml.StartElement:
			if len(stack) >= core.MaxFormatterNestingDepth {
				return core.LimitError{Subsystem: "XML nesting depth", Limit: core.MaxFormatterNestingDepth}
			}
			if len(stack) > 0 && !stack[len(stack)-1].hasChild {
				w.WriteString("\n")
			}
			writeIndent(w, len(stack))
			w.WriteString("<")
			name := xmlName(t.Name)
			writeXMLTagName(w, name)
			if len(t.Attr) > 0 {
				w.WriteString(" ")
				for i, attr := range t.Attr {
					if i > 0 {
						w.WriteString(" ")
					}
					writeXMLAttrName(w, xmlName(attr.Name))
					w.WriteString("=\"")
					writeXMLAttrVal(w, attr.Value)
					w.WriteString("\"")
				}
			}
			w.WriteString(">")

			if len(stack) > 0 {
				stack[len(stack)-1].hasChild = true
			}
			stack = append(stack, element{name: name})
		case xml.EndElement:
			name := xmlName(t.Name)
			if len(stack) == 0 || stack[len(stack)-1].name != name {
				return fmt.Errorf("invalid XML: unexpected closing tag </%s>", name)
			}
			last := stack[len(stack)-1]
			stack = stack[:len(stack)-1]

			if last.hasChild {
				writeIndent(w, len(stack))
			}

			w.WriteString("</")
			writeXMLTagName(w, name)
			w.WriteString(">\n")
		case xml.CharData:
			text := bytes.TrimSpace(t)
			if len(text) > 0 {
				writeXMLText(w, text)
			}
		case xml.Comment:
			writeIndent(w, len(stack))
			w.WriteString("<!--")
			writeXMLComment(w, t)
			w.WriteString("-->\n")
		case xml.ProcInst:
			writeIndent(w, len(stack))
			w.WriteString("<?")
			writeXMLTagName(w, t.Target)
			writeXMLProcInst(w, t.Inst)
			w.WriteString("?>\n")
		case xml.Directive:
			writeIndent(w, len(stack))
			w.WriteString("<!")
			writeXMLDirective(w, t)
			w.WriteString(">\n")
		}
	}
}

// xmlName returns the name as it is in the source. The decoder splits it at
// the namespace prefix.
func xmlName(name xml.Name) string {
	if name.Space == "" {
		return name.Local
	}
	return name.Space + ":" + name.Local
}

func writeXMLTagName(p *core.Printer, s string) {
	p.Set(core.Bold)
	p.Set(core.Blue)
	escapeXMLString(p, s)
	p.Reset()
}

func writeXMLAttrName(p *core.Printer, s string) {
	p.Set(core.Cyan)
	escapeXMLString(p, s)
	p.Reset()
}

func writeXMLAttrVal(p *core.Printer, s string) {
	p.Set(core.Green)
	escapeXMLString(p, s)
	p.Reset()
}

func writeXMLText(p *core.Printer, t []byte) {
	p.Set(core.Green)
	// Newlines and tabs are layout in text. Only an attribute value needs
	// them escaped, because a parser changes them to spaces there.
	text := string(t)
	for {
		i := strings.IndexAny(text, "\n\t")
		if i < 0 {
			break
		}
		escapeXMLString(p, text[:i])
		p.WriteString(text[i : i+1])
		text = text[i+1:]
	}
	escapeXMLString(p, text)
	p.Reset()
}

func writeXMLDirective(p *core.Printer, b []byte) {
	p.Set(core.Cyan)
	p.WriteUntrusted(b)
	p.Reset()
}

func writeXMLComment(p *core.Printer, b []byte) {
	p.Set(core.Dim)
	p.WriteUntrusted(b)
	p.Reset()
}

var equalChar = []byte("=")
var quoteChar = []byte("\"")

func writeXMLProcInst(p *core.Printer, inst []byte) {
	// This isn't perfect, but should work in most cases. This will break
	// when a field contains whitespace.
	for pair := range bytes.FieldsSeq(inst) {
		p.WriteString(" ")

		key, val, ok := bytes.Cut(pair, equalChar)
		p.Set(core.Cyan)
		p.WriteUntrusted(key)
		p.Reset()
		if !ok {
			continue
		}

		p.WriteString("=")
		val, ok = bytes.CutPrefix(val, quoteChar)
		if ok {
			p.Write(quoteChar)
			val, ok = bytes.CutSuffix(val, quoteChar)
			if ok {
				p.Set(core.Green)
				p.WriteUntrusted(val)
				p.Reset()
				p.Write(quoteChar)
				continue
			}
		}
		p.Set(core.Cyan)
		p.WriteUntrusted(val)
		p.Reset()
	}
}

// Mostly taken from the Go encoding/xml package in the standard library:
// https://cs.opensource.google/go/go/+/refs/tags/go1.24.0:src/encoding/xml/xml.go;l=1964-1999
func escapeXMLString(p *core.Printer, s string) {
	// Fast path: check if string needs escaping.
	needsEscape := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' || c == '\'' || c == '&' || c == '<' || c == '>' ||
			c == '\t' || c == '\n' || c == '\r' || c >= 0x80 {
			needsEscape = true
			break
		}
	}
	if !needsEscape {
		p.WriteStringUntrusted(s)
		return
	}

	var esc string
	var last int
	for i := 0; i < len(s); {
		r, width := utf8.DecodeRuneInString(s[i:])
		i += width
		switch r {
		case '"':
			esc = "&quot;"
		case '\'':
			esc = "&apos;"
		case '&':
			esc = "&amp;"
		case '<':
			esc = "&lt;"
		case '>':
			esc = "&gt;"
		case '\t':
			esc = "&#x9;"
		case '\n':
			esc = "&#xA;"
		case '\r':
			esc = "&#xD;"
		default:
			if !isInCharacterRange(r) || (r == 0xFFFD && width == 1) {
				esc = "\uFFFD"
				break
			}
			continue
		}
		p.WriteStringUntrusted(s[last : i-width])
		p.WriteString(esc)
		last = i
	}
	p.WriteStringUntrusted(s[last:])
}

// Decide whether the given rune is in the XML Character Range, per
// the Char production of https://www.xml.com/axml/testaxml.htm,
// Section 2.2 Characters.
func isInCharacterRange(r rune) (inrange bool) {
	return r == 0x09 ||
		r == 0x0A ||
		r == 0x0D ||
		r >= 0x20 && r <= 0xD7FF ||
		r >= 0xE000 && r <= 0xFFFD ||
		r >= 0x10000 && r <= 0x10FFFF
}
