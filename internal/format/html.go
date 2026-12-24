package format

import (
	"bytes"
	"errors"
	"io"
	"strings"

	"github.com/ryanfowler/fetch/internal/core"

	"golang.org/x/net/html"
)

// voidElements are HTML5 elements that have no closing tag.
var voidElements = map[string]bool{
	"area":   true,
	"base":   true,
	"br":     true,
	"col":    true,
	"embed":  true,
	"hr":     true,
	"img":    true,
	"input":  true,
	"link":   true,
	"meta":   true,
	"param":  true,
	"source": true,
	"track":  true,
	"wbr":    true,
}

// blockElements are elements that should start on their own line and indent children.
var blockElements = map[string]bool{
	"html":       true,
	"head":       true,
	"body":       true,
	"title":      true,
	"meta":       true,
	"link":       true,
	"base":       true,
	"div":        true,
	"p":          true,
	"h1":         true,
	"h2":         true,
	"h3":         true,
	"h4":         true,
	"h5":         true,
	"h6":         true,
	"ul":         true,
	"ol":         true,
	"li":         true,
	"table":      true,
	"thead":      true,
	"tbody":      true,
	"tfoot":      true,
	"tr":         true,
	"td":         true,
	"th":         true,
	"form":       true,
	"fieldset":   true,
	"section":    true,
	"article":    true,
	"nav":        true,
	"aside":      true,
	"header":     true,
	"footer":     true,
	"main":       true,
	"figure":     true,
	"figcaption": true,
	"blockquote": true,
	"pre":        true,
	"address":    true,
	"details":    true,
	"summary":    true,
	"dialog":     true,
	"script":     true,
	"style":      true,
	"noscript":   true,
	"template":   true,
	"canvas":     true,
	"video":      true,
	"audio":      true,
	"iframe":     true,
	"object":     true,
	"select":     true,
	"option":     true,
	"optgroup":   true,
	"datalist":   true,
	"textarea":   true,
	"dl":         true,
	"dt":         true,
	"dd":         true,
	// Void elements that should be on their own line. The void elements that
	// are in a line of text, such as img, are not here, because a line break
	// next to them is a visible space. Next to a br it is not visible.
	"hr":     true,
	"br":     true,
	"area":   true,
	"col":    true,
	"source": true,
	"track":  true,
}

// rawTextElements contain content that should not be parsed as HTML.
var rawTextElements = map[string]bool{
	"script": true,
	"style":  true,
}

// preserveWhitespaceElements should not have indentation added to their content.
var preserveWhitespaceElements = map[string]bool{
	"pre":      true,
	"textarea": true,
}

// htmlIntegrationPoints are the SVG and MathML elements that contain HTML.
var htmlIntegrationPoints = map[string]bool{
	"foreignobject": true,
	"desc":          true,
	"title":         true,
	"mi":            true,
	"mn":            true,
	"mo":            true,
	"ms":            true,
	"mtext":         true,
}

const maxHTMLEndTagSearchDepth = 32

// htmlStackEntry tracks information about an open element.
type htmlStackEntry struct {
	tagName            string
	isBlock            bool
	hasBlockChild      bool // true if a block-level child has been output
	preserveWhitespace bool // true in a <pre> or <textarea>, at any depth
	foreign            bool // true for an SVG or MathML element
}

// newHTMLStackEntry returns the entry for an element that opens in parent.
func newHTMLStackEntry(tagName string, parent htmlStackEntry) htmlStackEntry {
	return htmlStackEntry{
		tagName: tagName,
		// A line break or an indent would change preserved text.
		isBlock:            blockElements[tagName] && !parent.preserveWhitespace,
		preserveWhitespace: parent.preserveWhitespace || preserveWhitespaceElements[tagName],
		foreign: tagName == "svg" || tagName == "math" ||
			parent.foreign && !htmlIntegrationPoints[parent.tagName],
	}
}

// FormatHTML formats the provided HTML to the Printer.
func FormatHTML(buf []byte, w *core.Printer) error {
	out := w.NewBoundedWriter(io.Discard, core.MaxFormattedBodyBytes, "HTML formatted output")
	err := formatHTML(buf, out)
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

func formatHTML(buf []byte, w *core.Printer) error {
	tokenizer := html.NewTokenizer(bytes.NewReader(buf))

	var stack []htmlStackEntry

	// Whitespace between inline content is visible, as in "<a>x</a> <a>y</a>".
	// Next to a block element it is only layout. So it stays pending until the
	// next token shows whether inline content follows.
	afterInline, pendingSpace := false, false

	// lineStart is true after a line break that the formatter adds. The
	// formatter adds one only where whitespace is layout.
	lineStart := true
	endLine := func() {
		w.WriteString("\n")
		lineStart = true
	}

	// startToken writes the whitespace before a token. A block token starts on
	// a new line. Other tokens continue the line.
	startToken := func(isBlock bool) {
		if isBlock && !lineStart {
			endLine()
		}
		if lineStart {
			writeIndent(w, len(stack))
		} else if pendingSpace {
			w.WriteString(" ")
		}
		lineStart = false
		pendingSpace = false
		afterInline = !isBlock
	}
	// startBlockChild marks the current element, so that its end tag is on a
	// new line.
	startBlockChild := func() {
		if len(stack) > 0 {
			stack[len(stack)-1].hasBlockChild = true
		}
	}

	for {
		tt := tokenizer.Next()
		var parent htmlStackEntry
		if len(stack) > 0 {
			parent = stack[len(stack)-1]
		}

		switch tt {
		case html.ErrorToken:
			err := tokenizer.Err()
			if err == io.EOF {
				return nil
			}
			w.Discard()
			return err

		case html.DoctypeToken:
			startToken(!parent.preserveWhitespace)
			w.WriteString("<!")
			writeHTMLDoctype(w, tokenizer.Token())
			w.WriteString(">")
			if !parent.preserveWhitespace {
				endLine()
			}

		case html.StartTagToken:
			tagName, hasAttr := tokenizer.TagName()
			tagNameStr := string(tagName)
			tagNameLower := strings.ToLower(tagNameStr)

			element := newHTMLStackEntry(tagNameLower, parent)
			isBlock := element.isBlock
			isVoid := voidElements[tagNameLower]
			if !isVoid && len(stack) >= core.MaxFormatterNestingDepth {
				return core.LimitError{Subsystem: "HTML nesting depth", Limit: core.MaxFormatterNestingDepth}
			}

			startToken(isBlock)
			if isBlock {
				startBlockChild()
			}

			w.WriteString("<")
			writeHTMLTagName(w, tagNameStr)
			if hasAttr {
				writeHTMLAttributes(w, tokenizer)
			}
			w.WriteString(">")

			if !isVoid {
				stack = append(stack, element)
			} else if isBlock {
				endLine()
			}

		case html.EndTagToken:
			tagName, _ := tokenizer.TagName()
			tagNameStr := string(tagName)
			tagNameLower := strings.ToLower(tagNameStr)

			// Skip end tags for void elements.
			if voidElements[tagNameLower] {
				continue
			}

			// Find and pop a nearby matching tag from the stack. Bounding the
			// search prevents unmatched end tags from repeatedly scanning a deep
			// open-element stack.
			var entry htmlStackEntry
			found := false
			searchStart := len(stack) - maxHTMLEndTagSearchDepth
			if searchStart < 0 {
				searchStart = 0
			}
			for i := len(stack) - 1; i >= searchStart; i-- {
				if stack[i].tagName == tagNameLower {
					entry = stack[i]
					stack = stack[:i]
					found = true
					break
				}
			}

			if entry.isBlock {
				pendingSpace = false
			}
			startToken(entry.isBlock && entry.hasBlockChild)
			afterInline = !entry.isBlock

			w.WriteString("</")
			writeHTMLTagName(w, tagNameStr)
			w.WriteString(">")

			if found && entry.isBlock {
				endLine()
			}

		case html.SelfClosingTagToken:
			tagName, hasAttr := tokenizer.TagName()
			tagNameStr := string(tagName)
			element := newHTMLStackEntry(strings.ToLower(tagNameStr), parent)
			isBlock := element.isBlock

			startToken(isBlock)
			if isBlock {
				startBlockChild()
			}

			w.WriteString("<")
			writeHTMLTagName(w, tagNameStr)
			if hasAttr {
				writeHTMLAttributes(w, tokenizer)
			}
			if element.foreign {
				// Only SVG and MathML have self-closing tags. In HTML, the
				// slash has no meaning.
				w.WriteString("/")
			}
			w.WriteString(">")

			if isBlock {
				endLine()
			}

		case html.TextToken:
			text := htmlSourceText(tokenizer.Raw())

			// Check if we're inside a raw text or whitespace-preserving element.
			if rawTextElements[parent.tagName] || parent.preserveWhitespace {
				if parent.tagName == "style" && !parent.preserveWhitespace {
					// Format CSS content inside <style> tags.
					endLine()
					trimmedText := bytes.TrimSpace(text)
					if len(trimmedText) > 0 {
						if err := FormatCSSIndented(trimmedText, w, len(stack)); err != nil {
							if errors.Is(err, core.ErrLimitExceeded) {
								return err
							}
							// Fallback to raw output on error.
							w.Set(core.Green)
							w.WriteUntrusted(text)
							w.Reset()
							lineStart = false
						}
					}
					// Mark parent as having block content so closing tag is indented.
					stack[len(stack)-1].hasBlockChild = true
				} else {
					// Preserve content exactly (script tags, etc.).
					w.Set(core.Green)
					w.WriteUntrusted(text)
					w.Reset()
				}
			} else {
				// Text that is only whitespace is pending or skipped.
				// For text with content, normalize by trimming leading/trailing whitespace
				// but preserve space between inline elements.
				// A no-break space is not whitespace in HTML.
				trimmed := bytes.Trim(text, " \t\n\f\r")
				if len(trimmed) == 0 {
					pendingSpace = afterInline
				} else {
					atLineStart := lineStart
					startToken(false)
					// Check if original text had leading/trailing spaces that should
					// be preserved for inline element separation.
					hasLeadingSpace := len(text) > 0 && (text[0] == ' ' || text[0] == '\t' || text[0] == '\n' || text[0] == '\r')
					hasTrailingSpace := len(text) > 0 && (text[len(text)-1] == ' ' || text[len(text)-1] == '\t' || text[len(text)-1] == '\n' || text[len(text)-1] == '\r')

					if hasLeadingSpace && !atLineStart {
						w.WriteString(" ")
					}
					writeHTMLText(w, trimmed)
					if hasTrailingSpace {
						w.WriteString(" ")
					}
				}
			}

		case html.CommentToken:
			// A comment is on its own line, except where a line break would
			// change preserved text or be a space between inline content, as
			// in "a<!-- -->b".
			ownLine := !parent.preserveWhitespace && !afterInline
			startToken(ownLine)
			if ownLine {
				startBlockChild()
			}
			w.WriteString("<!--")
			writeHTMLComment(w, htmlCommentText(tokenizer))
			w.WriteString("-->")
			if ownLine {
				endLine()
			}
		}
	}
}

// htmlSourceText returns the text of a token as it is in the source, with
// "\r\n" and "\r" changed to "\n" and NUL changed to U+FFFD. Tokenizer.Text
// decodes character references, so "&lt;b&gt;" would show as the markup
// "<b>". The tokenizer does not decode the text of raw elements such as
// script, so the source is the same as Text for them.
func htmlSourceText(raw []byte) []byte {
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		switch c := raw[i]; c {
		case '\r':
			out = append(out, '\n')
			if i+1 < len(raw) && raw[i+1] == '\n' {
				i++
			}
		case 0:
			out = append(out, "\uFFFD"...)
		default:
			out = append(out, c)
		}
	}
	return out
}

// htmlCommentText returns the text of the current comment token as it is
// in the source. A bogus comment, such as "<?xml ...>", has no "<!--" and
// "-->" around it, so its text comes from the tokenizer.
func htmlCommentText(tokenizer *html.Tokenizer) string {
	raw := tokenizer.Raw()
	if inner, ok := bytes.CutPrefix(raw, []byte("<!--")); ok {
		if inner, ok = bytes.CutSuffix(inner, []byte("-->")); ok {
			return string(htmlSourceText(inner))
		}
	}
	return tokenizer.Token().Data
}

func writeHTMLTagName(p *core.Printer, s string) {
	p.Set(core.Bold)
	p.Set(core.Blue)
	p.WriteStringUntrusted(s)
	p.Reset()
}

func writeHTMLAttrName(p *core.Printer, s string) {
	p.Set(core.Cyan)
	p.WriteStringUntrusted(s)
	p.Reset()
}

func writeHTMLAttrVal(p *core.Printer, s string) {
	p.Set(core.Green)
	escapeHTMLAttrValue(p, s)
	p.Reset()
}

func writeHTMLText(p *core.Printer, t []byte) {
	p.Set(core.Green)
	p.WriteUntrusted(t)
	p.Reset()
}

func writeHTMLDoctype(p *core.Printer, t html.Token) {
	p.Set(core.Cyan)
	p.WriteString("DOCTYPE ")
	p.WriteStringUntrusted(t.Data)
	p.Reset()
}

func writeHTMLComment(p *core.Printer, s string) {
	p.Set(core.Dim)
	p.WriteStringUntrusted(s)
	p.Reset()
}

func writeHTMLAttributes(w *core.Printer, tokenizer *html.Tokenizer) {
	for {
		key, val, more := tokenizer.TagAttr()
		if len(key) == 0 && !more {
			break
		}
		if len(key) > 0 {
			w.WriteString(" ")
			writeHTMLAttrName(w, string(key))
			if len(val) > 0 {
				w.WriteString("=\"")
				writeHTMLAttrVal(w, string(val))
				w.WriteString("\"")
			}
		}
		if !more {
			break
		}
	}
}

// escapeHTMLAttrValue escapes special characters in HTML attribute values.
func escapeHTMLAttrValue(p *core.Printer, s string) {
	var last int
	for i := 0; i < len(s); i++ {
		var esc string
		switch s[i] {
		case '"':
			esc = "&quot;"
		case '&':
			esc = "&amp;"
		case '<':
			esc = "&lt;"
		case '>':
			esc = "&gt;"
		default:
			continue
		}
		p.WriteStringUntrusted(s[last:i])
		p.WriteString(esc)
		last = i + 1
	}
	p.WriteStringUntrusted(s[last:])
}
