package format

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ryanfowler/fetch/internal/core"

	"github.com/goccy/go-yaml/lexer"
	"github.com/goccy/go-yaml/token"
)

// FormatYAML formats the provided raw YAML data to the Printer.
func FormatYAML(buf []byte, p *core.Printer) error {
	err := formatYAML(buf, p)
	if err != nil {
		p.Discard()
	}
	return err
}

// formatYAML uses the lexer only to choose colors. The text always comes from
// buf, because the lexer does not keep every source character: a token's
// Origin has no "\xNN" or "\uNNNN" escapes, and can differ in whitespace.
func formatYAML(buf []byte, p *core.Printer) error {
	// A terminal does not need the CR of a CRLF line ending, and the printer
	// would show it as "\x0d".
	src := strings.ReplaceAll(string(buf), "\r\n", "\n")
	tokens := lexer.Tokenize(src)

	if inv := tokens.InvalidToken(); inv != nil {
		return fmt.Errorf("invalid yaml: %s", inv.Error)
	}

	for _, tok := range tokens {
		text := strings.TrimLeftFunc(src, unicode.IsSpace)
		p.WriteStringUntrusted(src[:len(src)-len(text)])
		n := yamlTokenLen(text, tok)
		if n < 0 {
			return errors.New("yaml token does not match its source")
		}
		writeYAMLToken(p, tok, text[:n])
		src = text[n:]
	}

	// The lexer has no token for trailing whitespace and for some other
	// text, such as a tag at the end of the input.
	p.WriteStringUntrusted(src)
	return nil
}

// yamlTokenLen returns the length of the source text of tok, which starts at
// the start of src, or -1 when src does not start with tok.
func yamlTokenLen(src string, tok *token.Token) int {
	if tok.Type == token.DoubleQuoteType {
		return yamlDoubleQuotedLen(src)
	}

	// Compare all characters except whitespace.
	n := 0
	for _, want := range tok.Origin {
		if unicode.IsSpace(want) {
			continue
		}
		rest := strings.TrimLeftFunc(src[n:], unicode.IsSpace)
		n = len(src) - len(rest)
		got, size := utf8.DecodeRuneInString(rest)
		if size == 0 || got != want {
			return -1
		}
		n += size
	}
	return n
}

// yamlDoubleQuotedLen returns the length of the double-quoted scalar at the
// start of src, or -1 when there is none.
func yamlDoubleQuotedLen(src string) int {
	if !strings.HasPrefix(src, `"`) {
		return -1
	}
	for i := 1; i < len(src); i++ {
		switch src[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return -1
}

// writeYAMLToken writes text, the source text of tok, in the color of tok.
func writeYAMLToken(p *core.Printer, tok *token.Token, text string) {
	switch tok.Type {
	case token.StringType, token.SingleQuoteType, token.DoubleQuoteType:
		if isYAMLKey(tok) {
			p.Set(core.Blue)
			p.Set(core.Bold)
			p.WriteStringUntrusted(text)
			p.Reset()
		} else {
			p.Set(core.Green)
			p.WriteStringUntrusted(text)
			p.Reset()
		}

	case token.MergeKeyType:
		p.Set(core.Blue)
		p.Set(core.Bold)
		p.WriteStringUntrusted(text)
		p.Reset()

	case token.CommentType:
		p.Set(core.Dim)
		p.WriteStringUntrusted(text)
		p.Reset()

	case token.TagType, token.AnchorType, token.AliasType, token.DirectiveType:
		p.Set(core.Cyan)
		p.WriteStringUntrusted(text)
		p.Reset()

	case token.DocumentHeaderType, token.DocumentEndType:
		p.Set(core.Dim)
		p.WriteStringUntrusted(text)
		p.Reset()

	default:
		p.WriteStringUntrusted(text)
	}
}

func isYAMLKey(tok *token.Token) bool {
	return tok.Next != nil && tok.NextType() == token.MappingValueType
}
