package format

import (
	"bytes"
	"math"
	"slices"
	"strings"

	"github.com/yuin/goldmark/v2/ast"
	"github.com/yuin/goldmark/v2/extension"
	"github.com/yuin/goldmark/v2/parser"
	"github.com/yuin/goldmark/v2/text"
	"github.com/yuin/goldmark/v2/util"
)

const (
	// maxMarkdownTableCells is the most table cells that a document may
	// contain before it is parsed without table support. The table parser
	// pads every row to the column count of its header, so its work and
	// memory grow with rows times columns: a 1 MiB body with one wide header
	// can create tens of millions of cells.
	maxMarkdownTableCells = 500_000
	// maxMarkdownDefinitionLines is the fewest paragraph lines that are
	// searched for link reference definitions at one time. For each
	// definition, goldmark moves all remaining lines of the paragraph, so the
	// work grows with the square of this number.
	maxMarkdownDefinitionLines = 512
	// maxMarkdownLabelBytes is the longest link label that goldmark accepts.
	maxMarkdownLabelBytes = 999
)

var tooLongMarkdownLabel = strings.Repeat("x", maxMarkdownLabelBytes+1)

// newMarkdownParser returns a parser for src with the CommonMark, strikethrough,
// and table syntax of goldmark. Its result is the same as that of the default
// parsers, but its work does not grow with the square of the length of a
// paragraph. definitionLines is maxMarkdownDefinitionLines, except in tests.
func newMarkdownParser(src []byte, definitionLines int) parser.Parser {
	extensions := []parser.Extension{extension.NewStrikethroughParser()}
	if markdownTableCells(src) <= maxMarkdownTableCells {
		extensions = append(extensions, extension.NewTableParser())
	}
	// goldmark cannot replace one default parser, so this lists all of them,
	// with the order and the priorities of goldmark.
	return parser.New(
		parser.WithDefaultParsers(false),
		parser.WithBlockParsers(
			util.Prioritized(parser.NewSetextHeadingParser(), 100),
			util.Prioritized(parser.NewThematicBreakParser(), 200),
			util.Prioritized(parser.NewListParser(), 300),
			util.Prioritized(parser.NewListItemParser(), 400),
			util.Prioritized(parser.NewCodeBlockParser(), 500),
			util.Prioritized(parser.NewATXHeadingParser(), 600),
			util.Prioritized(parser.NewFencedCodeBlockParser(), 700),
			util.Prioritized(parser.NewBlockquoteParser(), 800),
			util.Prioritized(parser.NewHTMLBlockParser(), 900),
			util.Prioritized(parser.NewParagraphParser(), 1000),
		),
		parser.WithInlineParsers(
			util.Prioritized(parser.NewCodeSpanParser(), 100),
			util.Prioritized[parser.InlineParser](markdownLinkParser{parser.NewLinkParser()}, 200),
			util.Prioritized(parser.NewAutoLinkParser(), 300),
			util.Prioritized(parser.NewRawHTMLParser(), 400),
			util.Prioritized(parser.NewEmphasisParser(), 500),
		),
		parser.WithParagraphTransformers(
			util.Prioritized[parser.ParagraphTransformer](markdownDefinitionTransformer{definitionLines}, 100),
		),
		parser.WithExtensions(extensions...),
	)
}

// markdownLinkParser is the link parser of goldmark with a faster way to read
// link labels.
type markdownLinkParser struct {
	parser.InlineParser
}

func (p markdownLinkParser) Parse(parent ast.Node, block text.Reader, pc parser.Context) ast.Node {
	return p.InlineParser.Parse(parent, markdownLabelReader{block}, pc)
}

// CloseBlock implements parser.CloseBlocker.
func (p markdownLinkParser) CloseBlock(parent ast.Node, block text.Reader, pc parser.Context) {
	p.InlineParser.(parser.CloseBlocker).CloseBlock(parent, block, pc)
}

// markdownLabelReader is a reader of the lines of a block. The link parser calls
// ValueBetween for the label of each closing bracket, and the method of goldmark
// reads all lines of the block. This one reads only the lines of the label.
type markdownLabelReader struct {
	text.Reader
}

// ValueBetween returns the text between two offsets that are not after the
// current line. The link parser rejects a label that is too long, so for a long
// text this returns only a value that is also too long.
func (r markdownLabelReader) ValueBetween(start, stop int) text.MultiLineValue {
	current, position := r.Position()
	defer r.SetPosition(current, position)

	first := current
	for size := 0; ; first-- {
		line := r.line(first)
		size += max(0, min(line.Stop, stop)-max(line.Start, start))
		if size > maxMarkdownLabelBytes {
			return text.NewMultiLineValueFromString(tooLongMarkdownLabel, r.Decoder())
		}
		if first == 0 || line.Start <= start {
			break
		}
	}

	var value text.ValueBuilder
	value.Decoder(r.Decoder())
	for i := first; i <= current; i++ {
		line := r.line(i)
		if line.Stop <= start || line.Start >= stop {
			continue
		}
		if line.Start < start {
			line.Start = start
			line.Padding = 0
		}
		line.Stop = min(line.Stop, stop)
		value.AddSegment(line)
	}
	return value.BuildMultiLine()
}

// line returns line i of the block. It is empty when i is after the last line.
func (r markdownLabelReader) line(i int) text.Segment {
	r.SetPosition(i, text.NewSegment(-1, -1)) // the start of the line
	content, segment := r.PeekLine()
	if content == nil {
		return text.NewSegment(math.MaxInt, math.MaxInt)
	}
	return segment
}

// markdownDefinitionTransformer extracts the link reference definitions at the
// start of a paragraph. It gives a long paragraph to the transformer of goldmark
// in parts, so the work grows only with the length of the paragraph.
type markdownDefinitionTransformer struct {
	partLines int // the fewest lines of a part
}

func (t markdownDefinitionTransformer) Transform(node *ast.Paragraph, reader text.Reader, pc parser.Context) {
	lines := node.Source()
	parent := node.Parent()
	end := t.partLines
	for end < len(lines) && mayStartMarkdownDefinition(lines, reader) {
		// The last definition of a part can continue after the part. All
		// others are complete, because a definition follows them.
		last := lastMarkdownDefinition(lines[:end], reader)
		if last <= 0 {
			end += t.partLines + end/16
			continue
		}
		part := ast.NewParagraph()
		// goldmark changes the slice in place.
		part.SetSource(slices.Clone(lines[:last]))
		parent.InsertBefore(node, part)
		parser.LinkReferenceParagraphTransformer.Transform(part, reader, pc)
		lines = lines[last:]
		end = t.partLines
	}
	node.SetSource(lines)
	parser.LinkReferenceParagraphTransformer.Transform(node, reader, pc)
}

// mayStartMarkdownDefinition reports whether goldmark would look for a definition
// at the start of lines. It skips the same space as goldmark.
func mayStartMarkdownDefinition(lines []text.Segment, reader text.Reader) bool {
	block := text.NewBlockReader(reader.Source(), lines, reader.Decoder())
	block.SkipSpaces()
	return block.Peek() == '['
}

// lastMarkdownDefinition returns the index of the line that starts the last link
// reference definition at the start of lines, or -1 when there is none.
func lastMarkdownDefinition(lines []text.Segment, reader text.Reader) int {
	document := ast.NewDocument()
	paragraph := ast.NewParagraph()
	paragraph.SetSource(slices.Clone(lines))
	document.AppendChild(paragraph)
	parser.LinkReferenceParagraphTransformer.Transform(paragraph, reader, parser.NewContext())
	last := document.LastChild()
	if last == paragraph {
		last = paragraph.PreviousSibling()
	}
	if last == nil {
		return -1
	}
	return slices.IndexFunc(lines, func(line text.Segment) bool { return line.Start == last.Pos() })
}

// markdownTableCells estimates the number of cells that the table parser
// creates for src. The estimate is never lower than the real count; it can
// be higher, which only makes table support more likely to be turned off.
//
// A table can start at any delimiter row, such as "|---|:-:|", inside a run
// of non-blank lines, also after a blockquote or list marker, and it can
// continue until a blank line. Each line of the run therefore counts as many
// cells as the widest delimiter row seen so far in the run. As in goldmark,
// only spaces and tabs make a line blank.
func markdownTableCells(src []byte) int {
	cells := 0
	columns := 0 // widest delimiter row in the current run of lines
	for line := range bytes.SplitSeq(src, []byte("\n")) {
		if len(bytes.Trim(line, " \t\r")) == 0 {
			columns = 0
			continue
		}
		if n := markdownDelimiterColumns(line); n > columns {
			// The header line before the delimiter also gets n cells.
			cells += n
			columns = n
		}
		cells += columns
		if cells > maxMarkdownTableCells {
			return cells
		}
	}
	return cells
}

// markdownDelimiterColumns returns an upper bound for the number of columns
// of line as a table delimiter row, or 0 if line cannot be one. Leading
// blockquote and list markers are skipped.
func markdownDelimiterColumns(line []byte) int {
	line = bytes.TrimLeft(line, " \t>")
	// An ordered list marker, such as "1." or "2)".
	if digits := len(line) - len(bytes.TrimLeft(line, "0123456789")); digits > 0 && digits < len(line) && (line[digits] == '.' || line[digits] == ')') {
		line = line[digits+1:]
	}
	if bytes.IndexByte(line, '-') < 0 {
		return 0
	}
	for _, c := range line {
		if !strings.ContainsRune("|-:+* \t>\r", rune(c)) {
			return 0
		}
	}
	return bytes.Count(line, []byte("|")) + 1
}
