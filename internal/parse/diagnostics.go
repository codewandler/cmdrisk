package parse

import "mvdan.cc/sh/v3/syntax"

func spanOf(pos syntax.Pos, end syntax.Pos) Span {
	return Span{
		StartOffset: int(pos.Offset()),
		EndOffset:   int(end.Offset()),
		StartLine:   int(pos.Line()),
		StartCol:    int(pos.Col()),
		EndLine:     int(end.Line()),
		EndCol:      int(end.Col()),
	}
}
