package parse

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"mvdan.cc/sh/v3/syntax"
)

func TestSpanOf_ConvertsParserPositions(t *testing.T) {
	file := mustParseFile(t, `echo hi`)
	span := spanOf(file.Pos(), file.End())

	require.Equal(t, 1, span.StartLine)
	require.Equal(t, 1, span.StartCol)
	require.GreaterOrEqual(t, span.EndCol, span.StartCol)
}

func TestDiagnosticHelpers_ReportRecoveredNodes(t *testing.T) {
	parser := syntax.NewParser(
		syntax.KeepComments(true),
		syntax.RecoverErrors(8),
		syntax.Variant(syntax.LangBash),
	)
	file, err := parser.Parse(strings.NewReader(`echo $(`), "")
	require.NoError(t, err)

	require.True(t, hasRecoveredNodes(file))
	require.NotEmpty(t, diagnosticsFromRecovered(file))
	require.NotEmpty(t, uncertaintiesFromRecovered(file))
}
