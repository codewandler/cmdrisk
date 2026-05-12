package parse

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExtractRedirections_BindsToOwningUnit(t *testing.T) {
	file := mustParseFile(t, `cat <<EOF > /tmp/out
hello
EOF`)

	units, _, bindings := extractUnits(file)
	redirections := extractRedirections(file, bindings)

	catUnit := findUnitByExecutable(t, units, "cat")
	require.Len(t, redirections, 2)

	writeTarget := findRedirection(t, redirections, catUnit.ID, ">", "/tmp/out")
	require.True(t, writeTarget.Certain)
	require.NotZero(t, writeTarget.Span.StartLine)

	heredoc := findRedirection(t, redirections, catUnit.ID, "<<", "EOF")
	require.True(t, heredoc.Certain)
}

func TestExtractRedirections_CapturesFDAndOperator(t *testing.T) {
	file := mustParseFile(t, `echo hi 2>err.log`)
	_, _, bindings := extractUnits(file)
	redirections := extractRedirections(file, bindings)

	require.Len(t, redirections, 1)
	require.Equal(t, "2", redirections[0].FD)
	require.Equal(t, ">", redirections[0].Operator)
	require.Equal(t, "err.log", redirections[0].TargetText)
}
