package parse

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"mvdan.cc/sh/v3/syntax"
)

func TestExtractUnits_AssignsNestedContainmentAndOwnership(t *testing.T) {
	file := mustParseFile(t, `(echo hi) | cat`)

	units, edges, bindings := extractUnits(file)

	subshell := findUnitByKind(t, units, UnitKindSubshell)
	echoUnit := findUnitByExecutable(t, units, "echo")
	catUnit := findUnitByExecutable(t, units, "cat")
	pipeline := findUnitByKind(t, units, UnitKindPipeline)

	require.Equal(t, pipeline.ID, subshell.ParentID)
	require.Equal(t, subshell.ID, echoUnit.ParentID)
	require.Equal(t, pipeline.ID, catUnit.ParentID)
	require.Contains(t, edges, Edge{Kind: EdgeKindContains, FromID: pipeline.ID, ToID: subshell.ID})
	require.Contains(t, edges, Edge{Kind: EdgeKindContains, FromID: subshell.ID, ToID: echoUnit.ID})
	require.Contains(t, edges, Edge{Kind: EdgeKindDataFlow, FromID: subshell.ID, ToID: catUnit.ID, Label: "|"})

	require.Equal(t, echoUnit.ID, bindings.ownerOf(findCommandNode(t, file, "echo")))
	require.Equal(t, catUnit.ID, bindings.ownerOf(findCommandNode(t, file, "cat")))
}

func TestExtractUnits_TracksSequentialAndBackgroundStatements(t *testing.T) {
	file := mustParseFile(t, `echo a; echo b & echo c`)

	units, edges, _ := extractUnits(file)

	echoA := findNthUnitByExecutable(t, units, "echo", 1)
	echoB := findNthUnitByExecutable(t, units, "echo", 2)
	echoC := findNthUnitByExecutable(t, units, "echo", 3)

	require.Contains(t, edges, Edge{Kind: EdgeKindControlFlow, FromID: echoA.ID, ToID: echoB.ID, Label: ";"})
	require.Contains(t, edges, Edge{Kind: EdgeKindControlFlow, FromID: echoB.ID, ToID: echoC.ID, Label: "&"})
}

func TestExtractUnits_TracksAndOrControlOperators(t *testing.T) {
	file := mustParseFile(t, `echo a && echo b || echo c`)

	units, edges, _ := extractUnits(file)

	echoA := findNthUnitByExecutable(t, units, "echo", 1)
	echoB := findNthUnitByExecutable(t, units, "echo", 2)
	echoC := findNthUnitByExecutable(t, units, "echo", 3)
	andGroup := findBinaryUnitContaining(t, units, "echo a && echo b")

	require.Contains(t, edges, Edge{Kind: EdgeKindControlFlow, FromID: echoA.ID, ToID: echoB.ID, Label: "&&"})
	require.Contains(t, edges, Edge{Kind: EdgeKindControlFlow, FromID: andGroup.ID, ToID: echoC.ID, Label: "||"})
}

func mustParseFile(t *testing.T, input string) *syntax.File {
	t.Helper()

	parser := syntax.NewParser(
		syntax.KeepComments(true),
		syntax.RecoverErrors(8),
		syntax.Variant(syntax.LangBash),
	)
	file, err := parser.Parse(strings.NewReader(input), "")
	require.NoError(t, err)
	return file
}

func findNthUnitByExecutable(t *testing.T, units []Unit, executable string, occurrence int) Unit {
	t.Helper()

	count := 0
	for _, unit := range units {
		if unit.Executable != nil && unit.Executable.Text == executable {
			count++
			if count == occurrence {
				return unit
			}
		}
	}

	t.Fatalf("unit with executable %q occurrence %d not found", executable, occurrence)
	return Unit{}
}

func findCommandNode(t *testing.T, file *syntax.File, executable string) *syntax.CallExpr {
	t.Helper()

	var found *syntax.CallExpr
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		if wordText(call.Args[0]) == executable {
			found = call
			return false
		}
		return true
	})

	require.NotNil(t, found)
	return found
}

func findBinaryUnitContaining(t *testing.T, units []Unit, fragment string) Unit {
	t.Helper()

	best := Unit{}
	bestLen := -1
	for _, unit := range units {
		if unit.Kind == UnitKindBinaryCommand && strings.Contains(unit.Text, fragment) {
			if bestLen == -1 || len(unit.Text) < bestLen {
				best = unit
				bestLen = len(unit.Text)
			}
		}
	}
	if bestLen != -1 {
		return best
	}

	t.Fatalf("binary unit containing %q not found", fragment)
	return Unit{}
}
