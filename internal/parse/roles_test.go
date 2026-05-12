package parse

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExtractTokenRoles_BindsQuotedAndVariableTokensToOwningUnit(t *testing.T) {
	file := mustParseFile(t, `FOO="$HOME" echo "$HOME" > /tmp/out`)

	units, _, bindings := extractUnits(file)
	tokens, assignments := extractTokenRoles(file, bindings)

	echoUnit := findUnitByExecutable(t, units, "echo")

	assignmentName := findTokenByRoleAndValue(t, tokens, TokenRoleAssignmentName, "FOO")
	require.Equal(t, echoUnit.ID, assignmentName.UnitID)

	assignmentValue := findTokenByRole(t, tokens, TokenRoleAssignmentValue)
	require.Equal(t, echoUnit.ID, assignmentValue.UnitID)
	require.True(t, assignmentValue.Quoted)
	require.False(t, assignmentValue.Certain)

	quoted := findTokenByRoleAndValue(t, tokens, TokenRoleQuotedLiteral, `"$HOME"`)
	require.Equal(t, echoUnit.ID, quoted.UnitID)

	redirect := findTokenByRoleAndValue(t, tokens, TokenRoleRedirectTarget, "/tmp/out")
	require.Equal(t, echoUnit.ID, redirect.UnitID)

	varRef := findTokenByRoleAndValue(t, tokens, TokenRoleVariableRef, "$HOME")
	require.Equal(t, echoUnit.ID, varRef.UnitID)
	require.False(t, varRef.Certain)

	require.Len(t, assignments, 1)
	require.Equal(t, echoUnit.ID, assignments[0].UnitID)
	require.Equal(t, "FOO", assignments[0].Name)
}

func TestExtractTokenRoles_BindsFunctionNameToFunctionUnit(t *testing.T) {
	file := mustParseFile(t, `f(){ echo hi; }; f`)

	units, _, bindings := extractUnits(file)
	tokens, _ := extractTokenRoles(file, bindings)

	functionUnit := findUnitByKind(t, units, UnitKindFunctionDefinition)
	functionName := findTokenByRoleAndValue(t, tokens, TokenRoleFunctionName, "f")
	require.Equal(t, functionUnit.ID, functionName.UnitID)
}

func TestExtractTokenRoles_CoversStructuralRoleSurface(t *testing.T) {
	file := mustParseFile(t, `(echo hi) && bash -lc 'echo x' >out <<EOF
body
EOF`)
	_, _, bindings := extractUnits(file)
	tokens, _ := extractTokenRoles(file, bindings)

	require.NotNil(t, findTokenByRole(t, tokens, TokenRoleChainOperator))
	require.NotNil(t, findTokenByRole(t, tokens, TokenRoleRedirectOperator))
	require.NotNil(t, findTokenByRole(t, tokens, TokenRoleRedirectTarget))
	require.NotNil(t, findTokenByRole(t, tokens, TokenRoleHeredocDelimiter))
	require.NotNil(t, findTokenByRole(t, tokens, TokenRoleHeredocBody))
	require.NotNil(t, findTokenByRole(t, tokens, TokenRolePipelineSegment))
	require.NotNil(t, findTokenByRole(t, tokens, TokenRoleCompoundBoundary))
	require.NotNil(t, findTokenByRole(t, tokens, TokenRoleSubshellBody))

	file2 := mustParseFile(t, `echo $(whoami) <(sort a)`)
	_, _, bindings2 := extractUnits(file2)
	tokens2, _ := extractTokenRoles(file2, bindings2)
	require.NotNil(t, findTokenByRole(t, tokens2, TokenRoleCommandSubstitutionBody))
	require.NotNil(t, findTokenByRole(t, tokens2, TokenRoleProcessSubstitutionBody))
}
