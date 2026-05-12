package parse

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExtractSubstitutions_BindsNestedSubstitutionsToOwningUnit(t *testing.T) {
	file := mustParseFile(t, `echo $(printf '%s' "$HOME") <(sort a)`)

	units, _, bindings := extractUnits(file)
	substitutions, uncertainties := extractSubstitutions(file, bindings)

	echoUnit := findUnitByExecutable(t, units, "echo")

	cmdSubst := findSubstitution(t, substitutions, SubstitutionKindCommand)
	require.Equal(t, echoUnit.ID, cmdSubst.UnitID)

	varSubst := findSubstitution(t, substitutions, SubstitutionKindVariable)
	require.Equal(t, echoUnit.ID, varSubst.UnitID)

	procSubst := findSubstitution(t, substitutions, SubstitutionKindProcess)
	require.Equal(t, echoUnit.ID, procSubst.UnitID)

	require.Contains(t, uncertaintyCodes(uncertainties), UncertaintyCommandSubstitution)
	require.Contains(t, uncertaintyCodes(uncertainties), UncertaintyUnresolvedVariable)
	require.Contains(t, uncertaintyCodes(uncertainties), UncertaintyProcessSubstitution)
}
