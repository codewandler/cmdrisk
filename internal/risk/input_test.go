package risk

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/stretchr/testify/require"
)

func TestInputCopiesSlices(t *testing.T) {
	ctx := model.AnalysisContext{IsPrivileged: true}
	candidates := []model.AllowanceCandidate{{Value: "/tmp/x"}}
	matches := []model.AllowanceMatch{{RuleID: "tmp-delete"}}
	constraints := []model.PreservedConstraint{model.ConstraintParserUncertainty}
	facts := []model.Fact{{Kind: "x", Subject: "y"}}

	input := Input(ctx, candidates, matches, constraints, facts)

	candidates[0].Value = "/tmp/changed"
	matches[0].RuleID = "changed"
	constraints[0] = model.ConstraintRemoteCodeExecution
	facts[0].Subject = "changed"

	require.Equal(t, "/tmp/x", input.Candidates[0].Value)
	require.Equal(t, "tmp-delete", input.AllowanceMatches[0].RuleID)
	require.Equal(t, model.ConstraintParserUncertainty, input.PreservedConstraints[0])
	require.Equal(t, "y", input.Facts[0].Subject)
}
