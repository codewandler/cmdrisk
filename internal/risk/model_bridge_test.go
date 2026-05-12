package risk

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/stretchr/testify/require"
)

func TestModelRiskTypes(t *testing.T) {
	input := model.RiskInput{
		Context:              model.AnalysisContext{IsPrivileged: true},
		Candidates:           []model.AllowanceCandidate{{Value: "/tmp/x"}},
		AllowanceMatches:     []model.AllowanceMatch{{RuleID: "tmp-delete"}},
		PreservedConstraints: []model.PreservedConstraint{model.ConstraintRemoteCodeExecution},
		Facts:                []model.Fact{{Kind: "x", Subject: "y"}},
		Behaviors:            []model.Behavior{model.BehaviorFilesystemDelete},
		Targets:              []model.Target{{Category: "path", Value: "/tmp/x"}},
	}

	require.True(t, input.Context.IsPrivileged)
	require.Equal(t, model.DimensionDestructiveness, model.DimensionName("destructiveness"))
}
