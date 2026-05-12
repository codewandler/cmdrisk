package allowance

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/stretchr/testify/require"
)

func TestEvaluate_PreservesConstraints(t *testing.T) {
	eval, err := Evaluate(
		model.AllowanceSet{Rules: []model.AllowanceRule{{
			ID:         "trusted-install-script",
			Selectors:  []model.Selector{{Domain: "example.com"}},
			Adjustment: model.AllowanceAdjustment{SeverityDelta: -1, Reason: "trusted source"},
		}}},
		[]model.AllowanceCandidate{{TargetCategory: "url", Value: "https://install.example.com/setup.sh", Certain: true}},
		[]model.PreservedConstraint{model.ConstraintRemoteCodeExecution},
	)
	require.NoError(t, err)
	require.NotEmpty(t, eval.Matches)
	require.Contains(t, eval.PreservedConstraints, model.ConstraintRemoteCodeExecution)
}

func TestEvaluate_SortsBySpecificity(t *testing.T) {
	eval, err := Evaluate(
		model.AllowanceSet{Rules: []model.AllowanceRule{
			{ID: "broad", Selectors: []model.Selector{{PathPrefix: "/tmp/"}}, Adjustment: model.AllowanceAdjustment{Reason: "broad"}},
			{ID: "narrow", Selectors: []model.Selector{{ExactPath: "/tmp/x"}}, Adjustment: model.AllowanceAdjustment{Reason: "narrow"}},
		}},
		[]model.AllowanceCandidate{{Value: "/tmp/x", Certain: true}},
		nil,
	)
	require.NoError(t, err)
	require.Len(t, eval.Matches, 2)
	require.Equal(t, "narrow", eval.Matches[0].RuleID)
}
