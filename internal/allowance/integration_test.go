package allowance

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/stretchr/testify/require"
)

func TestAllowanceEvaluation_Integration(t *testing.T) {
	tests := []struct {
		name           string
		set            model.AllowanceSet
		candidates     []model.AllowanceCandidate
		constraints    []model.PreservedConstraint
		wantMatch      string
		wantConstraint model.PreservedConstraint
	}{
		{
			name: "rm in workspace tmp allowed with exact role",
			set: model.AllowanceSet{Rules: []model.AllowanceRule{{
				ID:         "tmp-delete",
				Selectors:  []model.Selector{{Executable: "rm", TargetRole: "delete_target", PathPrefix: "/tmp/", RequiresCertainty: true}},
				Adjustment: model.AllowanceAdjustment{SeverityDelta: -1, Reason: "temporary workspace cleanup"},
			}}},
			candidates: []model.AllowanceCandidate{{Executable: "rm", TargetRole: "delete_target", Value: "/tmp/build-artifact", Certain: true}},
			wantMatch:  "tmp-delete",
		},
		{
			name: "trusted domain does not erase remote code execution",
			set: model.AllowanceSet{Rules: []model.AllowanceRule{{
				ID:         "trusted-domain",
				Selectors:  []model.Selector{{Domain: "example.com"}},
				Adjustment: model.AllowanceAdjustment{SeverityDelta: -1, Reason: "trusted domain"},
			}}},
			candidates:     []model.AllowanceCandidate{{TargetCategory: "url", Value: "https://install.example.com/setup.sh", Certain: true}},
			constraints:    []model.PreservedConstraint{model.ConstraintRemoteCodeExecution},
			wantMatch:      "trusted-domain",
			wantConstraint: model.ConstraintRemoteCodeExecution,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			eval, err := Evaluate(tt.set, tt.candidates, tt.constraints)
			require.NoError(t, err)
			require.Condition(t, func() bool {
				for _, match := range eval.Matches {
					if match.RuleID == tt.wantMatch {
						return true
					}
				}
				return false
			})
			if tt.wantConstraint != "" {
				require.Contains(t, eval.PreservedConstraints, tt.wantConstraint)
			}
		})
	}
}
