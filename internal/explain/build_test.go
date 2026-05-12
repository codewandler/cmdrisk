package explain

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/stretchr/testify/require"
)

func TestBuild_PreservesDecisionAndEvidence(t *testing.T) {
	out := Build(Input{
		Behaviors:            []model.Behavior{"remote_execution", "network_fetch"},
		PreservedConstraints: []model.PreservedConstraint{"remote_code_execution"},
		DerivedFlags:         []string{"remote_code_execution"},
		Confidence:           "moderate",
		Decision: DecisionInput{
			Action:    "block",
			Reasons:   []string{"constraint:remote_code_execution"},
			Rationale: "blocked because the command executes remote content directly",
		},
	})

	require.Equal(t, "blocked because the command executes remote content directly", out.Summary)
	require.Equal(t, []string{"constraint:remote_code_execution"}, out.PolicyReasons)
	require.Equal(t, []string{"remote_code_execution"}, out.DerivedFlags)
	require.Equal(t, []string{"remote_code_execution"}, out.Constraints)
}

func TestBuild_PreservesTargetObservationsInEvidence(t *testing.T) {
	secret := true
	out := Build(Input{
		Targets: []model.Target{{
			Category: "path",
			Role:     "read_target",
			Value:    ".env",
			Observation: &model.TargetObservation{
				ContainsSecrets: &secret,
				Sensitivity:     "secret",
				Source:          "workspace_scan",
				Confidence:      "high",
			},
		}},
		Decision: DecisionInput{
			Action:    "require_approval",
			Rationale: "approval required because the command reads a secret-bearing target",
		},
	})

	require.Len(t, out.Targets, 1)
	require.NotNil(t, out.Targets[0].Observation)
	require.NotNil(t, out.Targets[0].Observation.ContainsSecrets)
	require.True(t, *out.Targets[0].Observation.ContainsSecrets)
}
