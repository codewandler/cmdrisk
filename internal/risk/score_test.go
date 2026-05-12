package risk

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/stretchr/testify/require"
)

func boolPtr(v bool) *bool { return &v }

func TestScoreDimensions_StableOrderAndZeroes(t *testing.T) {
	results := scoreDimensions(model.RiskInput{})
	require.Len(t, results, 9)
	require.Equal(t, model.DimensionDestructiveness, results[0].Name)
	require.Equal(t, model.DimensionUncertainty, results[8].Name)
	for _, result := range results {
		require.GreaterOrEqual(t, result.Severity, 0)
		require.LessOrEqual(t, result.Severity, 4)
	}
}

func TestScoreDimensions_RepresentativeSignals(t *testing.T) {
	input := model.RiskInput{
		Context:    model.AnalysisContext{IsPrivileged: true, Sandboxed: false},
		Targets:    []model.Target{{Category: "device", Value: "/dev/sda", Locality: "absolute"}, {Category: "path", Value: "~/.bashrc", Locality: "absolute"}},
		Candidates: []model.AllowanceCandidate{{Value: "$(whoami)", Certain: false}},
		Behaviors:  []model.Behavior{model.BehaviorRawDeviceWrite, model.BehaviorPersistenceModify, model.BehaviorNetworkFetch},
		PreservedConstraints: []model.PreservedConstraint{
			model.ConstraintRawDeviceDestruction,
			model.ConstraintPersistenceModification,
			model.ConstraintParserUncertainty,
		},
	}

	results := scoreDimensions(input)
	require.Equal(t, 4, severityOf(results, model.DimensionDestructiveness))
	require.Equal(t, 4, severityOf(results, model.DimensionReversibility))
	require.Equal(t, 4, severityOf(results, model.DimensionPersistence))
	require.Equal(t, 3, severityOf(results, model.DimensionUncertainty))
}

func TestScoreDataSensitivity_UsesObservationSignals(t *testing.T) {
	tests := []struct {
		name   string
		target model.Target
		want   int
	}{
		{
			name: "empty ordinary file",
			target: model.Target{Category: "path", Value: ".env", Observation: &model.TargetObservation{
				IsEmpty: boolPtr(true),
			}},
			want: 1,
		},
		{
			name: "secret observation",
			target: model.Target{Category: "path", Value: ".env", Locality: "workspace", Observation: &model.TargetObservation{
				ContainsSecrets: boolPtr(true),
				Sensitivity:     "secret",
			}},
			want: 4,
		},
		{
			name: "empty does not suppress structural sensitivity",
			target: model.Target{Category: "path", Value: "/etc/ssh/sshd_config", Locality: "sensitive", Observation: &model.TargetObservation{
				IsEmpty: boolPtr(true),
			}},
			want: 3,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := scoreDataSensitivity(model.RiskInput{Targets: []model.Target{tt.target}})
			require.Equal(t, tt.want, result.Severity)
		})
	}
}
