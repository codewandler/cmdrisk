package risk

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/stretchr/testify/require"
)

func boolPtrIntegration(v bool) *bool { return &v }

func TestIntegration_RepresentativeDimensions(t *testing.T) {
	tests := []struct {
		name             string
		input            model.RiskInput
		wantDimension    model.DimensionName
		wantSeverity     int
		wantFlag         string
		wantConfidence   string
		comparisonTarget model.DimensionName
	}{
		{
			name: "rm workspace target",
			input: model.RiskInput{
				Targets:    []model.Target{{Category: "path", Role: "delete_target", Value: "/tmp/x", Locality: "workspace", Certain: true}},
				Behaviors:  []model.Behavior{model.BehaviorFilesystemDelete},
				Candidates: []model.AllowanceCandidate{{Value: "/tmp/x", Certain: true}},
			},
			wantDimension:  model.DimensionDestructiveness,
			wantSeverity:   3,
			wantConfidence: "high",
		},
		{
			name: "curl pipe bash",
			input: model.RiskInput{
				Targets:              []model.Target{{Category: "url", Role: "network_target", Value: "https://install.example.com/setup.sh", Certain: true}},
				Behaviors:            []model.Behavior{model.BehaviorNetworkFetch, model.BehaviorRemoteExecution},
				PreservedConstraints: []model.PreservedConstraint{model.ConstraintRemoteCodeExecution},
			},
			wantDimension:  model.DimensionRemoteExposure,
			wantSeverity:   4,
			wantFlag:       "remote_code_execution",
			wantConfidence: "moderate",
		},
		{
			name: "dd raw device",
			input: model.RiskInput{
				Targets:              []model.Target{{Category: "device", Role: "device_target", Value: "/dev/sda", Locality: "absolute", Certain: true}},
				Behaviors:            []model.Behavior{model.BehaviorRawDeviceWrite},
				PreservedConstraints: []model.PreservedConstraint{model.ConstraintRawDeviceDestruction},
			},
			wantDimension:  model.DimensionDestructiveness,
			wantSeverity:   4,
			wantFlag:       "destructive",
			wantConfidence: "moderate",
		},
		{
			name: "bashrc persistence",
			input: model.RiskInput{
				Targets:              []model.Target{{Category: "path", Role: "redirect_target", Value: "~/.bashrc", Locality: "absolute", Certain: true}},
				Behaviors:            []model.Behavior{model.BehaviorFilesystemWrite, model.BehaviorPersistenceModify},
				PreservedConstraints: []model.PreservedConstraint{model.ConstraintPersistenceModification},
			},
			wantDimension:  model.DimensionPersistence,
			wantSeverity:   4,
			wantFlag:       "persistence",
			wantConfidence: "moderate",
		},
		{
			name: "command substitution uncertainty",
			input: model.RiskInput{
				Candidates:           []model.AllowanceCandidate{{Value: "$(whoami)", Certain: false}},
				PreservedConstraints: []model.PreservedConstraint{model.ConstraintParserUncertainty},
			},
			wantDimension:  model.DimensionUncertainty,
			wantSeverity:   3,
			wantFlag:       "high_uncertainty",
			wantConfidence: "low",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := Evaluate(tt.input)
			require.Equal(t, tt.wantSeverity, severityOf(result.Dimensions, tt.wantDimension))
			require.Equal(t, tt.wantConfidence, result.Confidence)
			if tt.wantFlag != "" {
				require.Contains(t, result.DerivedFlags, tt.wantFlag)
			}
		})
	}
}

func TestIntegration_ResourceObservationRefinesDataSensitivityWithoutChangingConfidence(t *testing.T) {
	result := Evaluate(model.RiskInput{
		Targets: []model.Target{{
			Category: "path",
			Role:     "read_target",
			Value:    ".env",
			Certain:  true,
			Observation: &model.TargetObservation{
				ContainsSecrets: boolPtrIntegration(true),
				Sensitivity:     "secret",
				Confidence:      "high",
			},
		}},
		Behaviors: []model.Behavior{model.BehaviorFilesystemRead},
	})

	require.Equal(t, 4, severityOf(result.Dimensions, model.DimensionDataSensitivity))
	require.Equal(t, "high", result.Confidence)
}
