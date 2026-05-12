package risk

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/stretchr/testify/require"
)

func TestEvaluate(t *testing.T) {
	result := Evaluate(model.RiskInput{
		Behaviors:            []model.Behavior{model.BehaviorFilesystemDelete},
		PreservedConstraints: []model.PreservedConstraint{model.ConstraintParserUncertainty},
	})

	require.Len(t, result.Dimensions, 9)
	require.Equal(t, "low", result.Confidence)
	require.Contains(t, result.DerivedFlags, "high_uncertainty")
}

func TestEvaluate_AllDimensionsAlwaysReturnedInStableOrder(t *testing.T) {
	result := Evaluate(model.RiskInput{
		Behaviors: []model.Behavior{model.BehaviorFilesystemDelete},
		Targets: []model.Target{
			{Category: "path", Role: "delete_target", Value: "/tmp/x", Locality: "workspace", Certain: true},
		},
	})

	require.Equal(t, []model.DimensionName{
		model.DimensionDestructiveness,
		model.DimensionScope,
		model.DimensionReversibility,
		model.DimensionPrivilegeSensitivity,
		model.DimensionRemoteExposure,
		model.DimensionDataSensitivity,
		model.DimensionPersistence,
		model.DimensionOperationalRisk,
		model.DimensionUncertainty,
	}, []model.DimensionName{
		result.Dimensions[0].Name,
		result.Dimensions[1].Name,
		result.Dimensions[2].Name,
		result.Dimensions[3].Name,
		result.Dimensions[4].Name,
		result.Dimensions[5].Name,
		result.Dimensions[6].Name,
		result.Dimensions[7].Name,
		result.Dimensions[8].Name,
	})
}
