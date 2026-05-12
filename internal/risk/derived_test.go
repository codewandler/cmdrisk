package risk

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/stretchr/testify/require"
)

func TestDerivedFlags(t *testing.T) {
	flags := derivedFlags(
		[]model.DimensionResult{
			{Name: model.DimensionDestructiveness, Severity: 3},
			{Name: model.DimensionPersistence, Severity: 4},
			{Name: model.DimensionUncertainty, Severity: 3},
			{Name: model.DimensionDataSensitivity, Severity: 3},
			{Name: model.DimensionPrivilegeSensitivity, Severity: 3},
		},
		[]model.PreservedConstraint{model.ConstraintRemoteCodeExecution, model.ConstraintRemoteCodeExecution},
	)
	require.Equal(t, []string{"destructive", "high_uncertainty", "persistence", "privileged", "remote_code_execution", "sensitive_target"}, flags)
}
