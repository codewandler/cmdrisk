package risk

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/stretchr/testify/require"
)

func TestConfidence(t *testing.T) {
	require.Equal(t, "low", confidence(model.RiskInput{}, []model.DimensionResult{{Name: model.DimensionUncertainty, Severity: 3}}))
	require.Equal(t, "moderate", confidence(model.RiskInput{}, []model.DimensionResult{{Name: model.DimensionUncertainty, Severity: 2}}))
	require.Equal(t, "moderate", confidence(model.RiskInput{PreservedConstraints: []model.PreservedConstraint{model.ConstraintRemoteCodeExecution}}, []model.DimensionResult{{Name: model.DimensionUncertainty, Severity: 1}}))
	require.Equal(t, "high", confidence(model.RiskInput{}, []model.DimensionResult{{Name: model.DimensionUncertainty, Severity: 0}}))
}
