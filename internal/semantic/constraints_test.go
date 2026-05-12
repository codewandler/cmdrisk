package semantic

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/codewandler/cmdrisk/internal/parse"
	"github.com/stretchr/testify/require"
)

func TestConstraints(t *testing.T) {
	constraints := Constraints(
		parse.Result{Uncertainties: []parse.Uncertainty{{Code: parse.UncertaintyCommandSubstitution}}},
		[]model.Operation{{Kind: "remote_execution"}, {Kind: "dynamic_execution"}},
		[]model.Target{{Category: "device", Value: "/dev/sda"}},
	)

	require.Contains(t, constraints, model.ConstraintParserUncertainty)
	require.Contains(t, constraints, model.ConstraintRemoteCodeExecution)
	require.Contains(t, constraints, model.ConstraintDynamicExecution)
	require.Contains(t, constraints, model.ConstraintRawDeviceDestruction)
}
