package allowance

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/stretchr/testify/require"
)

func TestEvidenceForMatch(t *testing.T) {
	facts := EvidenceForMatch(model.AllowanceMatch{
		RuleID:     "workspace-read",
		Candidate:  model.AllowanceCandidate{Value: "/work/project/file.txt"},
		Adjustment: model.AllowanceAdjustment{Reason: "workspace reads approved"},
	})
	require.Len(t, facts, 2)
	require.Equal(t, "allowance_match", facts[0].Kind)
	require.Equal(t, "workspace-read", facts[1].Subject)
}
