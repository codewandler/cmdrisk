package classification

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEvaluate_NoSilentEmptyState(t *testing.T) {
	got := Evaluate(Input{ParseOK: true, PrimaryExecutable: "foo"})
	require.Equal(t, OutcomeRejected, got.Outcome)
	require.Equal(t, "unsupported_executable", got.Reason)
}

func TestEvaluate_PartialUnderstandingRejects(t *testing.T) {
	got := Evaluate(Input{ParseOK: true, PrimaryExecutable: "ssh", Operations: 1, Targets: 0})
	require.Equal(t, OutcomeRejected, got.Outcome)
	require.Equal(t, "target_resolution_failed", got.Reason)
}

func TestEvaluate_KnownUnsupportedSubcommandRejects(t *testing.T) {
	got := Evaluate(Input{ParseOK: true, PrimaryExecutable: "git", Subcommand: "status", KnownUnsupported: true})
	require.Equal(t, OutcomeRejected, got.Outcome)
	require.Equal(t, "unsupported_subcommand", got.Reason)
}

func TestEvaluate_KnownBenignWithObservedEffectsIsApproved(t *testing.T) {
	got := Evaluate(Input{ParseOK: true, PrimaryExecutable: "echo", KnownBenign: true, Operations: 1})
	require.Equal(t, OutcomeApproved, got.Outcome)
	require.Equal(t, "recognized_effectful_command", got.Reason)
}
