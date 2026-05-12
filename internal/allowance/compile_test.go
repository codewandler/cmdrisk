package allowance

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/stretchr/testify/require"
)

func TestCompile(t *testing.T) {
	rules, err := compile(model.AllowanceSet{Rules: []model.AllowanceRule{{
		ID:         "tmp-delete",
		Selectors:  []model.Selector{{Executable: "rm", PathPrefix: "/tmp/"}},
		Adjustment: model.AllowanceAdjustment{SeverityDelta: -1, Reason: "temporary cleanup"},
	}}})
	require.NoError(t, err)
	require.Len(t, rules, 1)
	require.Equal(t, "tmp-delete", rules[0].id)
	require.Equal(t, "temporary cleanup", rules[0].adjustment.Reason)
}

func TestSelectorSpecificity(t *testing.T) {
	require.Greater(t, selectorSpecificity(model.Selector{ExactPath: "/tmp/x"}), selectorSpecificity(model.Selector{PathPrefix: "/tmp/"}))
	require.Greater(t, selectorSpecificity(model.Selector{Executable: "rm", PathPrefix: "/tmp/", RequiresCertainty: true}), selectorSpecificity(model.Selector{Executable: "rm"}))
}
