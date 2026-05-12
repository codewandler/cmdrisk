package resource

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/stretchr/testify/require"
)

func boolPtr(v bool) *bool { return &v }

func TestEnrich_MatchesExactPathObservation(t *testing.T) {
	targets := []model.Target{{Category: "path", Role: "read_target", Value: ".env", Certain: true}}
	observations := []model.ResourceObservation{{
		ExactPath:       ".env",
		IsEmpty:         boolPtr(true),
		ContainsSecrets: boolPtr(false),
		Sensitivity:     "sensitive",
		Source:          "workspace_scan",
		Confidence:      "high",
	}}

	enriched, facts := Enrich(targets, observations)
	require.Len(t, enriched, 1)
	require.NotNil(t, enriched[0].Observation)
	require.NotNil(t, enriched[0].Observation.IsEmpty)
	require.True(t, *enriched[0].Observation.IsEmpty)
	require.Len(t, facts, 1)
	require.Equal(t, model.Fact{Kind: "resource_observation", Subject: ".env", Detail: "matched observed resource state"}, facts[0])
}

func TestEnrich_IgnoresUnmatchedObservation(t *testing.T) {
	targets := []model.Target{{Category: "path", Role: "read_target", Value: ".env", Certain: true}}
	observations := []model.ResourceObservation{{ExactPath: "other.env", IsEmpty: boolPtr(true)}}

	enriched, facts := Enrich(targets, observations)
	require.Len(t, enriched, 1)
	require.Nil(t, enriched[0].Observation)
	require.Empty(t, facts)
}
