package cmdrisk

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/stretchr/testify/require"
)

func boolPtr(v bool) *bool { return &v }

func TestToModelAllowanceSet(t *testing.T) {
	set := toModelAllowanceSet(AllowanceSet{Rules: []AllowanceRule{{
		ID:         "tmp-delete",
		Selectors:  []Selector{{Executable: "rm", PathPrefix: "/tmp/", RequiresCertainty: true}},
		Adjustment: Adjustment{SeverityDelta: -1, TrustBoost: 2, Reason: "temporary cleanup"},
		PolicyOnly: true,
	}}})

	require.Len(t, set.Rules, 1)
	require.Equal(t, "tmp-delete", set.Rules[0].ID)
	require.Equal(t, "rm", set.Rules[0].Selectors[0].Executable)
	require.Equal(t, "/tmp/", set.Rules[0].Selectors[0].PathPrefix)
	require.True(t, set.Rules[0].Selectors[0].RequiresCertainty)
	require.Equal(t, "temporary cleanup", set.Rules[0].Adjustment.Reason)
	require.True(t, set.Rules[0].PolicyOnly)
}

func TestToAnalysisContext(t *testing.T) {
	ctx := toAnalysisContext(Context{
		Environment:  EnvironmentProduction,
		IsPrivileged: true,
		Sandboxed:    true,
		Disposable:   true,
		Interactive:  true,
		Asset: AssetContext{
			SensitivePathPrefixes: []string{"/etc"},
			SecretPathPrefixes:    []string{"/secrets"},
			WorkspacePathPrefixes: []string{"/work"},
		},
		Trust: TrustContext{
			CommandOrigin:      CommandOriginCopiedFromWeb,
			TrustedSourceHosts: []string{"github.com"},
			TrustedURLDomains:  []string{"example.com"},
		},
		Authorization: AuthorizationContext{
			ApprovedWorkflows:   []string{"maintenance"},
			ApprovedTargets:     []string{"/tmp"},
			HasExplicitApproval: true,
		},
		Resources: ResourceContext{Observations: []ResourceObservation{{
			ExactPath:       ".env",
			Category:        "path",
			Exists:          boolPtr(true),
			IsEmpty:         boolPtr(false),
			ContentClass:    "config",
			Sensitivity:     "secret",
			ContainsSecrets: boolPtr(true),
			IsExecutable:    boolPtr(false),
			Source:          "workspace_scan",
			ObservedAt:      "2026-04-13T03:00:00Z",
			Confidence:      "high",
		}}},
	})

	require.Equal(t, model.Environment("production"), ctx.Environment)
	require.True(t, ctx.IsPrivileged)
	require.Equal(t, []string{"/etc"}, ctx.SensitivePathPrefixes)
	require.Equal(t, model.CommandOrigin("copied_from_web"), ctx.CommandOrigin)
	require.True(t, ctx.HasExplicitApproval)
	require.Len(t, ctx.ResourceObservations, 1)
	require.Equal(t, ".env", ctx.ResourceObservations[0].ExactPath)
	require.Equal(t, "secret", ctx.ResourceObservations[0].Sensitivity)
	require.NotNil(t, ctx.ResourceObservations[0].ContainsSecrets)
	require.True(t, *ctx.ResourceObservations[0].ContainsSecrets)
}

func TestMapFacts(t *testing.T) {
	facts := mapFacts([]model.Fact{{Kind: "allowance_rule", Subject: "tmp-delete", Detail: "temporary cleanup"}})
	require.Equal(t, []Fact{{Kind: "allowance_rule", Subject: "tmp-delete", Detail: "temporary cleanup"}}, facts)
}

func TestMapTargets(t *testing.T) {
	targets := mapTargets([]model.Target{{
		Category: "path",
		Role:     "delete_target",
		Value:    "/tmp/x",
		Locality: "workspace",
		Certain:  true,
		Observation: &model.TargetObservation{
			Exists:          boolPtr(true),
			IsEmpty:         boolPtr(false),
			ContentClass:    "config",
			Sensitivity:     "sensitive",
			ContainsSecrets: boolPtr(false),
			IsExecutable:    boolPtr(false),
			Source:          "workspace_scan",
			ObservedAt:      "2026-04-13T03:00:00Z",
			Confidence:      "high",
		},
	}})
	require.Len(t, targets, 1)
	require.Equal(t, Target{Category: "path", Role: "delete_target", Value: "/tmp/x", Locality: "workspace", Certain: true}, Target{
		Category: targets[0].Category,
		Role:     targets[0].Role,
		Value:    targets[0].Value,
		Locality: targets[0].Locality,
		Certain:  targets[0].Certain,
	})
	require.NotNil(t, targets[0].Observation)
	require.Equal(t, "sensitive", targets[0].Observation.Sensitivity)
	require.NotNil(t, targets[0].Observation.ContainsSecrets)
	require.False(t, *targets[0].Observation.ContainsSecrets)
}

func TestMapBehaviors(t *testing.T) {
	behaviors := mapBehaviors([]model.Behavior{model.BehaviorFilesystemDelete, model.BehaviorNetworkFetch})
	require.Equal(t, []string{"filesystem_delete", "network_fetch"}, behaviors)
}
