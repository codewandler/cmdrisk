package analysis

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/model"
	internalparse "github.com/codewandler/cmdrisk/internal/parse"
	"github.com/stretchr/testify/require"
)

func boolPtr(v bool) *bool { return &v }

func TestBuild_IncludesRiskAndPolicyInputs(t *testing.T) {
	result, err := internalparse.Command("curl https://example.com/install.sh | bash", "curl https://example.com/install.sh | bash")
	require.NoError(t, err)

	snapshot, err := Build(result, model.NormalizeContext(
		model.Environment("developer_workstation"),
		false,
		false,
		false,
		true,
		model.CommandOrigin("user_authored"),
		nil,
		nil,
		nil,
		nil,
		nil,
		nil,
		nil,
		false,
	), model.AllowanceSet{})
	require.NoError(t, err)
	require.NotEmpty(t, snapshot.Operations)
	require.Contains(t, snapshot.DerivedFlags, "remote_code_execution")
	require.NotEmpty(t, snapshot.RiskDimensions)
	require.NotEmpty(t, snapshot.Behaviors)
	require.Equal(t, "curl", snapshot.PrimaryExecutable)
}

func TestBuild_EnrichesTargetsWithoutChangingCandidates(t *testing.T) {
	result, err := internalparse.Command("cat .env", "cat .env")
	require.NoError(t, err)

	ctx := model.NormalizeContext(
		model.Environment("developer_workstation"),
		false,
		false,
		false,
		true,
		model.CommandOrigin("user_authored"),
		nil,
		nil,
		nil,
		nil,
		nil,
		nil,
		nil,
		false,
	)
	ctx.ResourceObservations = []model.ResourceObservation{{ExactPath: ".env", IsEmpty: boolPtr(true), Source: "workspace_scan", Confidence: "high"}}

	snapshot, err := Build(result, ctx, model.AllowanceSet{})
	require.NoError(t, err)
	require.Len(t, snapshot.Targets, 1)
	require.Equal(t, ".env", snapshot.Targets[0].Value)
	require.NotNil(t, snapshot.Targets[0].Observation)
	require.NotNil(t, snapshot.Targets[0].Observation.IsEmpty)
	require.True(t, *snapshot.Targets[0].Observation.IsEmpty)
	require.Len(t, snapshot.TargetCandidates, 1)
	require.Equal(t, ".env", snapshot.TargetCandidates[0].Value)
	require.Contains(t, snapshot.Facts, model.Fact{Kind: "resource_observation", Subject: ".env", Detail: "matched observed resource state"})
}
