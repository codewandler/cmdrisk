package behavior

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/stretchr/testify/require"
)

func TestClassify(t *testing.T) {
	behaviors, facts := Classify([]model.Operation{
		{Kind: "network_fetch"},
		{Kind: "remote_execution"},
		{Kind: "filesystem_write"},
	}, nil)

	require.Contains(t, behaviors, model.BehaviorNetworkFetch)
	require.Contains(t, behaviors, model.BehaviorRemoteExecution)
	require.Contains(t, behaviors, model.BehaviorFilesystemWrite)
	require.NotEmpty(t, facts)
}

func TestClassify_DerivesPersistenceBehaviorFromTarget(t *testing.T) {
	behaviors, _ := Classify([]model.Operation{{Kind: "filesystem_write"}}, []model.Target{{Role: "redirect_target", Value: "~/.bashrc"}})

	require.Contains(t, behaviors, model.BehaviorFilesystemWrite)
	require.Contains(t, behaviors, model.BehaviorPersistenceModify)
}
