package target

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/stretchr/testify/require"
)

func TestResolve(t *testing.T) {
	ctx := model.NormalizeContext(
		model.Environment("developer_workstation"),
		false,
		false,
		false,
		true,
		model.CommandOrigin("user_authored"),
		[]string{"/etc"},
		[]string{"/secrets"},
		[]string{"/work"},
		nil,
		nil,
		nil,
		nil,
		false,
	)

	result := Resolve([]model.Operation{{
		UnitID:      "u1",
		Executable:  "rm",
		Kind:        "filesystem_delete",
		TargetValue: "/work/tmp/x",
		Certain:     true,
		Source:      "semantic.argument",
	}}, ctx)

	require.Len(t, result.Targets, 1)
	require.Equal(t, "path", result.Targets[0].Category)
	require.Equal(t, "workspace", result.Targets[0].Locality)
	require.Len(t, result.Candidates, 1)
	require.Equal(t, "filesystem_delete", result.Candidates[0].Behavior)
}

func TestResolve_URLCandidateUsesHostnameForDomainMatching(t *testing.T) {
	ctx := model.NormalizeContext(
		model.Environment("developer_workstation"),
		false,
		false,
		false,
		true,
		model.CommandOrigin("user_authored"),
		[]string{"/etc"},
		[]string{"/secrets"},
		[]string{"/work"},
		nil,
		nil,
		nil,
		nil,
		false,
	)

	result := Resolve([]model.Operation{{
		UnitID:      "u1",
		Executable:  "curl",
		Kind:        "network_fetch",
		TargetValue: "https://install.example.com/setup.sh",
		Certain:     true,
		Source:      "semantic.argument",
	}}, ctx)

	require.Len(t, result.Candidates, 1)
	require.Equal(t, "https://install.example.com/setup.sh", result.Candidates[0].Value)
}

func TestResolve_EndpointCandidateUsesEndpointCategory(t *testing.T) {
	ctx := model.NormalizeContext(model.Environment("developer_workstation"), false, false, false, true, model.CommandOrigin("user_authored"), nil, nil, nil, nil, nil, nil, nil, false)
	result := Resolve([]model.Operation{{UnitID: "u1", Executable: "ab", Kind: "network_fetch", TargetValue: "localhost:8080", Certain: true, Source: "semantic.argument"}}, ctx)
	require.Len(t, result.Targets, 1)
	require.Equal(t, "endpoint", result.Targets[0].Category)
	require.Equal(t, "remote", result.Targets[0].Locality)
}

func TestResolve_SCPRemoteUsesRepoRemoteCategory(t *testing.T) {
	ctx := model.NormalizeContext(model.Environment("developer_workstation"), false, false, false, true, model.CommandOrigin("user_authored"), nil, nil, nil, nil, nil, nil, nil, false)
	result := Resolve([]model.Operation{{UnitID: "u1", Executable: "git", Kind: "network_fetch", TargetValue: "git@github.com:org/repo.git", Certain: true, Source: "semantic.argument"}}, ctx)
	require.Len(t, result.Targets, 1)
	require.Equal(t, "repo_remote", result.Targets[0].Category)
	require.Equal(t, "network_target", result.Targets[0].Role)
}

func TestResolve_HostAndLocalBinaryTargets(t *testing.T) {
	ctx := model.NormalizeContext(model.Environment("developer_workstation"), false, false, false, true, model.CommandOrigin("user_authored"), nil, nil, nil, nil, nil, nil, nil, false)
	result := Resolve([]model.Operation{
		{UnitID: "u1", Executable: "ssh", Kind: "remote_execution", TargetValue: "root@18.184.220.224", Certain: true, Source: "semantic.argument"},
		{UnitID: "u2", Executable: "./target/release/app", Kind: "command_execution", TargetValue: "./target/release/app", Certain: true, Source: "semantic.argument"},
	}, ctx)
	require.Len(t, result.Targets, 2)
	require.Equal(t, "host", result.Targets[0].Category)
	require.Equal(t, "execution_source", result.Targets[0].Role)
	require.Equal(t, "path", result.Targets[1].Category)
	require.Equal(t, "execution_source", result.Targets[1].Role)
}

func TestResolve_EnvironmentVariablesTarget(t *testing.T) {
	ctx := model.NormalizeContext(
		model.Environment("developer_workstation"),
		false, false, false, true,
		model.CommandOrigin("user_authored"),
		nil, nil, nil, nil, nil, nil, nil, false,
	)

	result := Resolve([]model.Operation{{
		UnitID:      "u1",
		Executable:  "env",
		Kind:        string(model.BehaviorFilesystemRead),
		TargetValue: "environment_variables",
		Certain:     true,
		Source:      "semantic.env_dump",
	}}, ctx)

	require.Len(t, result.Targets, 1)
	require.Equal(t, "environment", result.Targets[0].Category)
	require.Equal(t, "read_target", result.Targets[0].Role)
	require.Equal(t, "secret", result.Targets[0].Locality)
	require.Equal(t, "environment_variables", result.Targets[0].Value)
}

func TestResolve_GoEnvironmentTarget(t *testing.T) {
	ctx := model.NormalizeContext(
		model.Environment("developer_workstation"),
		false, false, false, true,
		model.CommandOrigin("user_authored"),
		nil, nil, nil, nil, nil, nil, nil, false,
	)

	result := Resolve([]model.Operation{{
		UnitID:      "u1",
		Executable:  "go",
		Kind:        string(model.BehaviorFilesystemRead),
		TargetValue: "go_environment",
		Certain:     true,
		Source:      "semantic.go_env",
	}}, ctx)

	require.Len(t, result.Targets, 1)
	require.Equal(t, "environment", result.Targets[0].Category)
	require.Equal(t, "read_target", result.Targets[0].Role)
	require.Equal(t, "sensitive", result.Targets[0].Locality)
}
