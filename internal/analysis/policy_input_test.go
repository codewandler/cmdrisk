package analysis

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/model"
	internalpolicy "github.com/codewandler/cmdrisk/internal/policy"
	"github.com/stretchr/testify/require"
)

func TestPolicyInputFromSnapshot_PreservesPolicyOnlyRules(t *testing.T) {
	input := PolicyInputFromSnapshot(
		model.NormalizeContext(model.Environment("developer_workstation"), false, false, false, true, model.CommandOrigin("user_authored"), nil, nil, nil, nil, nil, nil, nil, false),
		[]model.Behavior{model.BehaviorFilesystemWrite},
		[]model.Target{{Category: "path", Role: "write_target", Locality: "workspace", Certain: true}},
		[]model.PreservedConstraint{model.ConstraintParserUncertainty},
		[]model.AllowanceMatch{{RuleID: "maintenance-cleanup", PolicyOnly: true}, {RuleID: "workspace-write", PolicyOnly: false}},
	)
	require.Equal(t, []string{"filesystem_write"}, input.Behaviors)
	require.Equal(t, []string{"maintenance-cleanup"}, input.PolicyOnlyRuleIDs)
	require.Equal(t, []string{"parser_uncertainty"}, input.PreservedConstraints)
	require.Len(t, input.Targets, 1)
	require.Equal(t, internalpolicy.TargetSignal{Category: "path", Role: "write_target", Value: "", Locality: "workspace", Certain: true}, input.Targets[0])
}

func TestPolicyInputFromSnapshot_PreservesApprovalAndTrustContext(t *testing.T) {
	input := PolicyInputFromSnapshot(
		model.NormalizeContext(
			model.Environment("developer_workstation"),
			false,
			false,
			false,
			true,
			model.CommandOrigin("copied_from_web"),
			nil,
			nil,
			nil,
			[]string{"github.com"},
			[]string{"example.com"},
			[]string{"network_fetch", "absolute_target"},
			[]string{"/etc/hosts"},
			true,
		),
		[]model.Behavior{model.BehaviorNetworkFetch},
		[]model.Target{{Category: "url", Role: "network_target", Value: "https://example.com/file.sh", Locality: "remote", Certain: true}},
		nil,
		nil,
	)

	require.Equal(t, []string{"github.com"}, input.Context.TrustedSourceHosts)
	require.Equal(t, []string{"example.com"}, input.Context.TrustedURLDomains)
	require.Equal(t, []string{"network_fetch", "absolute_target"}, input.Context.ApprovedWorkflows)
	require.Equal(t, []string{"/etc/hosts"}, input.Context.ApprovedTargets)
	require.True(t, input.Context.HasExplicitApproval)
}

func TestIsKnownBenignExecutable(t *testing.T) {
	require.True(t, IsKnownBenignExecutable("clear"))
	require.True(t, IsKnownBenignExecutable("echo"))
	require.False(t, IsKnownBenignExecutable("git"))

	// Expanded benign list
	for _, exec := range []string{"ls", "grep", "awk", "sed", "sort", "wc", "head", "tail",
		"ps", "whoami", "hostname", "uname", "id", "date", "find", "which",
		"df", "du", "free", "jq", "diff", "tr", "cut", "printf",
		"basename", "dirname", "stat", "file", "tree", "less", "more",
		"sleep", "seq", "man", "bc", "xargs"} {
		require.True(t, IsKnownBenignExecutable(exec), "expected %q to be benign", exec)
	}

	// env/printenv are NOT benign — they expose secrets
	require.False(t, IsKnownBenignExecutable("env"))
	require.False(t, IsKnownBenignExecutable("printenv"))
}

func TestIsKnownBenignCommand_GoSubcommands(t *testing.T) {
	// Benign go subcommands
	for _, sub := range []string{"vet", "doc", "version", "list", "help", "mod", "work"} {
		require.True(t, IsKnownBenignCommand("go", sub), "expected go %s to be benign", sub)
	}
	// Effectful go subcommands are NOT benign
	for _, sub := range []string{"build", "install", "test", "run", "generate", "get", "clean", "env", "fmt"} {
		require.False(t, IsKnownBenignCommand("go", sub), "expected go %s to NOT be benign", sub)
	}
	// Regular benign executables still work
	require.True(t, IsKnownBenignCommand("ls", ""))
	require.True(t, IsKnownBenignCommand("grep", ""))
}
