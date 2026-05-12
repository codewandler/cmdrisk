package cmdrisk

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/analysis"
	"github.com/codewandler/cmdrisk/internal/model"
	internalpolicy "github.com/codewandler/cmdrisk/internal/policy"
	"github.com/stretchr/testify/require"
)

func TestDefaultPolicy_ActionSet(t *testing.T) {
	tests := []struct {
		name       string
		assessment Assessment
		wantAction Action
	}{
		{
			name:       "read only command allows",
			assessment: Assessment{Behaviors: []string{"filesystem_read"}},
			wantAction: ActionAllow,
		},
		{
			name: "workspace write allows with note",
			assessment: Assessment{
				Behaviors: []string{"filesystem_write"},
				Targets:   []Target{{Category: "path", Role: "write_target", Value: "/work/out.txt", Locality: "workspace", Certain: true}},
			},
			wantAction: ActionAllow,
		},
		{
			name:       "delete requires confirmation",
			assessment: Assessment{Behaviors: []string{"filesystem_delete"}},
			wantAction: ActionRequiresApproval,
		},
		{
			name:       "remote code execution blocks",
			assessment: Assessment{PreservedConstraints: []string{"remote_code_execution"}},
			wantAction: ActionReject,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			decision := DefaultPolicy().Decide(tt.assessment)
			require.Equal(t, tt.wantAction, decision.Action)
		})
	}
}

func TestDefaultPolicy_RationaleAndReasons(t *testing.T) {
	decision := DefaultPolicy().Decide(Assessment{PreservedConstraints: []string{"remote_code_execution"}})
	require.NotEmpty(t, decision.Reasons)
	require.NotEmpty(t, decision.Rationale)
}

func TestToPolicyInput(t *testing.T) {
	input := toPolicyInput(Assessment{
		Context: Context{
			IsPrivileged: true,
			Trust: TrustContext{
				TrustedSourceHosts: []string{"github.com"},
				TrustedURLDomains:  []string{"example.com"},
			},
			Authorization: AuthorizationContext{
				ApprovedWorkflows:   []string{"network_fetch"},
				ApprovedTargets:     []string{"/etc/passwd"},
				HasExplicitApproval: true,
			},
		},
		Behaviors: []string{"filesystem_write"},
		Targets: []Target{
			{Category: "path", Role: "write_target", Value: "/work/out.txt", Locality: "workspace", Certain: true},
			{Category: "path", Role: "read_target", Value: "/etc/passwd", Locality: "sensitive", Certain: true},
		},
		AllowanceMatches: []AllowanceMatch{
			{RuleID: "maintenance-cleanup", PolicyOnly: true},
			{RuleID: "workspace-write", PolicyOnly: false},
		},
		PreservedConstraints: []string{"parser_uncertainty"},
	})

	require.True(t, input.Context.IsPrivileged)
	require.Equal(t, []string{"github.com"}, input.Context.TrustedSourceHosts)
	require.Equal(t, []string{"example.com"}, input.Context.TrustedURLDomains)
	require.Equal(t, []string{"network_fetch"}, input.Context.ApprovedWorkflows)
	require.Equal(t, []string{"/etc/passwd"}, input.Context.ApprovedTargets)
	require.True(t, input.Context.HasExplicitApproval)
	require.Equal(t, []string{"filesystem_write"}, input.Behaviors)
	require.Equal(t, []string{"maintenance-cleanup"}, input.PolicyOnlyRuleIDs)
	require.Len(t, input.Targets, 2)
	require.Equal(t, "/work/out.txt", input.Targets[0].Value)
	require.Equal(t, "workspace", input.Targets[0].Locality)
	require.Equal(t, "/etc/passwd", input.Targets[1].Value)
	require.Equal(t, "sensitive", input.Targets[1].Locality)
	require.Equal(t, []string{"parser_uncertainty"}, input.PreservedConstraints)
}

func TestMapPolicyResult_UnknownActionFailsClosed(t *testing.T) {
	decision := mapPolicyResult(internalpolicy.Result{
		Action:    internalpolicy.Action("future_action"),
		Reasons:   []string{"source:future_action"},
		Rationale: "future action should not silently allow",
	})

	require.Equal(t, ActionError, decision.Action)
	require.Contains(t, decision.Reasons, "source:future_action")
	require.Contains(t, decision.Reasons, "internal:unknown_policy_action")
	require.NotEmpty(t, decision.Rationale)
}

func TestMapConstraints_Dedupes(t *testing.T) {
	constraints := mapConstraints([]model.PreservedConstraint{
		model.ConstraintRemoteCodeExecution,
		model.ConstraintRemoteCodeExecution,
		model.ConstraintParserUncertainty,
	})

	require.Equal(t, []string{"remote_code_execution", "parser_uncertainty"}, constraints)
}

func TestMapClassificationInput_GitStatusIsNowSupported(t *testing.T) {
	input := classificationInput(analysis.Snapshot{PrimaryExecutable: "git", Subcommand: "status"}, true)
	require.False(t, input.KnownUnsupported, "git status is now a recognized benign subcommand")
	require.True(t, input.KnownBenign, "git status should be known benign")
}

func TestMapClassificationInput_KnownUnsupportedGitFoo(t *testing.T) {
	input := classificationInput(analysis.Snapshot{PrimaryExecutable: "git", Subcommand: "nonsense"}, true)
	require.True(t, input.KnownUnsupported, "git nonsense should be unsupported")
}

func TestMapPolicyResult_CollapsesPolicyActionsToPublicActionSet(t *testing.T) {
	tests := []struct {
		name string
		in   internalpolicy.Result
		want Action
	}{
		{name: "allow with note becomes allow", in: internalpolicy.Result{Action: internalpolicy.ActionAllowWithNote}, want: ActionAllow},
		{name: "warn becomes requires approval", in: internalpolicy.Result{Action: internalpolicy.ActionWarn}, want: ActionRequiresApproval},
		{name: "require confirmation becomes requires approval", in: internalpolicy.Result{Action: internalpolicy.ActionRequireConfirmation}, want: ActionRequiresApproval},
		{name: "sandbox only becomes requires approval", in: internalpolicy.Result{Action: internalpolicy.ActionSandboxOnly}, want: ActionRequiresApproval},
		{name: "block becomes reject", in: internalpolicy.Result{Action: internalpolicy.ActionBlock}, want: ActionReject},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			decision := mapPolicyResult(tt.in)
			require.Equal(t, tt.want, decision.Action)
		})
	}
}
