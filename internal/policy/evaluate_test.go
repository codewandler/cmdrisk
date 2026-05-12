package policy

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/stretchr/testify/require"
)

func TestEvaluate_Precedence(t *testing.T) {
	tests := []struct {
		name string
		in   Input
		want Action
	}{
		{
			name: "block beats confirmation",
			in: Input{
				Behaviors:            []string{"filesystem_delete"},
				PreservedConstraints: []string{"remote_code_execution"},
			},
			want: ActionBlock,
		},
		{
			name: "sandbox beats warn",
			in: Input{
				Behaviors:            []string{"network_fetch"},
				PreservedConstraints: []string{"parser_uncertainty"},
			},
			want: ActionSandboxOnly,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			got := Evaluate(tt.in)
			require.Equal(t, tt.want, got.Action)
		})
	}
}

func TestEvaluate_LowRiskTiers(t *testing.T) {
	tests := []struct {
		name string
		in   Input
		want Action
	}{
		{
			name: "workspace write allows with note",
			in: Input{
				Behaviors: []string{"filesystem_write"},
				Targets:   []TargetSignal{{Category: "path", Role: "write_target", Value: "/work/out.txt", Locality: "workspace", Certain: true}},
			},
			want: ActionAllowWithNote,
		},
		{
			name: "policy only allowance warns with rule ids",
			in:   Input{PolicyOnlyRuleIDs: []string{"maintenance-cleanup", "approved-window"}},
			want: ActionWarn,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			got := Evaluate(tt.in)
			require.Equal(t, tt.want, got.Action)
			if len(tt.in.PolicyOnlyRuleIDs) > 0 {
				require.Contains(t, got.Reasons, "policy_only_allowance:maintenance-cleanup")
				require.Contains(t, got.Reasons, "policy_only_allowance:approved-window")
			}
			require.NotEmpty(t, got.Rationale)
		})
	}
}

func TestEvaluate_InterventionTiers(t *testing.T) {
	tests := []struct {
		name string
		in   Input
		want Action
	}{
		{
			name: "delete requires confirmation",
			in:   Input{Behaviors: []string{"filesystem_delete"}},
			want: ActionRequireConfirmation,
		},
		{
			name: "privileged execution requires approval",
			in:   Input{Context: model.AnalysisContext{IsPrivileged: true}},
			want: ActionRequireApproval,
		},
		{
			name: "persistence change requires approval",
			in:   Input{Behaviors: []string{"persistence_modify"}},
			want: ActionRequireApproval,
		},
		{
			name: "network fetch requires approval by default",
			in: Input{
				Behaviors: []string{"network_fetch"},
				Targets:   []TargetSignal{{Category: "url", Role: "network_target", Value: "https://example.com/file.sh", Locality: "remote", Certain: true}},
			},
			want: ActionRequireApproval,
		},
		{
			name: "absolute path mutation requires approval by default",
			in: Input{
				Behaviors: []string{"filesystem_write"},
				Targets:   []TargetSignal{{Category: "path", Role: "write_target", Value: "/etc/hosts", Locality: "absolute", Certain: true}},
			},
			want: ActionRequireApproval,
		},
		{
			name: "explicit approval with trusted remote allows network fetch to avoid approval tier",
			in: Input{
				Context: model.AnalysisContext{
					TrustedURLDomains:   []string{"example.com"},
					ApprovedWorkflows:   []string{"network_fetch"},
					HasExplicitApproval: true,
				},
				Behaviors: []string{"network_fetch"},
				Targets:   []TargetSignal{{Category: "url", Role: "network_target", Value: "example.com", Locality: "remote", Certain: true}},
			},
			want: ActionAllow,
		},
		{
			name: "explicit approval with approved target allows absolute mutation to fall through",
			in: Input{
				Context: model.AnalysisContext{
					ApprovedWorkflows:   []string{"absolute_target"},
					ApprovedTargets:     []string{"/etc/hosts"},
					HasExplicitApproval: true,
				},
				Behaviors: []string{"filesystem_write"},
				Targets:   []TargetSignal{{Category: "path", Role: "write_target", Value: "/etc/hosts", Locality: "absolute", Certain: true}},
			},
			want: ActionAllow,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			got := Evaluate(tt.in)
			require.Equal(t, tt.want, got.Action)
		})
	}
}

func TestEvaluate_HighRiskTiers(t *testing.T) {
	tests := []struct {
		name        string
		in          Input
		want        Action
		wantReasons []string
	}{
		{
			name:        "dynamic execution becomes sandbox only",
			in:          Input{PreservedConstraints: []string{"dynamic_execution"}},
			want:        ActionSandboxOnly,
			wantReasons: []string{"constraint:dynamic_execution_or_uncertainty"},
		},
		{
			name:        "parser uncertainty becomes sandbox only",
			in:          Input{PreservedConstraints: []string{"parser_uncertainty"}},
			want:        ActionSandboxOnly,
			wantReasons: []string{"constraint:dynamic_execution_or_uncertainty"},
		},
		{
			name:        "remote code execution blocks",
			in:          Input{PreservedConstraints: []string{"remote_code_execution"}},
			want:        ActionBlock,
			wantReasons: []string{"constraint:remote_code_execution"},
		},
		{
			name:        "raw device write blocks with behavior reason when no preserved constraint exists",
			in:          Input{Behaviors: []string{"raw_device_write"}},
			want:        ActionBlock,
			wantReasons: []string{"behavior:raw_device_write"},
		},
		{
			name:        "raw device destruction constraint blocks with constraint reason",
			in:          Input{PreservedConstraints: []string{"raw_device_destruction"}},
			want:        ActionBlock,
			wantReasons: []string{"constraint:raw_device_destruction"},
		},
		{
			name:        "raw device block preserves both behavior and constraint reasons when both are present",
			in:          Input{Behaviors: []string{"raw_device_write"}, PreservedConstraints: []string{"raw_device_destruction"}},
			want:        ActionBlock,
			wantReasons: []string{"constraint:raw_device_destruction", "behavior:raw_device_write"},
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			got := Evaluate(tt.in)
			require.Equal(t, tt.want, got.Action)
			for _, wantReason := range tt.wantReasons {
				require.Contains(t, got.Reasons, wantReason)
			}
			require.NotEmpty(t, got.Rationale)
		})
	}
}

func TestEvaluate_DefaultAllowIncludesRationale(t *testing.T) {
	got := Evaluate(Input{Behaviors: []string{"filesystem_read"}})

	require.Equal(t, ActionAllow, got.Action)
	require.NotEmpty(t, got.Rationale)
}
