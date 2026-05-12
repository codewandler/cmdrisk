package cmdrisk

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAssessIntent_ReadWorkspaceFile(t *testing.T) {
	analyzer := New(Config{})
	assessment, err := analyzer.AssessIntent(t.Context(), IntentRequest{
		Context: Context{
			Environment: EnvironmentDeveloperWorkstation,
			Asset: AssetContext{
				WorkspacePathPrefixes: []string{"/home/user/project"},
			},
		},
		Operations: []IntentOperation{{
			Behavior: "filesystem_read",
			Target:   "/home/user/project/src/main.go",
			Certain:  true,
		}},
	})
	require.NoError(t, err)
	require.Equal(t, ActionAllow, assessment.Decision.Action)
	require.NotEmpty(t, assessment.Confidence)
	require.NotEmpty(t, assessment.Behaviors)
	require.Contains(t, assessment.Behaviors, "filesystem_read")

	// Target should be classified as workspace.
	require.NotEmpty(t, assessment.Targets)
	require.Equal(t, "workspace", assessment.Targets[0].Locality)
}

func TestAssessIntent_WriteSystemFile_Unprivileged(t *testing.T) {
	analyzer := New(Config{})
	assessment, err := analyzer.AssessIntent(t.Context(), IntentRequest{
		Context: Context{
			Environment: EnvironmentDeveloperWorkstation,
			Asset: AssetContext{
				WorkspacePathPrefixes: []string{"/home/user/project"},
			},
		},
		Operations: []IntentOperation{{
			Behavior: "filesystem_write",
			Target:   "/etc/hosts",
			Certain:  true,
		}},
	})
	require.NoError(t, err)
	// Writing to /etc/hosts outside workspace should require approval.
	require.Equal(t, ActionRequiresApproval, assessment.Decision.Action)
	require.Contains(t, assessment.Behaviors, "filesystem_write")

	// Target should be classified as absolute (outside workspace).
	require.NotEmpty(t, assessment.Targets)
	require.Equal(t, "absolute", assessment.Targets[0].Locality)
}

func TestAssessIntent_WriteSystemFile_Privileged(t *testing.T) {
	analyzer := New(Config{})
	assessment, err := analyzer.AssessIntent(t.Context(), IntentRequest{
		Context: Context{
			Environment:  EnvironmentDeveloperWorkstation,
			IsPrivileged: true,
			Asset: AssetContext{
				WorkspacePathPrefixes: []string{"/home/user/project"},
			},
		},
		Operations: []IntentOperation{{
			Behavior: "filesystem_write",
			Target:   "/etc/hosts",
			Certain:  true,
		}},
	})
	require.NoError(t, err)
	// Privileged + system write → requires approval.
	require.Equal(t, ActionRequiresApproval, assessment.Decision.Action)
	require.Contains(t, assessment.Decision.Reasons, "context:is_privileged")

	// Risk dimensions should reflect privilege sensitivity.
	dimByName := map[string]RiskDimension{}
	for _, d := range assessment.RiskDimensions {
		dimByName[d.Name] = d
	}
	require.Greater(t, dimByName["privilege_sensitivity"].Severity, 0)
}

func TestAssessIntent_WriteWorkspaceFile(t *testing.T) {
	analyzer := New(Config{})
	assessment, err := analyzer.AssessIntent(t.Context(), IntentRequest{
		Context: Context{
			Environment: EnvironmentDeveloperWorkstation,
			Asset: AssetContext{
				WorkspacePathPrefixes: []string{"/home/user/project"},
			},
		},
		Operations: []IntentOperation{{
			Behavior: "filesystem_write",
			Target:   "/home/user/project/src/main.go",
			Certain:  true,
		}},
	})
	require.NoError(t, err)
	require.Equal(t, ActionAllow, assessment.Decision.Action)
	require.Equal(t, "workspace", assessment.Targets[0].Locality)
}

func TestAssessIntent_DeleteSecretFile(t *testing.T) {
	analyzer := New(Config{})
	assessment, err := analyzer.AssessIntent(t.Context(), IntentRequest{
		Context: Context{
			Environment: EnvironmentDeveloperWorkstation,
			Asset: AssetContext{
				WorkspacePathPrefixes: []string{"/home/user/project"},
				SecretPathPrefixes:    []string{"/home/user/.ssh"},
			},
		},
		Operations: []IntentOperation{{
			Behavior: "filesystem_delete",
			Target:   "/home/user/.ssh/id_rsa",
			Certain:  true,
		}},
	})
	require.NoError(t, err)
	// Deleting a secret file → requires approval.
	require.NotEqual(t, ActionAllow, assessment.Decision.Action)
	require.Equal(t, "secret", assessment.Targets[0].Locality)

	// Data sensitivity dimension should be elevated.
	dimByName := map[string]RiskDimension{}
	for _, d := range assessment.RiskDimensions {
		dimByName[d.Name] = d
	}
	require.Greater(t, dimByName["data_sensitivity"].Severity, 0)
}

func TestAssessIntent_NetworkFetch(t *testing.T) {
	analyzer := New(Config{})
	assessment, err := analyzer.AssessIntent(t.Context(), IntentRequest{
		Context: Context{
			Environment: EnvironmentDeveloperWorkstation,
		},
		Operations: []IntentOperation{{
			Behavior: "network_fetch",
			Target:   "https://example.com/api",
			Certain:  true,
		}},
	})
	require.NoError(t, err)
	// Network fetch without trusted source → requires approval.
	require.Equal(t, ActionRequiresApproval, assessment.Decision.Action)
	require.Contains(t, assessment.Behaviors, "network_fetch")
}

func TestAssessIntent_SandboxedReducesOperationalRisk(t *testing.T) {
	analyzer := New(Config{})

	// Without sandbox.
	unsandboxed, err := analyzer.AssessIntent(t.Context(), IntentRequest{
		Context: Context{
			Environment: EnvironmentDeveloperWorkstation,
			Asset: AssetContext{
				WorkspacePathPrefixes: []string{"/workspace"},
			},
		},
		Operations: []IntentOperation{{
			Behavior: "filesystem_delete",
			Target:   "/workspace/build",
			Certain:  true,
		}},
	})
	require.NoError(t, err)

	// With sandbox.
	sandboxed, err := analyzer.AssessIntent(t.Context(), IntentRequest{
		Context: Context{
			Environment: EnvironmentDeveloperWorkstation,
			Sandboxed:   true,
			Asset: AssetContext{
				WorkspacePathPrefixes: []string{"/workspace"},
			},
		},
		Operations: []IntentOperation{{
			Behavior: "filesystem_delete",
			Target:   "/workspace/build",
			Certain:  true,
		}},
	})
	require.NoError(t, err)

	// Sandboxed should have lower or equal operational risk.
	opRisk := func(a Assessment) int {
		for _, d := range a.RiskDimensions {
			if d.Name == "operational_risk" {
				return d.Severity
			}
		}
		return 0
	}
	require.LessOrEqual(t, opRisk(sandboxed), opRisk(unsandboxed))
}

func TestAssessIntent_MultipleOperations(t *testing.T) {
	analyzer := New(Config{})
	assessment, err := analyzer.AssessIntent(t.Context(), IntentRequest{
		Context: Context{
			Environment: EnvironmentDeveloperWorkstation,
			Asset: AssetContext{
				WorkspacePathPrefixes: []string{"/home/user/project"},
			},
		},
		Operations: []IntentOperation{
			{
				Behavior: "filesystem_read",
				Target:   "/home/user/project/src/main.go",
				Certain:  true,
			},
			{
				Behavior: "filesystem_write",
				Target:   "/etc/crontab",
				Certain:  true,
			},
		},
	})
	require.NoError(t, err)
	// The write to /etc/crontab should dominate the decision.
	require.NotEqual(t, ActionAllow, assessment.Decision.Action)
	require.Len(t, assessment.Targets, 2)
}

func TestAssessIntent_EmptyOperations(t *testing.T) {
	analyzer := New(Config{})
	assessment, err := analyzer.AssessIntent(t.Context(), IntentRequest{
		Context: Context{
			Environment: EnvironmentDeveloperWorkstation,
		},
		Operations: []IntentOperation{},
	})
	require.NoError(t, err)
	// No operations → allow.
	require.Equal(t, ActionAllow, assessment.Decision.Action)
}

func TestAssessIntent_AllowanceMatch(t *testing.T) {
	analyzer := New(Config{})
	assessment, err := analyzer.AssessIntent(t.Context(), IntentRequest{
		Context: Context{
			Environment: EnvironmentDeveloperWorkstation,
			Asset: AssetContext{
				WorkspacePathPrefixes: []string{"/workspace"},
			},
			Allowances: AllowanceSet{
				Rules: []AllowanceRule{{
					ID:          "allow-config-write",
					Description: "allow writing config files",
					Selectors: []Selector{{
						PathPrefix: "/etc/",
						Behavior:   "filesystem_write",
					}},
					Adjustment: Adjustment{
						SeverityDelta: -2,
						Reason:        "config write is expected",
					},
				}},
			},
		},
		Operations: []IntentOperation{{
			Behavior: "filesystem_write",
			Target:   "/etc/myapp.conf",
			Certain:  true,
		}},
	})
	require.NoError(t, err)
	// Allowance should have matched.
	require.NotEmpty(t, assessment.AllowanceMatches)
	require.Equal(t, "allow-config-write", assessment.AllowanceMatches[0].RuleID)
}

func TestAssessIntent_SensitivePathPrefix(t *testing.T) {
	analyzer := New(Config{})
	assessment, err := analyzer.AssessIntent(t.Context(), IntentRequest{
		Context: Context{
			Environment: EnvironmentDeveloperWorkstation,
			Asset: AssetContext{
				WorkspacePathPrefixes: []string{"/workspace"},
				SensitivePathPrefixes: []string{"/etc"},
			},
		},
		Operations: []IntentOperation{{
			Behavior: "filesystem_read",
			Target:   "/etc/shadow",
			Certain:  true,
		}},
	})
	require.NoError(t, err)
	// Reading a sensitive path → requires approval.
	require.Equal(t, ActionRequiresApproval, assessment.Decision.Action)
	require.Equal(t, "sensitive", assessment.Targets[0].Locality)
}

func TestAssessIntent_ProducesExplanation(t *testing.T) {
	analyzer := New(Config{})
	assessment, err := analyzer.AssessIntent(t.Context(), IntentRequest{
		Context: Context{
			Environment: EnvironmentDeveloperWorkstation,
			Asset: AssetContext{
				WorkspacePathPrefixes: []string{"/workspace"},
			},
		},
		Operations: []IntentOperation{{
			Behavior: "filesystem_write",
			Target:   "/workspace/README.md",
			Certain:  true,
		}},
	})
	require.NoError(t, err)
	require.NotEmpty(t, assessment.Explanation.Summary)
	require.NotEmpty(t, assessment.Explanation.Confidence)
}
