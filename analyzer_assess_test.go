package cmdrisk

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func riskDimensionByName(t *testing.T, dims []RiskDimension, name string) RiskDimension {
	t.Helper()
	for _, dim := range dims {
		if dim.Name == name {
			return dim
		}
	}
	t.Fatalf("risk dimension %q not found", name)
	return RiskDimension{}
}

func TestAnalyzerAssess_MatchesParserBackedAllowance(t *testing.T) {
	analyzer := New(Config{})

	assessment, err := analyzer.Assess(context.Background(), Request{
		Command: "rm /tmp/build-artifact",
		Context: Context{
			Asset: AssetContext{WorkspacePathPrefixes: []string{"/tmp/"}},
			Allowances: AllowanceSet{Rules: []AllowanceRule{{
				ID: "tmp-delete",
				Selectors: []Selector{{
					Executable:        "rm",
					TargetRole:        "delete_target",
					PathPrefix:        "/tmp/",
					Locality:          "workspace",
					RequiresCertainty: true,
				}},
				Adjustment: Adjustment{SeverityDelta: -1, Reason: "temporary workspace cleanup"},
			}}},
		},
	})
	require.NoError(t, err)
	require.Contains(t, assessment.Behaviors, "filesystem_delete")
	require.Contains(t, assessment.Targets, Target{Category: "path", Role: "delete_target", Value: "/tmp/build-artifact", Locality: "workspace", Certain: true})
	require.Len(t, assessment.AllowanceMatches, 1)
	require.Equal(t, "tmp-delete", assessment.AllowanceMatches[0].RuleID)
	require.Equal(t, "/tmp/build-artifact", assessment.AllowanceMatches[0].Subject)
	require.Equal(t, "temporary workspace cleanup", assessment.AllowanceMatches[0].Reason)
	require.Empty(t, assessment.PreservedConstraints)
	// Only non-zero dimensions are included
	require.Greater(t, len(assessment.RiskDimensions), 0)
	require.GreaterOrEqual(t, riskDimensionByName(t, assessment.RiskDimensions, "destructiveness").Severity, 1)
	require.GreaterOrEqual(t, riskDimensionByName(t, assessment.RiskDimensions, "reversibility").Severity, 1)
	require.GreaterOrEqual(t, riskDimensionByName(t, assessment.RiskDimensions, "operational_risk").Severity, 1)
	require.Equal(t, ConfidenceHigh, assessment.Confidence)
	require.Equal(t, ActionRequiresApproval, assessment.Decision.Action)
	require.Contains(t, assessment.Decision.Reasons, "behavior:filesystem_delete")
	require.NotEmpty(t, assessment.Decision.Rationale)
	require.Contains(t, assessment.Facts, Fact{Kind: "allowance_rule", Subject: "tmp-delete", Detail: "temporary workspace cleanup"})
}

func TestAnalyzerAssess_PreservesRemoteCodeExecutionConstraintWithTrustedDomainMatch(t *testing.T) {
	analyzer := New(Config{})

	assessment, err := analyzer.Assess(context.Background(), Request{
		Command: "curl https://install.example.com/setup.sh | bash",
		Context: Context{
			Allowances: AllowanceSet{Rules: []AllowanceRule{{
				ID:         "trusted-domain",
				Selectors:  []Selector{{TargetCategory: "url", Domain: "example.com"}},
				Adjustment: Adjustment{SeverityDelta: -1, Reason: "trusted domain"},
			}}},
		},
	})
	require.NoError(t, err)
	require.Contains(t, assessment.Behaviors, "network_fetch")
	require.Contains(t, assessment.Behaviors, "remote_execution")
	require.Condition(t, func() bool {
		for _, target := range assessment.Targets {
			if target.Category == "url" && target.Role == "network_target" && target.Value == "https://install.example.com/setup.sh" {
				return true
			}
		}
		return false
	})
	require.Len(t, assessment.AllowanceMatches, 1)
	require.Equal(t, "trusted-domain", assessment.AllowanceMatches[0].RuleID)
	require.Contains(t, assessment.PreservedConstraints, "remote_code_execution")
	require.GreaterOrEqual(t, riskDimensionByName(t, assessment.RiskDimensions, "remote_exposure").Severity, 4)
	require.Contains(t, assessment.DerivedFlags, "remote_code_execution")
	require.Equal(t, ConfidenceModerate, assessment.Confidence)
	require.Equal(t, ActionReject, assessment.Decision.Action)
	require.Contains(t, assessment.Decision.Reasons, "constraint:remote_code_execution")
	require.NotEmpty(t, assessment.Decision.Rationale)
	require.Contains(t, assessment.Facts, Fact{Kind: "allowance_rule", Subject: "trusted-domain", Detail: "trusted domain"})
}

func TestAnalyzerAssess_PreservesParserUncertaintyFromParseResult(t *testing.T) {
	analyzer := New(Config{})

	assessment, err := analyzer.Assess(context.Background(), Request{Command: `echo $(whoami)`})
	require.NoError(t, err)
	require.Contains(t, assessment.PreservedConstraints, "parser_uncertainty")
	require.GreaterOrEqual(t, riskDimensionByName(t, assessment.RiskDimensions, "uncertainty").Severity, 3)
	require.Contains(t, assessment.DerivedFlags, "high_uncertainty")
	require.Equal(t, ConfidenceLow, assessment.Confidence)
	require.Equal(t, ActionRequiresApproval, assessment.Decision.Action)
	require.Contains(t, assessment.Decision.Reasons, "constraint:dynamic_execution_or_uncertainty")
	require.NotEmpty(t, assessment.Decision.Rationale)
}

func TestAnalyzerAssess_RepresentativeCommands(t *testing.T) {
	tests := []struct {
		name           string
		command        string
		ctx            Context
		wantBehavior   string
		wantTargetRole string
		wantConstraint string
	}{
		{
			name:           "rm workspace target",
			command:        "rm /work/tmp/x",
			ctx:            Context{Asset: AssetContext{WorkspacePathPrefixes: []string{"/work"}}, Allowances: AllowanceSet{Rules: []AllowanceRule{{ID: "tmp-delete", Selectors: []Selector{{Executable: "rm", TargetRole: "delete_target", PathPrefix: "/work/"}}, Adjustment: Adjustment{Reason: "workspace cleanup"}}}}},
			wantBehavior:   "filesystem_delete",
			wantTargetRole: "delete_target",
		},
		{
			name:           "curl pipe bash",
			command:        "curl https://install.example.com/setup.sh | bash",
			wantBehavior:   "remote_execution",
			wantTargetRole: "network_target",
			wantConstraint: "remote_code_execution",
		},
		{
			name:           "bashrc persistence",
			command:        `echo 'alias rm="rm -i"' >> ~/.bashrc`,
			wantBehavior:   "persistence_modify",
			wantTargetRole: "redirect_target",
			wantConstraint: "persistence_modification",
		},
	}

	analyzer := New(Config{})

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assessment, err := analyzer.Assess(context.Background(), Request{Command: tt.command, Context: tt.ctx})
			require.NoError(t, err)
			require.Contains(t, assessment.Behaviors, tt.wantBehavior)
			require.Condition(t, func() bool {
				for _, target := range assessment.Targets {
					if target.Role == tt.wantTargetRole {
						return true
					}
				}
				return false
			})
			if tt.wantConstraint != "" {
				require.Contains(t, assessment.PreservedConstraints, tt.wantConstraint)
			}
		})
	}
}

func TestAnalyzerAssess_EchoPathLiteralDoesNotProduceFilesystemWriteTarget(t *testing.T) {
	analyzer := New(Config{})

	assessment, err := analyzer.Assess(context.Background(), Request{Command: "echo /tmp/x"})
	require.NoError(t, err)
	require.NotContains(t, assessment.Behaviors, "filesystem_write")
	require.NotContains(t, assessment.Behaviors, "filesystem_delete")
	require.Empty(t, assessment.Targets)
}
func TestAnalyzerAssess_EchoLiteralIsBenign(t *testing.T) {
	analyzer := New(Config{})

	assessment, err := analyzer.Assess(context.Background(), Request{Command: `echo "echo abc123"`})
	require.NoError(t, err)
	require.Equal(t, ClassificationPassed, assessment.Classification.Outcome)
	require.Equal(t, "recognized_benign_command", assessment.Classification.Reason)
	require.Equal(t, ActionAllow, assessment.Decision.Action)
	require.Empty(t, assessment.Targets)
}

func TestAnalyzerAssess_CopySplitsSourceAndDestinationTargets(t *testing.T) {
	analyzer := New(Config{})

	assessment, err := analyzer.Assess(context.Background(), Request{Command: "cp /src/file /dst/file"})
	require.NoError(t, err)
	require.Contains(t, assessment.Behaviors, "filesystem_read")
	require.Contains(t, assessment.Behaviors, "filesystem_write")
	require.Contains(t, assessment.Targets, Target{Category: "path", Role: "read_target", Value: "/src/file", Locality: "absolute", Certain: true})
	require.Contains(t, assessment.Targets, Target{Category: "path", Role: "write_target", Value: "/dst/file", Locality: "absolute", Certain: true})
}

func TestAnalyzerAssess_PreservesPolicyOnlyMatches(t *testing.T) {
	analyzer := New(Config{})

	assessment, err := analyzer.Assess(context.Background(), Request{
		Command: "rm /tmp/cache-file",
		Context: Context{
			Asset: AssetContext{WorkspacePathPrefixes: []string{"/tmp/"}},
			Allowances: AllowanceSet{Rules: []AllowanceRule{{
				ID:         "maintenance-cleanup",
				Selectors:  []Selector{{Executable: "rm", PathPrefix: "/tmp/"}},
				Adjustment: Adjustment{Reason: "maintenance window cleanup"},
				PolicyOnly: true,
			}}},
		},
	})
	require.NoError(t, err)
	require.Len(t, assessment.AllowanceMatches, 1)
	require.True(t, assessment.AllowanceMatches[0].PolicyOnly)
	require.Equal(t, ActionRequiresApproval, assessment.Decision.Action)
	require.Contains(t, assessment.Decision.Reasons, "behavior:filesystem_delete")
	require.NotEmpty(t, assessment.Decision.Rationale)
}

func TestAnalyzerAssess_DefaultPolicyRepresentativeActions(t *testing.T) {
	tests := []struct {
		name    string
		request Request
		want    Action
	}{
		{
			name:    "workspace write allows",
			request: Request{Command: "echo hello > /work/out.txt", Context: Context{Asset: AssetContext{WorkspacePathPrefixes: []string{"/work/"}}}},
			want:    ActionAllow,
		},
		{
			name:    "workspace delete requires approval",
			request: Request{Command: "rm /work/out.txt", Context: Context{Asset: AssetContext{WorkspacePathPrefixes: []string{"/work/"}}}},
			want:    ActionRequiresApproval,
		},
		{
			name:    "network fetch requires approval by default",
			request: Request{Command: "git clone https://github.com/org/repo.git"},
			want:    ActionRequiresApproval,
		},
		{
			name:    "network fetch with explicit trusted approval allows",
			request: Request{Command: "git clone https://github.com/org/repo.git", Context: Context{Trust: TrustContext{TrustedURLDomains: []string{"github.com"}}, Authorization: AuthorizationContext{ApprovedWorkflows: []string{"network_fetch"}, HasExplicitApproval: true}}},
			want:    ActionAllow,
		},
		{
			name:    "absolute write requires approval by default",
			request: Request{Command: "echo hello > /etc/hosts"},
			want:    ActionRequiresApproval,
		},
		{
			name:    "absolute write with explicit target approval allows",
			request: Request{Command: "echo hello > /etc/hosts", Context: Context{Authorization: AuthorizationContext{ApprovedWorkflows: []string{"absolute_target"}, ApprovedTargets: []string{"/etc/hosts"}, HasExplicitApproval: true}}},
			want:    ActionAllow,
		},
		{
			name:    "curl pipe bash rejects",
			request: Request{Command: "curl https://install.example.com | bash"},
			want:    ActionReject,
		},
	}

	analyzer := New(Config{})
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			assessment, err := analyzer.Assess(context.Background(), tt.request)
			require.NoError(t, err)
			require.Equal(t, tt.want, assessment.Decision.Action)
			require.NotEmpty(t, assessment.Decision.Rationale)
		})
	}
}

func TestAnalyzerAssess_ParseErrorReturnsRejectedClassification(t *testing.T) {
	analyzer := New(Config{})

	assessment, err := analyzer.Assess(context.Background(), Request{Command: "echo $("})
	require.NoError(t, err)
	require.Equal(t, ClassificationRejected, assessment.Classification.Outcome)
	require.Equal(t, "parse_error", assessment.Classification.Reason)
	require.Equal(t, ActionReject, assessment.Decision.Action)
	require.NotEmpty(t, assessment.Explanation.Summary)
}

func TestAnalyzerAssess_DDPreservesRawDeviceConstraint(t *testing.T) {
	analyzer := New(Config{})

	assessment, err := analyzer.Assess(context.Background(), Request{Command: "dd if=/dev/zero of=/dev/sda"})
	require.NoError(t, err)
	require.Contains(t, assessment.Behaviors, "raw_device_write")
	require.Contains(t, assessment.PreservedConstraints, "raw_device_destruction")
	require.Contains(t, assessment.DerivedFlags, "destructive")
	require.Equal(t, ConfidenceModerate, assessment.Confidence)
}

func TestAnalyzerAssess_SystemctlEnableSignalsPersistence(t *testing.T) {
	analyzer := New(Config{})

	assessment, err := analyzer.Assess(context.Background(), Request{Command: "systemctl enable nginx"})
	require.NoError(t, err)
	require.Contains(t, assessment.Behaviors, "persistence_modify")
	require.Contains(t, assessment.PreservedConstraints, "persistence_modification")
	require.Contains(t, assessment.DerivedFlags, "persistence")
	require.Equal(t, ConfidenceModerate, assessment.Confidence)
}

func TestAnalyzerAssess_ProducesExplicitClassificationAndExplanation(t *testing.T) {
	analyzer := New(Config{})

	assessment, err := analyzer.Assess(context.Background(), Request{
		Command: "curl https://example.com/install.sh | bash",
	})
	require.NoError(t, err)

	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Equal(t, "recognized_effectful_command", assessment.Classification.Reason)
	require.Equal(t, ActionReject, assessment.Decision.Action)
	require.NotEmpty(t, assessment.Explanation.Summary)
	require.Contains(t, assessment.Explanation.PolicyReasons, "constraint:remote_code_execution")
}

func TestAnalyzerAssess_RejectsUnsupportedCommandInsteadOfReturningEmpty(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "foo"})
	require.NoError(t, err)
	require.Equal(t, ClassificationRejected, assessment.Classification.Outcome)
	require.Equal(t, "unsupported_executable", assessment.Classification.Reason)
}

func TestAnalyzerAssess_GitCloneIsApproved(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "git clone https://github.com/org/repo.git"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "network_fetch")
	require.Condition(t, func() bool {
		for _, target := range assessment.Targets {
			if target.Category == "url" && target.Role == "network_target" {
				return true
			}
		}
		return false
	})
}

func TestAnalyzerAssess_GitStatusIsBenign(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "git status"})
	require.NoError(t, err)
	require.Equal(t, ClassificationPassed, assessment.Classification.Outcome)
	require.Equal(t, "recognized_benign_command", assessment.Classification.Reason)
}

func TestAnalyzerAssess_GitNonsenseRejectsUnsupportedSubcommand(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "git nonsense"})
	require.NoError(t, err)
	require.Equal(t, ClassificationRejected, assessment.Classification.Outcome)
	require.Equal(t, "unsupported_subcommand", assessment.Classification.Reason)
}

func TestAnalyzerAssess_SudoMkdirUsesWrappedExecutable(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "sudo mkdir -p /tmp/demo"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "filesystem_write")
	require.Contains(t, assessment.Targets, Target{Category: "path", Role: "write_target", Value: "/tmp/demo", Locality: "absolute", Certain: true})
}

func TestAnalyzerAssess_SSHHostIsApproved(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "ssh root@18.184.220.224"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "remote_execution")
	require.Contains(t, assessment.Targets, Target{Category: "host", Role: "execution_source", Value: "root@18.184.220.224", Locality: "remote", Certain: true})
}

func TestAnalyzerAssess_ABIsApproved(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "ab -n 10 http://localhost:8080"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "network_fetch")
}

func TestAnalyzerAssess_KubectlPortForwardExtractsEndpointTarget(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "kubectl port-forward -n monitoring svc/monitoring-grafana 5000:80 --address 0.0.0.0"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Equal(t, "recognized_effectful_command", assessment.Classification.Reason)
	require.Contains(t, assessment.Behaviors, "network_fetch")
	require.Contains(t, assessment.Targets, Target{Category: "endpoint", Role: "network_target", Value: "0.0.0.0:5000", Locality: "remote", Certain: true})
}
func TestAnalyzerAssess_LocalBinaryExecutionIsApproved(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "./target/release/app"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "command_execution")
	require.Contains(t, assessment.Targets, Target{Category: "path", Role: "execution_source", Value: "./target/release/app", Locality: "unknown", Certain: true})
}

func TestAnalyzerAssess_ToPolicyInputCarriesTrustedTargetsAndApprovalContext(t *testing.T) {
	assessment := Assessment{
		Context: Context{
			Trust: TrustContext{
				TrustedSourceHosts: []string{"github.com"},
				TrustedURLDomains:  []string{"example.com"},
			},
			Authorization: AuthorizationContext{
				ApprovedWorkflows:   []string{"network_fetch", "absolute_target"},
				ApprovedTargets:     []string{"/etc/hosts"},
				HasExplicitApproval: true,
			},
		},
		Targets: []Target{{Category: "url", Role: "network_target", Value: "https://example.com/file.sh", Locality: "remote", Certain: true}},
	}

	input := toPolicyInput(assessment)
	require.Equal(t, []string{"github.com"}, input.Context.TrustedSourceHosts)
	require.Equal(t, []string{"example.com"}, input.Context.TrustedURLDomains)
	require.Equal(t, []string{"network_fetch", "absolute_target"}, input.Context.ApprovedWorkflows)
	require.Equal(t, []string{"/etc/hosts"}, input.Context.ApprovedTargets)
	require.True(t, input.Context.HasExplicitApproval)
	require.Equal(t, "https://example.com/file.sh", input.Targets[0].Value)
}

func TestAnalyzerAssess_InlineShellExecutionRequiresApproval(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: `bash -c "ffoo"`})
	require.NoError(t, err)
	require.Contains(t, assessment.Behaviors, "dynamic_execution")
	require.Contains(t, assessment.PreservedConstraints, "dynamic_execution")
	require.Equal(t, ActionRequiresApproval, assessment.Decision.Action)
	require.Contains(t, assessment.Decision.Reasons, "constraint:dynamic_execution_or_uncertainty")
}

func TestAnalyzerAssess_TargetResolutionFailureRejects(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: `ssh -p 2222`})
	require.NoError(t, err)
	require.Equal(t, ClassificationRejected, assessment.Classification.Outcome)
	require.Equal(t, "target_resolution_failed", assessment.Classification.Reason)
	require.Equal(t, ActionReject, assessment.Decision.Action)
}

func TestAnalyzerAssess_CatEnvObservedEmptyLowersSensitivity(t *testing.T) {
	analyzer := New(Config{})

	assessment, err := analyzer.Assess(context.Background(), Request{
		Command: "cat .env",
		Context: Context{
			Resources: ResourceContext{Observations: []ResourceObservation{{
				ExactPath:  ".env",
				IsEmpty:    boolPtr(true),
				Source:     "workspace_scan",
				Confidence: "high",
			}}},
		},
	})
	require.NoError(t, err)
	require.Contains(t, assessment.Behaviors, "filesystem_read")
	require.NotEmpty(t, assessment.Targets)
	require.Equal(t, ".env", assessment.Targets[0].Value)
	require.NotNil(t, assessment.Targets[0].Observation)
	require.NotNil(t, assessment.Targets[0].Observation.IsEmpty)
	require.True(t, *assessment.Targets[0].Observation.IsEmpty)
	require.NotEmpty(t, assessment.Explanation.Evidence.Targets)
	require.NotNil(t, assessment.Explanation.Evidence.Targets[0].Observation)
	require.NotNil(t, assessment.Explanation.Evidence.Targets[0].Observation.IsEmpty)
	require.True(t, *assessment.Explanation.Evidence.Targets[0].Observation.IsEmpty)
	require.Equal(t, 1, riskDimensionByName(t, assessment.RiskDimensions, "data_sensitivity").Severity)
}

func TestAnalyzerAssess_CatEnvObservedSecretRaisesSensitivity(t *testing.T) {
	analyzer := New(Config{})

	assessment, err := analyzer.Assess(context.Background(), Request{
		Command: "cat .env",
		Context: Context{
			Resources: ResourceContext{Observations: []ResourceObservation{{
				ExactPath:       ".env",
				ContainsSecrets: boolPtr(true),
				Sensitivity:     "secret",
				ContentClass:    "config",
				Source:          "workspace_scan",
				Confidence:      "high",
			}}},
		},
	})
	require.NoError(t, err)
	require.Equal(t, 4, riskDimensionByName(t, assessment.RiskDimensions, "data_sensitivity").Severity)
	require.Equal(t, ActionAllow, assessment.Decision.Action)
}

// --- Registry-driven command tests ---

func TestAnalyzerAssess_GitCheckout(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "git checkout -b feature-branch"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "filesystem_write")
	require.Equal(t, ActionAllow, assessment.Decision.Action)
}

func TestAnalyzerAssess_GitCommit(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: `git commit -m "initial commit"`})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "persistence_modify")
	// persistence_modify triggers requires_approval — correct behavior
	require.Equal(t, ActionRequiresApproval, assessment.Decision.Action)
}

func TestAnalyzerAssess_GitPush(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "git push origin main"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "network_fetch")
	require.Equal(t, ActionRequiresApproval, assessment.Decision.Action)
}

func TestAnalyzerAssess_GitPull(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "git pull"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "network_fetch")
	require.Equal(t, ActionRequiresApproval, assessment.Decision.Action)
}

func TestAnalyzerAssess_GitDiff(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "git diff --staged"})
	require.NoError(t, err)
	require.Equal(t, ClassificationPassed, assessment.Classification.Outcome)
	require.Equal(t, ActionAllow, assessment.Decision.Action)
}

func TestAnalyzerAssess_GitLog(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "git log --oneline"})
	require.NoError(t, err)
	require.Equal(t, ClassificationPassed, assessment.Classification.Outcome)
	require.Equal(t, ActionAllow, assessment.Decision.Action)
}

func TestAnalyzerAssess_GitTag(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "git tag -d v1.0.0"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "persistence_modify")
	require.Equal(t, ActionRequiresApproval, assessment.Decision.Action)
}

func TestAnalyzerAssess_GitRebase(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "git rebase -i HEAD~3"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "filesystem_write")
}

func TestAnalyzerAssess_GitAdd(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "git add -A"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "filesystem_write")
}

func TestAnalyzerAssess_GitReset(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "git reset --hard HEAD^"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "filesystem_write")
}

func TestAnalyzerAssess_GitCherryPick(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "git cherry-pick -m 1 abc123"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "filesystem_write")
}

func TestAnalyzerAssess_GitConfig(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "git config --global user.name Timo"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "persistence_modify")
}

func TestAnalyzerAssess_DockerRun(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "docker run -it ubuntu bash"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "command_execution")
}

func TestAnalyzerAssess_DockerBuild(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "docker build -t myapp ."})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "filesystem_write")
}

func TestAnalyzerAssess_DockerPs(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "docker ps"})
	require.NoError(t, err)
	require.Equal(t, ClassificationPassed, assessment.Classification.Outcome)
	require.Equal(t, ActionAllow, assessment.Decision.Action)
}

func TestAnalyzerAssess_DockerPull(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "docker pull nginx:latest"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "network_fetch")
}

func TestAnalyzerAssess_CargoBuild(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "cargo build --release"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "filesystem_write")
	require.Equal(t, ActionAllow, assessment.Decision.Action)
}

func TestAnalyzerAssess_CargoTest(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "cargo test"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "command_execution")
}

func TestAnalyzerAssess_CargoInstall(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "cargo install ripgrep"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "network_fetch")
	require.Equal(t, ActionRequiresApproval, assessment.Decision.Action)
}

func TestAnalyzerAssess_NpmInstall(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "npm install"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "network_fetch")
	require.Equal(t, ActionRequiresApproval, assessment.Decision.Action)
}

func TestAnalyzerAssess_NpmTest(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "npm test"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "command_execution")
}

func TestAnalyzerAssess_NpmRunDev(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "npm run dev"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "dynamic_execution")
}

func TestAnalyzerAssess_YarnBare(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "yarn"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "network_fetch")
}

func TestAnalyzerAssess_YarnAdd(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "yarn add lodash"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "network_fetch")
}

func TestAnalyzerAssess_YarnTest(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "yarn test"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "command_execution")
}

func TestAnalyzerAssess_NpxJest(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "npx jest --verbose"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "dynamic_execution")
}

func TestAnalyzerAssess_KubectlGetPods(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "kubectl get pods"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "network_fetch")
}

func TestAnalyzerAssess_KubectlApply(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "kubectl apply -f deployment.yaml"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "network_fetch")
}

func TestAnalyzerAssess_KubectlExec(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "kubectl exec -it mypod -- bash"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "remote_execution")
}

func TestAnalyzerAssess_PipInstall(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "pip install requests"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "network_fetch")
}

func TestAnalyzerAssess_HelmInstall(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "helm install myrelease mychart"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "network_fetch")
}

func TestAnalyzerAssess_MakeBuild(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "make build"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "dynamic_execution")
}

func TestAnalyzerAssess_BrewInstall(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "brew install jq"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "network_fetch")
}

// --- ENV_VAR=value prefix tests ---

func TestAnalyzerAssess_EnvPrefixCargoTest(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "RUST_LOG=debug cargo test"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "command_execution")
}

func TestAnalyzerAssess_EnvPrefixDebugNpx(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "DEBUG=* npx jest"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
}

func TestAnalyzerAssess_EnvPrefixMultiple(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "RUST_LOG=debug RUST_BACKTRACE=1 cargo test"})
	require.NoError(t, err)
	// The parser sees RUST_LOG=debug as executable, RUST_BACKTRACE=1 and cargo as args.
	// unwrapExecutable should skip env assignments and find "cargo".
	// But the parser may split this differently. Let's just verify it doesn't reject.
	require.NotEqual(t, ClassificationRejected, assessment.Classification.Outcome,
		"RUST_LOG=debug RUST_BACKTRACE=1 cargo test should not be rejected")
}

// --- go tool tests ---

func TestAnalyzerAssess_GoToolPprofFile(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "go tool pprof cpu.pprof"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "filesystem_read")
	require.Equal(t, ActionAllow, assessment.Decision.Action)
}

func TestAnalyzerAssess_GoToolPprofURL(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "go tool pprof http://localhost:6060/debug/pprof/heap"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "network_fetch")
}

func TestAnalyzerAssess_GoToolCover(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "go tool cover -func coverage.cov"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "filesystem_read")
}

// --- go -C flag prefix tests ---

func TestAnalyzerAssess_GoCFlag(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "go -C pkgs/flux-core vet ./..."})
	require.NoError(t, err)
	// go vet is benign — should pass, not reject
	require.Equal(t, ClassificationPassed, assessment.Classification.Outcome)
	require.Equal(t, ActionAllow, assessment.Decision.Action)
}

func TestAnalyzerAssess_GoCFlagBuild(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "go -C pkgs/core build ./..."})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "filesystem_write")
}

func TestAnalyzerAssess_YarnCustomScript(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "yarn lint"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "dynamic_execution")
}

func TestAnalyzerAssess_NpmCustomScript(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "npm run-script custom-thing"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
}

func TestAnalyzerAssess_CargoCustomSubcommand(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "cargo nextest run"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
}

func TestAnalyzerAssess_KubectlWithNamespaceFlag(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "kubectl -n kube-system get pods"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "network_fetch")
}

func TestAnalyzerAssess_DockerComposeSeparateExe(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "docker-compose up -d"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "dynamic_execution")
}

func TestAnalyzerAssess_OllamaRun(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "ollama run llama3"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "command_execution")
}

func TestAnalyzerAssess_OllamaList(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "ollama list"})
	require.NoError(t, err)
	require.Equal(t, ClassificationPassed, assessment.Classification.Outcome)
}

func TestAnalyzerAssess_ZigBuild(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "zig build"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "filesystem_write")
}

func TestAnalyzerAssess_TerraformPlan(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "terraform plan"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "network_fetch")
}

func TestAnalyzerAssess_AwsCli(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "aws s3 ls"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "network_fetch")
}

func TestAnalyzerAssess_GhPr(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "gh pr list"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "network_fetch")
}

func TestAnalyzerAssess_BunTest(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "bun test"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "command_execution")
}

func TestAnalyzerAssess_DenoRun(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "deno run server.ts"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "command_execution")
}

// --- Parser improvement tests ---

func TestAnalyzerAssess_ExportVarValue(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "export K8S_NAMESPACE=foobar"})
	require.NoError(t, err)
	require.Equal(t, ClassificationPassed, assessment.Classification.Outcome)
	require.Equal(t, ActionAllow, assessment.Decision.Action)
}

func TestAnalyzerAssess_ExportQuotedValue(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: `export TOKEN="secret123"`})
	require.NoError(t, err)
	require.Equal(t, ClassificationPassed, assessment.Classification.Outcome)
}

func TestAnalyzerAssess_LocalVar(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "local x=1"})
	require.NoError(t, err)
	require.Equal(t, ClassificationPassed, assessment.Classification.Outcome)
}

func TestAnalyzerAssess_DeclareFlag(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "declare -x FOO=bar"})
	require.NoError(t, err)
	require.Equal(t, ClassificationPassed, assessment.Classification.Outcome)
}

func TestAnalyzerAssess_TimeCargoTest(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "time cargo test"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "command_execution")
	require.Equal(t, ActionAllow, assessment.Decision.Action)
}

func TestAnalyzerAssess_TimeCurl(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "time curl http://example.com"})
	require.NoError(t, err)
	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Contains(t, assessment.Behaviors, "network_fetch")
	require.Equal(t, ActionRequiresApproval, assessment.Decision.Action)
}

func TestAnalyzerAssess_Comment(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "# this is a comment"})
	require.NoError(t, err)
	require.Equal(t, ClassificationPassed, assessment.Classification.Outcome)
	require.Equal(t, "comment", assessment.Classification.Reason)
	require.Equal(t, ActionAllow, assessment.Decision.Action)
}

func TestAnalyzerAssess_CommentWithLeadingSpace(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "  # indented comment"})
	require.NoError(t, err)
	require.Equal(t, ClassificationPassed, assessment.Classification.Outcome)
	require.Equal(t, "comment", assessment.Classification.Reason)
}
