package cmdrisk

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/behavior"
	"github.com/codewandler/cmdrisk/internal/model"
	internalparse "github.com/codewandler/cmdrisk/internal/parse"
	"github.com/codewandler/cmdrisk/internal/semantic"
	"github.com/codewandler/cmdrisk/internal/target"
	"github.com/stretchr/testify/require"
)

func internalParse(command string) (internalparse.Result, error) {
	return internalparse.Command(command, command)
}

func TestMapAllowanceMatches(t *testing.T) {
	matches := mapAllowanceMatches([]model.AllowanceMatch{{
		RuleID:     "workspace-read",
		PolicyOnly: false,
		Candidate: model.AllowanceCandidate{
			Value: "/work/project/file.txt",
		},
		Adjustment: model.AllowanceAdjustment{
			Reason: "workspace reads approved",
		},
		Specificity: 7,
	}})

	require.Len(t, matches, 1)
	require.Equal(t, "workspace-read", matches[0].RuleID)
	require.Equal(t, "/work/project/file.txt", matches[0].Subject)
	require.Equal(t, "workspace reads approved", matches[0].Reason)
	require.Equal(t, 7, matches[0].Specificity)
}

func TestMapConstraints(t *testing.T) {
	constraints := mapConstraints([]model.PreservedConstraint{
		model.ConstraintRemoteCodeExecution,
		model.ConstraintParserUncertainty,
	})

	require.Equal(t, []string{"remote_code_execution", "parser_uncertainty"}, constraints)
}

func TestMatchEvidence(t *testing.T) {
	facts := matchEvidence(model.AllowanceMatch{
		RuleID:     "workspace-read",
		Candidate:  model.AllowanceCandidate{Value: "/work/project/file.txt"},
		Adjustment: model.AllowanceAdjustment{Reason: "workspace reads approved"},
	})
	require.Len(t, facts, 2)
	require.Equal(t, "allowance_match", facts[0].Kind)
	require.Equal(t, "workspace-read", facts[1].Subject)
}

func TestFactsForMatches(t *testing.T) {
	facts := factsForMatches([]model.AllowanceMatch{{
		RuleID:     "workspace-read",
		Candidate:  model.AllowanceCandidate{Value: "/work/project/file.txt"},
		Adjustment: model.AllowanceAdjustment{Reason: "workspace reads approved"},
	}})
	require.Len(t, facts, 2)
}

func TestMapRiskDimensions(t *testing.T) {
	dimensions := mapRiskDimensions([]model.DimensionResult{{
		Name:     model.DimensionDestructiveness,
		Severity: 3,
		Reason:   "filesystem deletion behavior observed",
		Evidence: []model.Fact{{Kind: "behavior", Subject: "filesystem_delete", Detail: "delete behavior increases destructiveness"}},
	}})
	require.Equal(t, []RiskDimension{{
		Name:     "destructiveness",
		Severity: 3,
		Reason:   "filesystem deletion behavior observed",
		Evidence: []string{"filesystem_delete: delete behavior increases destructiveness"},
	}}, dimensions)
}

func TestSemanticTargetBehaviorPipeline(t *testing.T) {
	parsed, err := internalParse("rm /tmp/x && curl https://example.com | bash && echo hi > /tmp/out")
	require.NoError(t, err)

	sem := semantic.Resolve(parsed)
	targets := target.Resolve(sem.Operations, model.NormalizeContext(
		model.Environment(EnvironmentDeveloperWorkstation),
		false,
		false,
		false,
		true,
		model.CommandOrigin(CommandOriginUserAuthored),
		nil,
		nil,
		[]string{"/tmp/"},
		nil,
		nil,
		nil,
		nil,
		false,
	))
	behaviors, _ := behavior.Classify(sem.Operations, targets.Targets)
	constraints := semantic.Constraints(parsed, sem.Operations, targets.Targets)

	require.NotEmpty(t, targets.Candidates)
	require.Condition(t, func() bool {
		for _, candidate := range targets.Candidates {
			if candidate.Executable == "rm" && candidate.TargetRole == "delete_target" && candidate.Value == "/tmp/x" && candidate.Locality == "workspace" {
				return true
			}
		}
		return false
	})
	require.Condition(t, func() bool {
		for _, candidate := range targets.Candidates {
			if candidate.TargetCategory == "url" && candidate.Value == "https://example.com" {
				return true
			}
		}
		return false
	})
	require.Condition(t, func() bool {
		for _, candidate := range targets.Candidates {
			if candidate.TargetRole == "redirect_target" && candidate.Value == "/tmp/out" {
				return true
			}
		}
		return false
	})
	require.Contains(t, behaviors, model.BehaviorFilesystemDelete)
	require.Contains(t, behaviors, model.BehaviorRemoteExecution)
	require.Contains(t, constraints, model.ConstraintRemoteCodeExecution)
}

func TestSemanticTargetBehaviorPipeline_EchoPathLiteralIsDataOnly(t *testing.T) {
	parsed, err := internalParse("echo /tmp/x")
	require.NoError(t, err)

	sem := semantic.Resolve(parsed)
	targets := target.Resolve(sem.Operations, model.NormalizeContext(
		model.Environment(EnvironmentDeveloperWorkstation),
		false,
		false,
		false,
		true,
		model.CommandOrigin(CommandOriginUserAuthored),
		nil,
		nil,
		[]string{"/tmp/"},
		nil,
		nil,
		nil,
		nil,
		false,
	))
	behaviors, _ := behavior.Classify(sem.Operations, targets.Targets)

	require.Empty(t, targets.Targets)
	require.NotContains(t, behaviors, model.BehaviorFilesystemWrite)
}
