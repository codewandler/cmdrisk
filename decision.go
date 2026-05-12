package cmdrisk

import (
	"github.com/codewandler/cmdrisk/internal/analysis"
	"github.com/codewandler/cmdrisk/internal/classification"
	"github.com/codewandler/cmdrisk/internal/cmdinfo"
	"github.com/codewandler/cmdrisk/internal/explain"
	internalpolicy "github.com/codewandler/cmdrisk/internal/policy"
)

type Action string

const (
	ActionAllow            Action = "allow"
	ActionRequiresApproval Action = "requires_approval"
	ActionReject           Action = "reject"
	ActionError            Action = "error"
)

type Decision struct {
	Action    Action   `json:"action"`
	Reasons   []string `json:"reasons,omitempty"`
	Rationale string   `json:"rationale,omitempty"`
}

type Decider interface {
	Decide(Assessment) Decision
}

type defaultPolicy struct{}

// DefaultPolicy returns the default decision policy for risk assessment.
func DefaultPolicy() Decider {
	return defaultPolicy{}
}

func (defaultPolicy) Decide(a Assessment) Decision {
	return mapPolicyResult(internalpolicy.Evaluate(toPolicyInput(a)))
}

func toPolicyInput(a Assessment) internalpolicy.Input {
	targets := make([]internalpolicy.TargetSignal, 0, len(a.Targets))
	for _, target := range a.Targets {
		targets = append(targets, internalpolicy.TargetSignal{
			Category: target.Category,
			Role:     target.Role,
			Value:    target.Value,
			Locality: target.Locality,
			Certain:  target.Certain,
		})
	}
	return internalpolicy.Input{
		Context:              toAnalysisContext(a.Context),
		Behaviors:            append([]string(nil), a.Behaviors...),
		Targets:              targets,
		PreservedConstraints: append([]string(nil), a.PreservedConstraints...),
		PolicyOnlyRuleIDs:    policyOnlyRuleIDs(a.AllowanceMatches),
	}
}

func mapPolicyResult(result internalpolicy.Result) Decision {
	decision := Decision{Reasons: append([]string(nil), result.Reasons...), Rationale: result.Rationale}
	switch result.Action {
	case internalpolicy.ActionAllow, internalpolicy.ActionAllowWithNote:
		decision.Action = ActionAllow
	case internalpolicy.ActionWarn, internalpolicy.ActionRequireConfirmation, internalpolicy.ActionRequireApproval, internalpolicy.ActionSandboxOnly:
		decision.Action = ActionRequiresApproval
	case internalpolicy.ActionBlock:
		decision.Action = ActionReject
	default:
		decision.Action = ActionError
		decision.Reasons = append(decision.Reasons, "internal:unknown_policy_action")
		if decision.Rationale == "" {
			decision.Rationale = "errored because the internal policy engine returned an unknown action"
		}
	}
	return decision
}

func mapClassification(result classification.Result, parseOK bool, primaryExecutable, subcommand string) Classification {
	coverageState := "unsupported"
	switch result.Outcome {
	case classification.OutcomeApproved:
		coverageState = "covered"
	case classification.OutcomePassed:
		coverageState = "benign"
	case classification.OutcomeRejected:
		if result.Reason == "parse_error" {
			coverageState = "parse_failed"
		}
	}
	return Classification{
		Outcome:           ClassificationOutcome(result.Outcome),
		Reason:            result.Reason,
		PrimaryExecutable: primaryExecutable,
		Subcommand:        subcommand,
		ParseOK:           parseOK,
		CoverageState:     coverageState,
	}
}

func mapExplanation(out explain.Output) Explanation {
	return Explanation{
		Summary:       out.Summary,
		PolicyReasons: append([]string(nil), out.PolicyReasons...),
		DerivedFlags:  append([]string(nil), out.DerivedFlags...),
		Confidence:    Confidence(out.Confidence),
		Dimensions:    mapExplanationDimensions(out.Dimensions),
		Evidence: EvidenceBundle{
			Facts:       mapFacts(out.Facts),
			Behaviors:   mapBehaviors(out.Behaviors),
			Constraints: append([]string(nil), out.Constraints...),
			Targets:     mapTargets(out.Targets),
		},
	}
}

func mapExplanationDimensions(items []explain.Dimension) []DimensionReport {
	out := make([]DimensionReport, 0, len(items))
	for _, item := range items {
		if item.Severity == 0 {
			continue
		}
		out = append(out, DimensionReport{
			Name:     item.Name,
			Severity: item.Severity,
			Reason:   item.Reason,
			Evidence: append([]string(nil), item.Evidence...),
		})
	}
	return out
}

func classificationInput(snapshot analysis.Snapshot, parseOK bool) classification.Input {
	constraints := make([]string, 0, len(snapshot.PreservedConstraints))
	for _, constraint := range snapshot.PreservedConstraints {
		constraints = append(constraints, string(constraint))
	}

	// When a task runner expansion succeeded, classification should reflect
	// the expanded content, not the runner executable itself.
	expanded := snapshot.Expansion != nil && !snapshot.Expansion.Uncertain && len(snapshot.Expansion.Commands) > 0

	return classification.Input{
		ParseOK:           parseOK,
		PrimaryExecutable: snapshot.PrimaryExecutable,
		Subcommand:        snapshot.Subcommand,
		Operations:        len(snapshot.Operations),
		Targets:           len(snapshot.Targets),
		Behaviors:         len(snapshot.Behaviors),
		Constraints:       constraints,
		KnownBenign:       analysis.IsKnownBenignCommand(snapshot.PrimaryExecutable, snapshot.Subcommand),
		KnownUnsupported:  isKnownUnsupported(snapshot),
		Expanded:          expanded,
	}
}

func isKnownUnsupported(snapshot analysis.Snapshot) bool {
	if snapshot.PrimaryExecutable == "" || snapshot.Subcommand == "" {
		return false
	}
	// Registry-driven: if the executable is registered, an unrecognized
	// subcommand is "known unsupported".
	if cmdinfo.IsRegistered(snapshot.PrimaryExecutable) {
		return !cmdinfo.SupportsSubcommand(snapshot.PrimaryExecutable, snapshot.Subcommand)
	}
	return false
}

func policyOnlyRuleIDs(matches []AllowanceMatch) []string {
	out := make([]string, 0)
	for _, match := range matches {
		if match.PolicyOnly {
			out = append(out, match.RuleID)
		}
	}
	return out
}
