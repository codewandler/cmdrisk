package cmdrisk

import (
	"context"
	"strings"

	"github.com/codewandler/cmdrisk/internal/analysis"
	"github.com/codewandler/cmdrisk/internal/classification"
	"github.com/codewandler/cmdrisk/internal/explain"
	internalparse "github.com/codewandler/cmdrisk/internal/parse"
)

type Analyzer struct {
	policy Decider
}

type Config struct {
	Policy Decider
}

// New constructs an Analyzer with the given configuration, or DefaultPolicy if none is provided.
func New(cfg Config) *Analyzer {
	policy := cfg.Policy
	if policy == nil {
		policy = DefaultPolicy()
	}
	return &Analyzer{policy: policy}
}

func (a *Analyzer) Assess(ctx context.Context, req Request) (Assessment, error) {
	_ = ctx

	// Skip comments — they are not commands
	if trimmed := strings.TrimSpace(req.Command); strings.HasPrefix(trimmed, "#") {
		return Assessment{
			Command: req.Command,
			Context: req.Context,
			Classification: Classification{
				Outcome:      ClassificationPassed,
				Reason:       "comment",
				ParseOK:      true,
				CoverageState: "benign",
			},
			Decision: Decision{
				Action:    ActionAllow,
				Rationale: "shell comment — no command to assess",
			},
			Explanation: Explanation{
				Summary:    "shell comment — no command to assess",
				Confidence: ConfidenceHigh,
			},
		}, nil
	}

	analysisCtx := toAnalysisContext(req.Context)
	parseResult, parseErr := internalparse.Command(req.Command, req.Command)
	if parseErr != nil {
		assessment := Assessment{
			Command:        req.Command,
			Context:        req.Context,
			Classification: mapClassification(classification.Evaluate(classification.Input{ParseOK: false}), false, "", ""),
			Decision: Decision{
				Action:    ActionReject,
				Reasons:   []string{"constraint:dynamic_execution_or_uncertainty", "parse_error"},
				Rationale: "rejected because the command could not be parsed safely",
			},
		}
		assessment.Explanation = Explanation{
			Summary:       assessment.Decision.Rationale,
			PolicyReasons: append([]string(nil), assessment.Decision.Reasons...),
			Confidence:    ConfidenceLow,
		}
		return assessment, nil
	}

	snapshot, err := analysis.Build(parseResult, analysisCtx, toModelAllowanceSet(req.Context.Allowances))
	if err != nil {
		assessment := Assessment{
			Command:        req.Command,
			Context:        req.Context,
			Classification: mapClassification(classification.Result{Outcome: classification.OutcomeRejected, Reason: "analysis_error"}, true, "", ""),
			Decision: Decision{
				Action:    ActionError,
				Reasons:   []string{"analysis_error"},
				Rationale: "errored because the command analysis pipeline failed",
			},
		}
		assessment.Explanation = Explanation{
			Summary:       assessment.Decision.Rationale,
			PolicyReasons: append([]string(nil), assessment.Decision.Reasons...),
			Confidence:    ConfidenceLow,
		}
		return assessment, nil
	}

	assessment := Assessment{
		Command:              req.Command,
		Context:              req.Context,
		Classification:       mapClassification(classification.Evaluate(classificationInput(snapshot, true)), true, snapshot.PrimaryExecutable, snapshot.Subcommand),
		Expansion:            mapExpansion(snapshot.Expansion),
		Facts:                mapFacts(snapshot.Facts),
		Behaviors:            mapBehaviors(snapshot.Behaviors),
		Targets:              mapTargets(snapshot.Targets),
		AllowanceMatches:     mapAllowanceMatches(snapshot.AllowanceMatches),
		PreservedConstraints: mapConstraints(snapshot.PreservedConstraints),
		RiskDimensions:       mapRiskDimensions(snapshot.RiskDimensions),
		DerivedFlags:         append([]string(nil), snapshot.DerivedFlags...),
		Confidence:           Confidence(snapshot.Confidence),
	}
	assessment.Decision = decisionForClassification(assessment.Classification, a.policy.Decide(assessment))
	assessment.Explanation = mapExplanation(explain.Build(explain.Input{
		Facts:                snapshot.Facts,
		Behaviors:            snapshot.Behaviors,
		Targets:              snapshot.Targets,
		PreservedConstraints: snapshot.PreservedConstraints,
		DerivedFlags:         snapshot.DerivedFlags,
		Confidence:           snapshot.Confidence,
		Dimensions:           snapshot.RiskDimensions,
		Decision: explain.DecisionInput{
			Action:    string(assessment.Decision.Action),
			Reasons:   append([]string(nil), assessment.Decision.Reasons...),
			Rationale: assessment.Decision.Rationale,
		},
	}))
	return assessment, nil
}

func decisionForClassification(classification Classification, fallback Decision) Decision {
	if classification.Reason == "analysis_error" {
		return Decision{Action: ActionError, Reasons: []string{"analysis_error"}, Rationale: "errored because the command analysis pipeline failed"}
	}
	if classification.Outcome == ClassificationRejected {
		switch classification.Reason {
		case "high_uncertainty":
			if fallback.Action != ActionAllow {
				return fallback
			}
			return Decision{Action: ActionRequiresApproval, Reasons: []string{"high_uncertainty"}, Rationale: "approval required because the command could not be classified with high confidence"}
		case "parse_error":
			return Decision{Action: ActionReject, Reasons: []string{"parse_error"}, Rationale: "rejected because the command could not be parsed safely"}
		default:
			return Decision{Action: ActionReject, Reasons: []string{classification.Reason}, Rationale: "rejected because the command could not be classified safely"}
		}
	}
	return fallback
}
