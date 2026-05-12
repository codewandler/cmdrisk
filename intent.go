package cmdrisk

import (
	"context"

	"github.com/codewandler/cmdrisk/internal/analysis"
	"github.com/codewandler/cmdrisk/internal/classification"
	"github.com/codewandler/cmdrisk/internal/explain"
)

// IntentRequest describes pre-resolved tool operations for risk assessment.
// Unlike Request (which parses a shell command string), IntentRequest accepts
// already-known operations — suitable for structured tools where the semantics
// are determined from typed parameters (file paths, URLs, etc.).
//
// The same Context, allowance, and policy machinery applies. The only
// difference is that the shell parser and semantic resolver are skipped.
type IntentRequest struct {
	Context    Context            `json:"context"`
	Operations []IntentOperation  `json:"operations"`
}

// IntentOperation is a single pre-resolved operation a tool will perform.
type IntentOperation struct {
	// Behavior is the semantic action: "filesystem_read", "filesystem_write",
	// "filesystem_delete", "network_fetch", "network_write",
	// "persistence_modify", "raw_device_write", "command_execution".
	Behavior string `json:"behavior"`

	// Target is the concrete resource identifier: file path, URL, hostname.
	Target string `json:"target"`

	// Role is the target's role in the operation: "read_target", "write_target",
	// "delete_target", "network_target", etc. Optional — auto-derived from Behavior.
	Role string `json:"role,omitempty"`

	// Category is the target type: "path", "url", "host", "device", "repo_remote",
	// "endpoint", "environment". Optional — auto-detected from Target value.
	Category string `json:"category,omitempty"`

	// Certain indicates whether this operation is definitely happening (true)
	// or inferred/conditional (false).
	Certain bool `json:"certain"`
}

// AssessIntent evaluates pre-resolved tool operations against the full risk
// and policy pipeline. It produces the same Assessment as Assess, but skips
// shell parsing — the caller already knows what the tool will do.
//
// This is the entry point for structured tools (file editors, web fetchers,
// git operations) that have typed parameters and deterministic semantics.
func (a *Analyzer) AssessIntent(ctx context.Context, req IntentRequest) (Assessment, error) {
	_ = ctx

	analysisCtx := toAnalysisContext(req.Context)

	// Convert public IntentOperation → internal analysis.IntentOperation.
	ops := make([]analysis.IntentOperation, 0, len(req.Operations))
	for _, op := range req.Operations {
		ops = append(ops, analysis.IntentOperation{
			Behavior: op.Behavior,
			Target:   op.Target,
			Role:     op.Role,
			Category: op.Category,
			Certain:  op.Certain,
		})
	}

	snapshot, err := analysis.BuildFromIntent(ops, analysisCtx, toModelAllowanceSet(req.Context.Allowances))
	if err != nil {
		return Assessment{
			Context: req.Context,
			Classification: mapClassification(classification.Result{
				Outcome: classification.OutcomeRejected,
				Reason:  "analysis_error",
			}, true, "", ""),
			Decision: Decision{
				Action:    ActionError,
				Reasons:   []string{"analysis_error"},
				Rationale: "errored because the intent analysis pipeline failed",
			},
			Explanation: Explanation{
				Summary:       "errored because the intent analysis pipeline failed",
				PolicyReasons: []string{"analysis_error"},
				Confidence:    ConfidenceLow,
			},
		}, nil
	}

	// Classification: structured tools with resolved operations are always "approved".
	classInput := classification.Input{
		ParseOK:           true,
		PrimaryExecutable: "", // no executable
		Operations:        len(snapshot.Operations),
		Targets:           len(snapshot.Targets),
		Behaviors:         len(snapshot.Behaviors),
	}
	classResult := classification.Evaluate(classInput)

	assessment := Assessment{
		Context:              req.Context,
		Classification:       mapClassification(classResult, true, "", ""),
		Facts:                mapFacts(snapshot.Facts),
		Behaviors:            mapBehaviors(snapshot.Behaviors),
		Targets:              mapTargets(snapshot.Targets),
		AllowanceMatches:     mapAllowanceMatches(snapshot.AllowanceMatches),
		PreservedConstraints: mapConstraints(snapshot.PreservedConstraints),
		RiskDimensions:       mapRiskDimensions(snapshot.RiskDimensions),
		DerivedFlags:         append([]string(nil), snapshot.DerivedFlags...),
		Confidence:           Confidence(snapshot.Confidence),
	}
	assessment.Decision = a.policy.Decide(assessment)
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
