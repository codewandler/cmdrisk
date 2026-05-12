package analysis

import (
	"fmt"

	"github.com/codewandler/cmdrisk/internal/allowance"
	"github.com/codewandler/cmdrisk/internal/behavior"
	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/codewandler/cmdrisk/internal/resource"
	"github.com/codewandler/cmdrisk/internal/risk"
	"github.com/codewandler/cmdrisk/internal/target"
)

// IntentOperation is a pre-resolved operation from a structured tool.
// Unlike shell-parsed operations, these come with known behavior and target
// values — the caller already knows what the tool will do.
type IntentOperation struct {
	Behavior string // "filesystem_read", "filesystem_write", "filesystem_delete", "network_fetch", etc.
	Target   string // concrete value: path, URL, hostname
	Role     string // "read_target", "write_target", "delete_target", "network_target" (optional — auto-derived)
	Category string // "path", "url", "host", "device" (optional — auto-detected from Target)
	Certain  bool
}

// BuildFromIntent constructs a Snapshot from pre-resolved intent operations.
// This skips the shell parser and semantic resolver — the caller already knows
// the operations. The rest of the pipeline (target locality, behavior classification,
// allowance matching, resource enrichment, risk scoring) runs identically to
// the command-based path.
func BuildFromIntent(ops []IntentOperation, ctx model.AnalysisContext, allowances model.AllowanceSet) (Snapshot, error) {
	// Convert intent operations → model.Operation for the target resolver.
	modelOps := make([]model.Operation, 0, len(ops))
	for i, op := range ops {
		modelOps = append(modelOps, model.Operation{
			UnitID:      fmt.Sprintf("intent-%d", i),
			Executable:  "", // no executable for structured tools
			Kind:        normalizeBehavior(op.Behavior),
			TargetValue: op.Target,
			Certain:     op.Certain,
			Source:      "intent",
		})
	}

	// Target resolution: classifies locality using context prefixes.
	targetResult := target.Resolve(modelOps, ctx)

	// Behavior classification: derives behaviors from operations + targets.
	behaviors, behaviorFacts := behavior.Classify(modelOps, targetResult.Targets)

	// No parser-derived constraints for structured tools.
	// Allowance evaluation still runs against the resolved candidates.
	constraints := []model.PreservedConstraint{}
	allowanceEval, err := allowance.Evaluate(allowances, targetResult.Candidates, constraints)
	if err != nil {
		return Snapshot{}, fmt.Errorf("evaluate allowances: %w", err)
	}

	// Collect facts.
	facts := make([]model.Fact, 0, len(targetResult.Facts)+len(behaviorFacts)+len(allowanceEval.Matches)*2)
	facts = append(facts, targetResult.Facts...)
	facts = append(facts, behaviorFacts...)
	facts = append(facts, factsForMatches(allowanceEval.Matches)...)

	// Resource enrichment: attach observations to targets.
	enrichedTargets, resourceFacts := resource.Enrich(targetResult.Targets, ctx.ResourceObservations)
	facts = append(facts, resourceFacts...)

	// Risk scoring: full multi-dimensional assessment.
	riskInput := risk.Input(
		ctx,
		targetResult.Candidates,
		allowanceEval.Matches,
		allowanceEval.PreservedConstraints,
		append([]model.Fact(nil), targetResult.Facts...),
	)
	riskInput.Facts = append(riskInput.Facts, behaviorFacts...)
	riskInput.Facts = append(riskInput.Facts, factsForMatches(allowanceEval.Matches)...)
	riskInput.Facts = append(riskInput.Facts, resourceFacts...)
	riskInput.Behaviors = append([]model.Behavior(nil), behaviors...)
	riskInput.Targets = append([]model.Target(nil), enrichedTargets...)
	riskResult := risk.Evaluate(riskInput)

	return Snapshot{
		Facts:                facts,
		Behaviors:            append([]model.Behavior(nil), behaviors...),
		Targets:              append([]model.Target(nil), enrichedTargets...),
		AllowanceMatches:     append([]model.AllowanceMatch(nil), allowanceEval.Matches...),
		PreservedConstraints: append([]model.PreservedConstraint(nil), allowanceEval.PreservedConstraints...),
		RiskDimensions:       append([]model.DimensionResult(nil), riskResult.Dimensions...),
		DerivedFlags:         append([]string(nil), riskResult.DerivedFlags...),
		Confidence:           riskResult.Confidence,
		PrimaryExecutable:    "", // no executable for structured tools
		Subcommand:           "",
		Operations:           append([]model.Operation(nil), modelOps...),
		TargetCandidates:     append([]model.AllowanceCandidate(nil), targetResult.Candidates...),
	}, nil
}

// normalizeBehavior maps short operation names ("read", "write", "delete")
// used by structured tool intents to cmdrisk's full behavior vocabulary.
// Already-qualified names pass through unchanged.
func normalizeBehavior(op string) string {
	switch op {
	case "read":
		return string(model.BehaviorFilesystemRead)
	case "write":
		return string(model.BehaviorFilesystemWrite)
	case "delete":
		return string(model.BehaviorFilesystemDelete)
	case "execute":
		return string(model.BehaviorCommandExecution)
	case "network_read":
		return string(model.BehaviorNetworkFetch)
	case "network_write":
		return string(model.BehaviorNetworkFetch) // network writes still imply fetch behavior
	case "persistence_modify":
		return string(model.BehaviorPersistenceModify)
	case "device_write":
		return string(model.BehaviorRawDeviceWrite)
	default:
		// Already a full behavior name, or unknown — pass through.
		return op
	}
}
