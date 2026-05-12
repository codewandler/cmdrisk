package analysis

import (
	"fmt"
	"strings"

	"github.com/codewandler/cmdrisk/internal/allowance"
	"github.com/codewandler/cmdrisk/internal/behavior"
	"github.com/codewandler/cmdrisk/internal/classification"
	"github.com/codewandler/cmdrisk/internal/cmdinfo"
	"github.com/codewandler/cmdrisk/internal/model"
	internalparse "github.com/codewandler/cmdrisk/internal/parse"
	internalpolicy "github.com/codewandler/cmdrisk/internal/policy"
	"github.com/codewandler/cmdrisk/internal/resource"
	"github.com/codewandler/cmdrisk/internal/risk"
	"github.com/codewandler/cmdrisk/internal/semantic"
	"github.com/codewandler/cmdrisk/internal/target"
	"github.com/codewandler/cmdrisk/internal/taskrunner"
)

func Build(parseResult internalparse.Result, ctx model.AnalysisContext, allowances model.AllowanceSet) (Snapshot, error) {
	primaryExecutable, subcommand := primaryExecutableAndSubcommand(parseResult)

	// Check for task runner expansion
	if runner, runnerTarget := detectTaskRunner(parseResult); runner != "" {
		return buildWithExpansion(ctx, allowances, runner, runnerTarget, primaryExecutable, subcommand)
	}

	return buildDirect(parseResult, ctx, allowances, primaryExecutable, subcommand)
}

func buildDirect(parseResult internalparse.Result, ctx model.AnalysisContext, allowances model.AllowanceSet, primaryExecutable, subcommand string) (Snapshot, error) {
	semanticResult := semantic.Resolve(parseResult)
	targetResult := target.Resolve(semanticResult.Operations, ctx)
	behaviors, behaviorFacts := behavior.Classify(semanticResult.Operations, targetResult.Targets)
	constraints := semantic.Constraints(parseResult, semanticResult.Operations, targetResult.Targets)
	allowanceEval, err := allowance.Evaluate(allowances, targetResult.Candidates, constraints)
	if err != nil {
		return Snapshot{}, fmt.Errorf("evaluate allowances: %w", err)
	}

	facts := make([]model.Fact, 0, len(semanticResult.Facts)+len(targetResult.Facts)+len(behaviorFacts)+len(allowanceEval.Matches)*2)
	facts = append(facts, semanticResult.Facts...)
	facts = append(facts, targetResult.Facts...)
	facts = append(facts, behaviorFacts...)
	facts = append(facts, factsForMatches(allowanceEval.Matches)...)

	enrichedTargets, resourceFacts := resource.Enrich(targetResult.Targets, ctx.ResourceObservations)
	facts = append(facts, resourceFacts...)

	riskInput := risk.Input(
		ctx,
		targetResult.Candidates,
		allowanceEval.Matches,
		allowanceEval.PreservedConstraints,
		append([]model.Fact(nil), semanticResult.Facts...),
	)
	riskInput.Facts = append(riskInput.Facts, targetResult.Facts...)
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
		PrimaryExecutable:    primaryExecutable,
		Subcommand:           subcommand,
		Operations:           append([]model.Operation(nil), semanticResult.Operations...),
		TargetCandidates:     append([]model.AllowanceCandidate(nil), targetResult.Candidates...),
	}, nil
}

func detectTaskRunner(parseResult internalparse.Result) (taskrunner.RunnerKind, string) {
	for _, unit := range parseResult.Units {
		if unit.Executable == nil {
			continue
		}
		args := make([]string, 0, len(unit.Args))
		for _, arg := range unit.Args {
			args = append(args, arg.Text)
		}
		if runner, target := taskrunner.Detect(unit.Executable.Text, args); runner != "" {
			return runner, target
		}
	}
	return "", ""
}

func buildWithExpansion(ctx model.AnalysisContext, allowances model.AllowanceSet, runner taskrunner.RunnerKind, runnerTarget string, primaryExecutable, subcommand string) (Snapshot, error) {
	expansion, err := taskrunner.Expand(runner, runnerTarget, ctx.WorkingDirectory, ctx.FileReader)
	if err != nil {
		// Expansion failed — treat as uncertain
		warnings := make([]string, 0, len(expansion.Warnings))
		for _, w := range expansion.Warnings {
			warnings = append(warnings, w.Message)
		}
		return Snapshot{
			PrimaryExecutable: primaryExecutable,
			Subcommand:        subcommand,
			Confidence:        "low",
			Facts: []model.Fact{
				{Kind: "task_expansion_failed", Subject: runnerTarget, Detail: err.Error()},
			},
			PreservedConstraints: []model.PreservedConstraint{model.ConstraintParserUncertainty},
			Expansion: &ExpansionInfo{
				Runner:         string(runner),
				DefinitionFile: expansion.DefinitionFile,
				Target:         runnerTarget,
				Uncertain:      true,
				Warnings:       warnings,
			},
		}, nil
	}

	// Sub-assess each expanded command and merge
	var (
		allFacts       []model.Fact
		allBehaviors   []model.Behavior
		allTargets     []model.Target
		allConstraints []model.PreservedConstraint
		allMatches     []model.AllowanceMatch
		allOperations  []model.Operation
		allCandidates  []model.AllowanceCandidate
		allDimensions  []model.DimensionResult
		allFlags       []string
		worstConf      = "high"
		expCmds        []ExpansionCommand
	)

	allFacts = append(allFacts, model.Fact{
		Kind:    "task_expansion",
		Subject: runnerTarget,
		Detail:  fmt.Sprintf("resolved %d command(s) from %s", len(expansion.Commands), expansion.DefinitionFile),
	})

	for _, cmd := range expansion.Commands {
		subSnapshot, subAction := assessExpandedCommand(cmd, ctx, allowances)

		allFacts = append(allFacts, model.Fact{Kind: "expanded_command", Subject: cmd.Raw, Detail: fmt.Sprintf("from target %s → %s", cmd.FromTarget, subAction)})
		allFacts = append(allFacts, subSnapshot.Facts...)
		allBehaviors = append(allBehaviors, subSnapshot.Behaviors...)
		allTargets = append(allTargets, subSnapshot.Targets...)
		allConstraints = append(allConstraints, subSnapshot.PreservedConstraints...)
		allMatches = append(allMatches, subSnapshot.AllowanceMatches...)
		allOperations = append(allOperations, subSnapshot.Operations...)
		allCandidates = append(allCandidates, subSnapshot.TargetCandidates...)
		allDimensions = mergeDimensions(allDimensions, subSnapshot.RiskDimensions)
		allFlags = append(allFlags, subSnapshot.DerivedFlags...)
		worstConf = minConfidence(worstConf, subSnapshot.Confidence)
		expCmds = append(expCmds, ExpansionCommand{Raw: cmd.Raw, FromTarget: cmd.FromTarget, Action: subAction})
	}

	// Deduplicate
	allBehaviors = dedupeBehaviors(allBehaviors)
	allConstraints = model.DedupeConstraints(allConstraints)
	allFlags = dedupeStrings(allFlags)

	warnings := make([]string, 0, len(expansion.Warnings))
	for _, w := range expansion.Warnings {
		warnings = append(warnings, w.Message)
	}

	return Snapshot{
		Facts:                allFacts,
		Behaviors:            allBehaviors,
		Targets:              allTargets,
		AllowanceMatches:     allMatches,
		PreservedConstraints: allConstraints,
		RiskDimensions:       allDimensions,
		DerivedFlags:         allFlags,
		Confidence:           worstConf,
		PrimaryExecutable:    primaryExecutable,
		Subcommand:           subcommand,
		Operations:           allOperations,
		TargetCandidates:     allCandidates,
		Expansion: &ExpansionInfo{
			Runner:         string(runner),
			DefinitionFile: expansion.DefinitionFile,
			Target:         runnerTarget,
			Commands:       expCmds,
			Uncertain:      expansion.Uncertain,
			Warnings:       warnings,
		},
	}, nil
}

// assessExpandedCommand parses, analyzes, classifies, and policy-evaluates a single expanded command.
// Returns the sub-snapshot and the policy action string.
func assessExpandedCommand(cmd taskrunner.ExpandedCommand, ctx model.AnalysisContext, allowances model.AllowanceSet) (Snapshot, string) {
	subParse, subErr := internalparse.Command(cmd.Raw, cmd.Raw)
	if subErr != nil {
		return Snapshot{
			Facts:                []model.Fact{{Kind: "expanded_command_parse_error", Subject: cmd.Raw, Detail: subErr.Error()}},
			PreservedConstraints: []model.PreservedConstraint{model.ConstraintParserUncertainty},
			Confidence:           "low",
		}, "reject"
	}

	primaryExec, subcommand := primaryExecutableAndSubcommand(subParse)
	subSnapshot, subBuildErr := buildDirect(subParse, ctx, allowances, primaryExec, subcommand)
	if subBuildErr != nil {
		return Snapshot{
			Facts:      []model.Fact{{Kind: "expanded_command_error", Subject: cmd.Raw, Detail: subBuildErr.Error()}},
			Confidence: "low",
		}, "error"
	}

	// Run classification — reject unsupported/unknown commands
	constraints := make([]string, 0, len(subSnapshot.PreservedConstraints))
	for _, c := range subSnapshot.PreservedConstraints {
		constraints = append(constraints, string(c))
	}
	classResult := classification.Evaluate(classification.Input{
		ParseOK:           true,
		PrimaryExecutable: primaryExec,
		Subcommand:        subcommand,
		Operations:        len(subSnapshot.Operations),
		Targets:           len(subSnapshot.Targets),
		Behaviors:         len(subSnapshot.Behaviors),
		Constraints:       constraints,
		KnownBenign:       IsKnownBenignCommand(primaryExec, subcommand),
	})
	if classResult.Outcome == classification.OutcomeRejected {
		subSnapshot.Facts = append(subSnapshot.Facts, model.Fact{
			Kind:    "classification_rejected",
			Subject: cmd.Raw,
			Detail:  classResult.Reason,
		})
		subSnapshot.PreservedConstraints = append(subSnapshot.PreservedConstraints, model.ConstraintParserUncertainty)
		return subSnapshot, "reject"
	}

	// Use the real policy engine to determine the action
	policyResult := internalpolicy.Evaluate(PolicyInputFromSnapshot(ctx, subSnapshot.Behaviors, subSnapshot.Targets, subSnapshot.PreservedConstraints, subSnapshot.AllowanceMatches))
	return subSnapshot, mapPolicyAction(policyResult.Action)
}

func mapPolicyAction(action internalpolicy.Action) string {
	switch action {
	case internalpolicy.ActionAllow, internalpolicy.ActionAllowWithNote:
		return "allow"
	case internalpolicy.ActionWarn, internalpolicy.ActionRequireConfirmation, internalpolicy.ActionRequireApproval, internalpolicy.ActionSandboxOnly:
		return "requires_approval"
	case internalpolicy.ActionBlock:
		return "reject"
	default:
		return "error"
	}
}

// mergeDimensions takes the max severity per dimension name.
func mergeDimensions(existing, incoming []model.DimensionResult) []model.DimensionResult {
	if len(existing) == 0 {
		return append([]model.DimensionResult(nil), incoming...)
	}
	byName := make(map[model.DimensionName]*model.DimensionResult, len(existing))
	for i := range existing {
		byName[existing[i].Name] = &existing[i]
	}
	for _, dim := range incoming {
		if cur, ok := byName[dim.Name]; ok {
			if dim.Severity > cur.Severity {
				cur.Severity = dim.Severity
				cur.Reason = dim.Reason
				cur.Evidence = dim.Evidence
			}
		} else {
			d := dim
			existing = append(existing, d)
			byName[dim.Name] = &existing[len(existing)-1]
		}
	}
	return existing
}

var confidenceOrder = map[string]int{"high": 3, "moderate": 2, "low": 1}

func minConfidence(a, b string) string {
	if confidenceOrder[b] < confidenceOrder[a] {
		return b
	}
	return a
}

func dedupeBehaviors(items []model.Behavior) []model.Behavior {
	seen := make(map[model.Behavior]struct{}, len(items))
	out := make([]model.Behavior, 0, len(items))
	for _, item := range items {
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out
}

func dedupeStrings(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out
}

func primaryExecutableAndSubcommand(parseResult internalparse.Result) (string, string) {
	for _, unit := range parseResult.Units {
		if unit.Executable == nil {
			continue
		}
		exec := unit.Executable.Text

		// Resolve through env-assignment prefixes and wrappers to find the real executable
		exec = resolveEffectiveExecutable(unit)

		args := unit.Args
		// Skip flag prefixes if registry entry exists (e.g. go -C <dir> build)
		if def, ok := cmdinfo.Lookup(exec); ok {
			args = cmdinfo.SkipFlagPrefixes(args, def.FlagPrefixes)
		}

		subcommand := ""
		if len(args) > 0 && args[0].Text != "" && args[0].Text[0] != '-' {
			subcommand = args[0].Text
		}
		return exec, subcommand
	}
	return "", ""
}

// resolveEffectiveExecutable unwraps env-assignment prefixes and wrappers
// to find the real executable name for classification purposes.
func resolveEffectiveExecutable(unit internalparse.Unit) string {
	if unit.Executable == nil {
		return ""
	}
	exec := unit.Executable.Text

	// Handle ENV_VAR=value prefix
	if looksEnvAssignment(exec) {
		for _, arg := range unit.Args {
			if looksEnvAssignment(arg.Text) {
				continue
			}
			if len(arg.Text) > 0 && arg.Text[0] == '-' {
				continue
			}
			return arg.Text
		}
		return exec
	}

	// Handle sudo/env/time/nohup wrappers
	switch exec {
	case "sudo", "env", "time", "nohup", "/usr/bin/env", "/bin/env":
		for _, arg := range unit.Args {
			if len(arg.Text) > 0 && arg.Text[0] == '-' {
				continue
			}
			if (exec == "env" || exec == "/usr/bin/env" || exec == "/bin/env") && strings.Contains(arg.Text, "=") {
				continue
			}
			return arg.Text
		}
	}

	return exec
}

// looksEnvAssignment returns true if s looks like KEY=value where KEY is a
// valid environment variable name.
func looksEnvAssignment(s string) bool {
	for i, c := range s {
		if c == '=' && i > 0 {
			return true
		}
		if c >= 'A' && c <= 'Z' {
			continue
		}
		if c == '_' {
			continue
		}
		if i > 0 && c >= '0' && c <= '9' {
			continue
		}
		return false
	}
	return false
}

func factsForMatches(matches []model.AllowanceMatch) []model.Fact {
	facts := make([]model.Fact, 0, len(matches)*2)
	for _, match := range matches {
		facts = append(facts, matchEvidence(match)...)
	}
	return facts
}

func matchEvidence(match model.AllowanceMatch) []model.Fact {
	return []model.Fact{
		{
			Kind:    "allowance_match",
			Subject: match.Candidate.Value,
			Detail:  "allowance rule matched parser-backed candidate",
		},
		{
			Kind:    "allowance_rule",
			Subject: match.RuleID,
			Detail:  match.Adjustment.Reason,
		},
	}
}
