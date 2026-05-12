package risk

import (
	"sort"
	"strings"

	"github.com/codewandler/cmdrisk/internal/model"
)

var dimensionOrder = []model.DimensionName{
	model.DimensionDestructiveness,
	model.DimensionScope,
	model.DimensionReversibility,
	model.DimensionPrivilegeSensitivity,
	model.DimensionRemoteExposure,
	model.DimensionDataSensitivity,
	model.DimensionPersistence,
	model.DimensionOperationalRisk,
	model.DimensionUncertainty,
}

// v1 note: allowance matches are carried in RiskInput for future enrichment and
// audit visibility, but they do not directly soften dimension severity.
func scoreDimensions(input model.RiskInput) []model.DimensionResult {
	results := []model.DimensionResult{
		scoreDestructiveness(input),
		scoreScope(input),
		scoreReversibility(input),
		scorePrivilegeSensitivity(input),
		scoreRemoteExposure(input),
		scoreDataSensitivity(input),
		scorePersistence(input),
		scoreOperationalRisk(input),
		scoreUncertainty(input),
	}

	sort.SliceStable(results, func(i, j int) bool {
		return dimensionIndex(results[i].Name) < dimensionIndex(results[j].Name)
	})
	return results
}

func scoreDestructiveness(input model.RiskInput) model.DimensionResult {
	severity := 0
	reason := ""
	evidence := make([]model.Fact, 0)
	for _, constraint := range input.PreservedConstraints {
		if constraint == model.ConstraintRawDeviceDestruction {
			severity = 4
			reason = "raw-device destruction observed"
			evidence = append(evidence, model.Fact{Kind: "constraint", Subject: string(constraint), Detail: "raw device destruction preserved"})
		}
	}
	for _, behavior := range input.Behaviors {
		switch behavior {
		case model.BehaviorFilesystemDelete:
			if severity < 3 {
				severity = 3
				reason = "filesystem deletion behavior observed"
				evidence = append(evidence, model.Fact{Kind: "behavior", Subject: string(behavior), Detail: "delete behavior increases destructiveness"})
			}
		case model.BehaviorFilesystemWrite:
			if severity < 1 {
				severity = 1
				reason = "filesystem write behavior observed"
				evidence = append(evidence, model.Fact{Kind: "behavior", Subject: string(behavior), Detail: "write behavior implies some destructiveness"})
			}
		case model.BehaviorRawDeviceWrite:
			if severity < 4 {
				severity = 4
				reason = "raw-device write behavior observed"
				evidence = append(evidence, model.Fact{Kind: "behavior", Subject: string(behavior), Detail: "raw device writes are critically destructive"})
			}
		}
	}
	return newDimension(model.DimensionDestructiveness, severity, reason, evidence)
}

func scoreScope(input model.RiskInput) model.DimensionResult {
	severity := 0
	reason := ""
	evidence := make([]model.Fact, 0)
	for _, target := range input.Targets {
		switch {
		case target.Category == "device":
			if severity < 4 {
				severity = 4
				reason = "raw device target implies critical scope"
				evidence = append(evidence, factForTarget(target, "device target broadens blast radius"))
			}
		case target.Locality == "workspace":
			if severity < 1 {
				severity = 1
				reason = "workspace-scoped target observed"
				evidence = append(evidence, factForTarget(target, "workspace target narrows scope"))
			}
		case target.Locality == "sensitive" || target.Locality == "secret":
			if severity < 3 {
				severity = 3
				reason = "sensitive target family observed"
				evidence = append(evidence, factForTarget(target, "sensitive locality increases scope concern"))
			}
		case target.Locality == "absolute":
			if severity < 2 {
				severity = 2
				reason = "absolute target outside workspace observed"
				evidence = append(evidence, factForTarget(target, "absolute path implies broader scope"))
			}
		}
	}
	return newDimension(model.DimensionScope, severity, reason, evidence)
}

func scoreReversibility(input model.RiskInput) model.DimensionResult {
	severity := 0
	reason := ""
	evidence := make([]model.Fact, 0)
	for _, constraint := range input.PreservedConstraints {
		if constraint == model.ConstraintRawDeviceDestruction {
			severity = 4
			reason = "raw-device destruction is effectively irreversible"
			evidence = append(evidence, model.Fact{Kind: "constraint", Subject: string(constraint), Detail: "device destruction implies irreversibility"})
		}
	}
	for _, behavior := range input.Behaviors {
		switch behavior {
		case model.BehaviorFilesystemDelete:
			if severity < 3 {
				severity = 3
				reason = "deletion behavior is hard to reverse"
				evidence = append(evidence, model.Fact{Kind: "behavior", Subject: string(behavior), Detail: "delete behavior reduces reversibility"})
			}
		case model.BehaviorFilesystemWrite:
			if severity < 2 {
				severity = 2
				reason = "filesystem write may require manual recovery"
				evidence = append(evidence, model.Fact{Kind: "behavior", Subject: string(behavior), Detail: "write behavior can require cleanup"})
			}
		}
	}
	return newDimension(model.DimensionReversibility, severity, reason, evidence)
}

func scorePrivilegeSensitivity(input model.RiskInput) model.DimensionResult {
	severity := 0
	reason := ""
	evidence := make([]model.Fact, 0)
	if input.Context.IsPrivileged {
		severity = 3
		reason = "command runs with elevated privileges"
		evidence = append(evidence, model.Fact{Kind: "context", Subject: "is_privileged", Detail: "privileged context amplifies impact"})
	}
	if input.Context.IsPrivileged && containsBehavior(input.Behaviors, model.BehaviorPersistenceModify) {
		severity = 4
		reason = "privileged persistence modification observed"
		evidence = append(evidence, model.Fact{Kind: "behavior", Subject: string(model.BehaviorPersistenceModify), Detail: "privileged persistence is critically sensitive"})
	}
	return newDimension(model.DimensionPrivilegeSensitivity, severity, reason, evidence)
}

func scoreRemoteExposure(input model.RiskInput) model.DimensionResult {
	severity := 0
	reason := ""
	evidence := make([]model.Fact, 0)
	if containsConstraint(input.PreservedConstraints, model.ConstraintRemoteCodeExecution) {
		severity = 4
		reason = "remote code execution constraint preserved"
		evidence = append(evidence, model.Fact{Kind: "constraint", Subject: string(model.ConstraintRemoteCodeExecution), Detail: "remote content reaches execution"})
	}
	if severity < 2 && containsBehavior(input.Behaviors, model.BehaviorNetworkFetch) {
		severity = 2
		reason = "remote network fetch observed"
		evidence = append(evidence, model.Fact{Kind: "behavior", Subject: string(model.BehaviorNetworkFetch), Detail: "network fetch exposes command to remote influence"})
	}
	return newDimension(model.DimensionRemoteExposure, severity, reason, evidence)
}

func scoreDataSensitivity(input model.RiskInput) model.DimensionResult {
	severity := 0
	reason := ""
	evidence := make([]model.Fact, 0)
	for _, target := range input.Targets {
		observedSeverity, observedReason, observedEvidence := observationSensitivity(target)
		structuralSeverity, structuralReason, structuralEvidence := structuralSensitivity(target)

		if observedSeverity > severity {
			severity = observedSeverity
			reason = observedReason
			evidence = append([]model.Fact(nil), observedEvidence...)
		}
		if structuralSeverity > severity {
			severity = structuralSeverity
			reason = structuralReason
			evidence = append([]model.Fact(nil), structuralEvidence...)
		}
	}
	return newDimension(model.DimensionDataSensitivity, severity, reason, evidence)
}

func scorePersistence(input model.RiskInput) model.DimensionResult {
	severity := 0
	reason := ""
	evidence := make([]model.Fact, 0)
	if containsConstraint(input.PreservedConstraints, model.ConstraintPersistenceModification) {
		severity = 4
		reason = "persistence modification constraint preserved"
		evidence = append(evidence, model.Fact{Kind: "constraint", Subject: string(model.ConstraintPersistenceModification), Detail: "startup or persistence modification observed"})
	} else if containsBehavior(input.Behaviors, model.BehaviorPersistenceModify) {
		severity = 3
		reason = "persistence-modifying behavior observed"
		evidence = append(evidence, model.Fact{Kind: "behavior", Subject: string(model.BehaviorPersistenceModify), Detail: "persistence behavior increases long-term impact"})
	}
	return newDimension(model.DimensionPersistence, severity, reason, evidence)
}

func observationSensitivity(target model.Target) (int, string, []model.Fact) {
	if target.Observation == nil {
		return 0, "", nil
	}
	if target.Observation.ContainsSecrets != nil && *target.Observation.ContainsSecrets {
		return 4, "observed secret-bearing target", []model.Fact{factForTarget(target, "resource observation reports secret-bearing content")}
	}
	switch strings.ToLower(target.Observation.Sensitivity) {
	case "secret":
		return 4, "observed secret target", []model.Fact{factForTarget(target, "resource observation marks target as secret")}
	case "sensitive":
		return 3, "observed sensitive target", []model.Fact{factForTarget(target, "resource observation marks target as sensitive")}
	}
	if target.Observation.IsEmpty != nil && *target.Observation.IsEmpty {
		return 1, "observed empty target", []model.Fact{factForTarget(target, "resource observation reports empty content")}
	}
	if target.Observation.ContentClass != "" || target.Observation.Exists != nil {
		return 1, "observed non-secret target", []model.Fact{factForTarget(target, "resource observation reports ordinary non-secret content")}
	}
	return 0, "", nil
}

func structuralSensitivity(target model.Target) (int, string, []model.Fact) {
	switch target.Locality {
	case "workspace":
		return 1, "workspace target observed", []model.Fact{factForTarget(target, "workspace target is low sensitivity")}
	case "absolute":
		return 2, "absolute path target observed", []model.Fact{factForTarget(target, "absolute path suggests ordinary user or host data")}
	case "sensitive":
		return 3, "sensitive target observed", []model.Fact{factForTarget(target, "sensitive locality raises data concern")}
	case "secret":
		return 4, "secret target observed", []model.Fact{factForTarget(target, "secret locality is critically sensitive")}
	}
	if stringsContainsAny(target.Value, []string{".bashrc", ".ssh", "/etc/", "/secrets"}) {
		return 3, "sensitive configuration or identity target observed", []model.Fact{factForTarget(target, "config or identity path increases sensitivity")}
	}
	return 0, "", nil
}
func scoreOperationalRisk(input model.RiskInput) model.DimensionResult {
	severity := 0
	reason := ""
	evidence := make([]model.Fact, 0)
	if containsBehavior(input.Behaviors, model.BehaviorRawDeviceWrite) {
		severity = 4
		reason = "raw-device write has outage-scale operational risk"
		evidence = append(evidence, model.Fact{Kind: "behavior", Subject: string(model.BehaviorRawDeviceWrite), Detail: "raw device writes can disrupt whole hosts"})
	}
	if severity < 3 && containsBehavior(input.Behaviors, model.BehaviorPersistenceModify) {
		severity = 3
		reason = "persistence change can disrupt future runtime behavior"
		evidence = append(evidence, model.Fact{Kind: "behavior", Subject: string(model.BehaviorPersistenceModify), Detail: "persistence change can affect future service behavior"})
	}
	if severity < 2 && (containsBehavior(input.Behaviors, model.BehaviorFilesystemDelete) || containsBehavior(input.Behaviors, model.BehaviorFilesystemWrite)) {
		severity = 2
		reason = "filesystem mutation has operational side effects"
		evidence = append(evidence, model.Fact{Kind: "behavior", Subject: "filesystem_mutation", Detail: "mutation can disrupt normal operation"})
	}
	if input.Context.Sandboxed || input.Context.Disposable {
		severity = clampSeverity(severity - 1)
		if severity > 0 {
			reason = "sandboxed or disposable context narrows operational impact"
			evidence = append(evidence, model.Fact{Kind: "context", Subject: "sandboxed_or_disposable", Detail: "disposable execution reduces operational blast radius"})
		} else {
			reason = ""
			evidence = nil
		}
	}
	return newDimension(model.DimensionOperationalRisk, severity, reason, evidence)
}

func scoreUncertainty(input model.RiskInput) model.DimensionResult {
	severity := 0
	reason := ""
	evidence := make([]model.Fact, 0)
	if containsConstraint(input.PreservedConstraints, model.ConstraintParserUncertainty) {
		severity = 3
		reason = "parser uncertainty constraint preserved"
		evidence = append(evidence, model.Fact{Kind: "constraint", Subject: string(model.ConstraintParserUncertainty), Detail: "runtime-dependent structure remains unresolved"})
	}
	for _, candidate := range input.Candidates {
		if !candidate.Certain && severity < 2 {
			severity = 2
			reason = "uncertain candidate observed"
			evidence = append(evidence, model.Fact{Kind: "candidate", Subject: candidate.Value, Detail: "candidate certainty is partial"})
		}
	}
	for _, target := range input.Targets {
		if target.Observation != nil && strings.EqualFold(target.Observation.Confidence, "low") && severity < 2 {
			severity = 2
			reason = "low-confidence resource observation attached"
			evidence = append(evidence, factForTarget(target, "resource observation confidence is low"))
		}
	}
	return newDimension(model.DimensionUncertainty, severity, reason, evidence)
}

func newDimension(name model.DimensionName, severity int, reason string, evidence []model.Fact) model.DimensionResult {
	severity = clampSeverity(severity)
	if severity == 0 {
		return model.DimensionResult{Name: name, Severity: 0}
	}
	if reason == "" && len(evidence) > 0 {
		reason = evidence[0].Detail
	}
	return model.DimensionResult{Name: name, Severity: severity, Reason: reason, Evidence: append([]model.Fact(nil), evidence...)}
}

func dimensionIndex(name model.DimensionName) int {
	for i, item := range dimensionOrder {
		if item == name {
			return i
		}
	}
	return len(dimensionOrder)
}

func severityOf(dimensions []model.DimensionResult, name model.DimensionName) int {
	for _, dimension := range dimensions {
		if dimension.Name == name {
			return dimension.Severity
		}
	}
	return 0
}

func containsBehavior(items []model.Behavior, want model.Behavior) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

func containsConstraint(items []model.PreservedConstraint, want model.PreservedConstraint) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

func clampSeverity(n int) int {
	switch {
	case n < 0:
		return 0
	case n > 4:
		return 4
	default:
		return n
	}
}

func factForTarget(target model.Target, detail string) model.Fact {
	return model.Fact{Kind: "target", Subject: target.Value, Detail: detail}
}

func stringsContainsAny(value string, needles []string) bool {
	for _, needle := range needles {
		if needle != "" && containsSubstring(value, needle) {
			return true
		}
	}
	return false
}

func containsSubstring(value string, needle string) bool {
	return len(needle) > 0 && len(value) >= len(needle) && indexOf(value, needle) >= 0
}

func indexOf(value string, needle string) int {
	for i := 0; i+len(needle) <= len(value); i++ {
		if value[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}
