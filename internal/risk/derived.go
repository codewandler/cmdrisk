package risk

import (
	"sort"

	"github.com/codewandler/cmdrisk/internal/model"
)

func derivedFlags(dimensions []model.DimensionResult, constraints []model.PreservedConstraint) []string {
	flags := make([]string, 0)
	if severityOf(dimensions, model.DimensionDestructiveness) >= 3 {
		flags = append(flags, "destructive")
	}
	if containsConstraint(constraints, model.ConstraintRemoteCodeExecution) {
		flags = append(flags, "remote_code_execution")
	}
	if severityOf(dimensions, model.DimensionPersistence) >= 3 {
		flags = append(flags, "persistence")
	}
	if severityOf(dimensions, model.DimensionUncertainty) >= 3 {
		flags = append(flags, "high_uncertainty")
	}
	if severityOf(dimensions, model.DimensionDataSensitivity) >= 3 {
		flags = append(flags, "sensitive_target")
	}
	if severityOf(dimensions, model.DimensionPrivilegeSensitivity) >= 3 {
		flags = append(flags, "privileged")
	}
	return dedupeStrings(flags)
}

func dedupeStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}
