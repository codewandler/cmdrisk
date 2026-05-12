package semantic

import (
	"path/filepath"
	"strings"

	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/codewandler/cmdrisk/internal/parse"
)

func Constraints(parsed parse.Result, ops []model.Operation, targets []model.Target) []model.PreservedConstraint {
	constraints := make([]model.PreservedConstraint, 0)

	for _, uncertainty := range parsed.Uncertainties {
		switch uncertainty.Code {
		case parse.UncertaintyCommandSubstitution, parse.UncertaintyProcessSubstitution, parse.UncertaintyUnresolvedVariable, parse.UncertaintyUnsupported:
			constraints = append(constraints, model.ConstraintParserUncertainty)
		}
	}

	for _, op := range ops {
		switch op.Kind {
		case string(model.BehaviorDynamicExecution):
			constraints = append(constraints, model.ConstraintDynamicExecution)
		case string(model.BehaviorRemoteExecution):
			constraints = append(constraints, model.ConstraintRemoteCodeExecution)
		case string(model.BehaviorRawDeviceWrite):
			constraints = append(constraints, model.ConstraintRawDeviceDestruction)
		case string(model.BehaviorPersistenceModify):
			constraints = append(constraints, model.ConstraintPersistenceModification)
		}
	}

	for _, target := range targets {
		if target.Category == "device" && strings.HasPrefix(target.Value, "/dev/") {
			constraints = append(constraints, model.ConstraintRawDeviceDestruction)
		}
		if target.Role == "persistence_target" || IsPersistenceTargetPath(target.Value) {
			constraints = append(constraints, model.ConstraintPersistenceModification)
		}
	}

	return model.DedupeConstraints(constraints)
}

// IsPersistenceTargetPath checks if a file path represents a persistence target.
// It matches shell config files (exact names and their backups) and system cron directories.
func IsPersistenceTargetPath(path string) bool {
	filename := filepath.Base(path)

	// Check for shell config files or their backups
	baseNames := []string{".bashrc", ".bash_profile", ".zshrc", ".profile"}
	for _, baseName := range baseNames {
		// Exact match
		if filename == baseName {
			return true
		}
		// Match with backup extensions (e.g., .bashrc.bak, .bashrc.old)
		if strings.HasPrefix(filename, baseName+".") {
			return true
		}
	}

	// Check for system cron directories
	cronDirs := []string{
		"/etc/cron.d/",
		"/etc/cron.daily/",
		"/etc/cron.hourly/",
		"/etc/cron.monthly/",
		"/etc/cron.weekly/",
	}
	for _, dir := range cronDirs {
		if strings.Contains(path, dir) {
			return true
		}
	}

	return false
}