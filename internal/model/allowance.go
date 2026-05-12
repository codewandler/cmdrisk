package model

import (
	"strings"

	"github.com/codewandler/cmdrisk/internal/parse"
)

type Environment string

type CommandOrigin string

type AnalysisContext struct {
	Environment           Environment
	IsPrivileged          bool
	Sandboxed             bool
	Disposable            bool
	Interactive           bool
	CommandOrigin         CommandOrigin
	SensitivePathPrefixes []string
	SecretPathPrefixes    []string
	WorkspacePathPrefixes []string
	TrustedSourceHosts    []string
	TrustedURLDomains     []string
	ApprovedWorkflows     []string
	ApprovedTargets       []string
	HasExplicitApproval   bool
	ResourceObservations  []ResourceObservation
	WorkingDirectory      string
	FileReader            func(string) ([]byte, error)
}

type ResourceObservation struct {
	ExactPath       string
	Category        string
	Exists          *bool
	IsEmpty         *bool
	ContentClass    string
	Sensitivity     string
	ContainsSecrets *bool
	IsExecutable    *bool
	Source          string
	ObservedAt      string
	Confidence      string
}
type AllowanceSet struct {
	Rules []AllowanceRule
}

type AllowanceRule struct {
	ID          string
	Description string
	Selectors   []Selector
	Adjustment  AllowanceAdjustment
	PolicyOnly  bool
}

type Selector struct {
	TargetCategory    string
	TargetRole        string
	Behavior          string
	Executable        string
	PathPrefix        string
	ExactPath         string
	Host              string
	Domain            string
	Locality          string
	RequiresCertainty bool
}

type AllowanceCandidate struct {
	UnitID         string
	Span           parse.Span
	Executable     string
	Behavior       string
	TargetCategory string
	TargetRole     string
	Value          string
	Locality       string
	Certain        bool
	Source         string
}

type AllowanceAdjustment struct {
	SeverityDelta int
	TrustBoost    int
	Reason        string
}

type AllowanceMatch struct {
	RuleID      string
	PolicyOnly  bool
	Candidate   AllowanceCandidate
	Adjustment  AllowanceAdjustment
	Specificity int
}

type PreservedConstraint string

const (
	ConstraintParserUncertainty       PreservedConstraint = "parser_uncertainty"
	ConstraintDynamicExecution        PreservedConstraint = "dynamic_execution"
	ConstraintRemoteCodeExecution     PreservedConstraint = "remote_code_execution"
	ConstraintRawDeviceDestruction    PreservedConstraint = "raw_device_destruction"
	ConstraintPersistenceModification PreservedConstraint = "persistence_modification"
)

func NormalizeContext(environment Environment, isPrivileged bool, sandboxed bool, disposable bool, interactive bool, commandOrigin CommandOrigin, sensitivePathPrefixes []string, secretPathPrefixes []string, workspacePathPrefixes []string, trustedSourceHosts []string, trustedURLDomains []string, approvedWorkflows []string, approvedTargets []string, hasExplicitApproval bool) AnalysisContext {
	return AnalysisContext{
		Environment:           environment,
		IsPrivileged:          isPrivileged,
		Sandboxed:             sandboxed,
		Disposable:            disposable,
		Interactive:           interactive,
		CommandOrigin:         commandOrigin,
		SensitivePathPrefixes: append([]string(nil), sensitivePathPrefixes...),
		SecretPathPrefixes:    append([]string(nil), secretPathPrefixes...),
		WorkspacePathPrefixes: append([]string(nil), workspacePathPrefixes...),
		TrustedSourceHosts:    append([]string(nil), trustedSourceHosts...),
		TrustedURLDomains:     append([]string(nil), trustedURLDomains...),
		ApprovedWorkflows:     append([]string(nil), approvedWorkflows...),
		ApprovedTargets:       append([]string(nil), approvedTargets...),
		HasExplicitApproval:   hasExplicitApproval,
	}
}

func DetectConstraintsFromCommand(command string) []PreservedConstraint {
	constraints := make([]PreservedConstraint, 0)
	lower := strings.ToLower(command)
	if strings.Contains(command, "$(") || strings.Contains(command, "`") {
		constraints = append(constraints, ConstraintParserUncertainty)
	}
	if strings.Contains(lower, "eval ") {
		constraints = append(constraints, ConstraintDynamicExecution)
	}
	if strings.Contains(lower, "|") && (strings.Contains(lower, "| bash") || strings.Contains(lower, "| sh") || strings.Contains(lower, "| python") || strings.Contains(lower, "| perl")) {
		constraints = append(constraints, ConstraintRemoteCodeExecution)
	}
	if strings.Contains(lower, "/dev/") && (strings.Contains(lower, "dd ") || strings.Contains(lower, "mkfs") || strings.Contains(lower, "wipefs")) {
		constraints = append(constraints, ConstraintRawDeviceDestruction)
	}
	if strings.Contains(lower, "crontab") || strings.Contains(lower, "/etc/cron") || strings.Contains(lower, ".bashrc") || strings.Contains(lower, "systemctl enable") {
		constraints = append(constraints, ConstraintPersistenceModification)
	}
	return dedupeConstraints(constraints)
}

func DedupeConstraints(items []PreservedConstraint) []PreservedConstraint {
	return dedupeConstraints(items)
}

func dedupeConstraints(items []PreservedConstraint) []PreservedConstraint {
	seen := make(map[PreservedConstraint]struct{}, len(items))
	out := make([]PreservedConstraint, 0, len(items))
	for _, item := range items {
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out
}
