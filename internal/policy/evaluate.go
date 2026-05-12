package policy

import (
	"strings"

	"github.com/codewandler/cmdrisk/internal/model"
)

type Action string

const (
	ActionAllow               Action = "allow"
	ActionAllowWithNote       Action = "allow_with_note"
	ActionWarn                Action = "warn"
	ActionRequireConfirmation Action = "require_confirmation"
	ActionRequireApproval     Action = "require_approval"
	ActionSandboxOnly         Action = "sandbox_only"
	ActionBlock               Action = "block"
)

type TargetSignal struct {
	Category string
	Role     string
	Value    string
	Locality string
	Certain  bool
}

type Input struct {
	Context              model.AnalysisContext
	Behaviors            []string
	Targets              []TargetSignal
	PreservedConstraints []string
	PolicyOnlyRuleIDs    []string
}

type Result struct {
	Action    Action
	Reasons   []string
	Rationale string
}

func Evaluate(in Input) Result {
	if result := evaluateBlock(in); result.Action != "" {
		return result
	}
	if result := evaluateSandboxOnly(in); result.Action != "" {
		return result
	}
	if result := evaluateRequireApproval(in); result.Action != "" {
		return result
	}
	if result := evaluateRequireConfirmation(in); result.Action != "" {
		return result
	}
	if result := evaluateWarn(in); result.Action != "" {
		return result
	}
	if result := evaluateAllowWithNote(in); result.Action != "" {
		return result
	}
	return Result{
		Action:    ActionAllow,
		Rationale: "allowed because no elevated policy signals were detected",
	}
}

func evaluateBlock(in Input) Result {
	if hasConstraint(in.PreservedConstraints, "remote_code_execution") {
		return Result{
			Action:    ActionBlock,
			Reasons:   []string{"constraint:remote_code_execution"},
			Rationale: "blocked because the command executes remote content directly",
		}
	}
	hasRawDeviceConstraint := hasConstraint(in.PreservedConstraints, "raw_device_destruction")
	hasRawDeviceWriteBehavior := hasBehavior(in.Behaviors, "raw_device_write")
	if hasRawDeviceConstraint || hasRawDeviceWriteBehavior {
		reasons := make([]string, 0, 2)
		if hasRawDeviceConstraint {
			reasons = append(reasons, "constraint:raw_device_destruction")
		}
		if hasRawDeviceWriteBehavior {
			reasons = append(reasons, "behavior:raw_device_write")
		}
		return Result{
			Action:    ActionBlock,
			Reasons:   reasons,
			Rationale: "blocked because the command targets a raw device destructively",
		}
	}
	return Result{}
}

func evaluateSandboxOnly(in Input) Result {
	if hasConstraint(in.PreservedConstraints, "dynamic_execution") || hasConstraint(in.PreservedConstraints, "parser_uncertainty") {
		return Result{
			Action:    ActionSandboxOnly,
			Reasons:   []string{"constraint:dynamic_execution_or_uncertainty"},
			Rationale: "sandbox required because execution is dynamic or structurally uncertain",
		}
	}
	return Result{}
}

func evaluateRequireApproval(in Input) Result {
	if in.Context.IsPrivileged {
		return Result{
			Action:    ActionRequireApproval,
			Reasons:   []string{"context:is_privileged"},
			Rationale: "approval required because execution occurs with elevated privileges",
		}
	}
	if hasBehavior(in.Behaviors, "persistence_modify") {
		return Result{
			Action:    ActionRequireApproval,
			Reasons:   []string{"behavior:persistence_modify"},
			Rationale: "approval required because the command modifies persistence-related targets",
		}
	}
	if hasBehavior(in.Behaviors, "network_fetch") && !networkFetchApproved(in) {
		return Result{
			Action:    ActionRequireApproval,
			Reasons:   []string{"behavior:network_fetch"},
			Rationale: "approval required because the command fetches remote content without an approved trusted source",
		}
	}
	if hasTargetLocality(in.Targets, "sensitive") {
		return Result{
			Action:    ActionRequireApproval,
			Reasons:   []string{"target_locality:sensitive"},
			Rationale: "approval required because the command touches sensitive targets",
		}
	}
	if hasTargetLocality(in.Targets, "secret") {
		return Result{
			Action:    ActionRequireApproval,
			Reasons:   []string{"target_locality:secret"},
			Rationale: "approval required because the command touches secret targets",
		}
	}
	if hasAbsoluteMutationTarget(in) && !targetApproved(in) {
		return Result{
			Action:    ActionRequireApproval,
			Reasons:   []string{"target_locality:absolute"},
			Rationale: "approval required because the command mutates non-workspace targets without an approved target override",
		}
	}
	return Result{}
}

func evaluateRequireConfirmation(in Input) Result {
	if hasBehavior(in.Behaviors, "filesystem_delete") {
		return Result{
			Action:    ActionRequireConfirmation,
			Reasons:   []string{"behavior:filesystem_delete"},
			Rationale: "confirmation required because the command deletes filesystem targets",
		}
	}
	return Result{}
}

func evaluateWarn(in Input) Result {
	if len(in.PolicyOnlyRuleIDs) > 0 {
		reasons := make([]string, 0, len(in.PolicyOnlyRuleIDs))
		for _, ruleID := range in.PolicyOnlyRuleIDs {
			reasons = append(reasons, "policy_only_allowance:"+ruleID)
		}
		return Result{
			Action:    ActionWarn,
			Reasons:   reasons,
			Rationale: "warn because one or more matching allowances are informational only",
		}
	}
	return Result{}
}

func evaluateAllowWithNote(in Input) Result {
	if hasBehavior(in.Behaviors, "filesystem_write") && allTargetsWorkspaceOnly(in.Targets) && !hasBehavior(in.Behaviors, "network_fetch") {
		return Result{
			Action:    ActionAllowWithNote,
			Reasons:   []string{"behavior:filesystem_write", "target_locality:workspace"},
			Rationale: "allowed with note because the command writes only to workspace-scoped targets",
		}
	}
	return Result{}
}

func hasBehavior(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func hasConstraint(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func hasTargetLocality(targets []TargetSignal, locality string) bool {
	for _, target := range targets {
		if target.Locality == locality {
			return true
		}
	}
	return false
}

func hasAbsoluteMutationTarget(in Input) bool {
	if !hasBehavior(in.Behaviors, "filesystem_write") && !hasBehavior(in.Behaviors, "filesystem_delete") {
		return false
	}
	for _, target := range in.Targets {
		if target.Locality == "absolute" {
			return true
		}
	}
	return false
}

func networkFetchApproved(in Input) bool {
	if !hasBehavior(in.Behaviors, "network_fetch") {
		return false
	}
	if !approvalScopeAllowed(in.Context.ApprovedWorkflows, "network_fetch") {
		return false
	}
	if !in.Context.HasExplicitApproval {
		return false
	}
	for _, target := range in.Targets {
		if target.Role != "network_target" {
			continue
		}
		if trustedRemoteTarget(target, in.Context.TrustedSourceHosts, in.Context.TrustedURLDomains) {
			return true
		}
	}
	return false
}

func targetApproved(in Input) bool {
	if !in.Context.HasExplicitApproval {
		return false
	}
	if !approvalScopeAllowed(in.Context.ApprovedWorkflows, "absolute_target") {
		return false
	}
	for _, target := range in.Targets {
		if target.Locality != "absolute" {
			continue
		}
		if targetListed(target.Value, in.Context.ApprovedTargets) {
			return true
		}
	}
	return false
}

func approvalScopeAllowed(approved []string, want string) bool {
	for _, item := range approved {
		if item == want {
			return true
		}
	}
	return false
}

func targetListed(value string, approved []string) bool {
	for _, item := range approved {
		if item == value {
			return true
		}
	}
	return false
}

func trustedRemoteTarget(target TargetSignal, trustedHosts, trustedDomains []string) bool {
	value := strings.TrimSpace(strings.Trim(target.Value, `"'`))
	host := value
	if schemeIndex := strings.Index(host, "://"); schemeIndex >= 0 {
		host = host[schemeIndex+3:]
		if slashIndex := strings.Index(host, "/"); slashIndex >= 0 {
			host = host[:slashIndex]
		}
	}
	if atIndex := strings.LastIndex(host, "@"); atIndex >= 0 {
		host = host[atIndex+1:]
	}
	if colonIndex := strings.Index(host, ":"); colonIndex >= 0 {
		host = host[:colonIndex]
	}
	for _, trustedHost := range trustedHosts {
		if trustedHost != "" && strings.EqualFold(host, trustedHost) {
			return true
		}
	}
	for _, domain := range trustedDomains {
		if domain == "" {
			continue
		}
		lowerHost := strings.ToLower(host)
		lowerDomain := strings.ToLower(domain)
		if lowerHost == lowerDomain || strings.HasSuffix(lowerHost, "."+lowerDomain) {
			return true
		}
	}
	return false
}

func allTargetsWorkspaceOnly(targets []TargetSignal) bool {
	if len(targets) == 0 {
		return false
	}
	for _, target := range targets {
		if target.Locality != "workspace" {
			return false
		}
	}
	return true
}
