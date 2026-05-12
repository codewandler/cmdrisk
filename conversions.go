package cmdrisk

import (
	"os"

	"github.com/codewandler/cmdrisk/internal/model"
)

func toModelAllowanceSet(set AllowanceSet) model.AllowanceSet {
	rules := make([]model.AllowanceRule, 0, len(set.Rules))
	for _, rule := range set.Rules {
		selectors := make([]model.Selector, 0, len(rule.Selectors))
		for _, selector := range rule.Selectors {
			selectors = append(selectors, model.Selector{
				TargetCategory:    selector.TargetCategory,
				TargetRole:        selector.TargetRole,
				Behavior:          selector.Behavior,
				Executable:        selector.Executable,
				PathPrefix:        selector.PathPrefix,
				ExactPath:         selector.ExactPath,
				Host:              selector.Host,
				Domain:            selector.Domain,
				Locality:          selector.Locality,
				RequiresCertainty: selector.RequiresCertainty,
			})
		}
		rules = append(rules, model.AllowanceRule{
			ID:          rule.ID,
			Description: rule.Description,
			Selectors:   selectors,
			Adjustment: model.AllowanceAdjustment{
				SeverityDelta: rule.Adjustment.SeverityDelta,
				TrustBoost:    rule.Adjustment.TrustBoost,
				Reason:        rule.Adjustment.Reason,
			},
			PolicyOnly: rule.PolicyOnly,
		})
	}
	return model.AllowanceSet{Rules: rules}
}

func toAnalysisContext(ctx Context) model.AnalysisContext {
	out := model.NormalizeContext(
		model.Environment(ctx.Environment),
		ctx.IsPrivileged,
		ctx.Sandboxed,
		ctx.Disposable,
		ctx.Interactive,
		model.CommandOrigin(ctx.Trust.CommandOrigin),
		ctx.Asset.SensitivePathPrefixes,
		ctx.Asset.SecretPathPrefixes,
		ctx.Asset.WorkspacePathPrefixes,
		ctx.Trust.TrustedSourceHosts,
		ctx.Trust.TrustedURLDomains,
		ctx.Authorization.ApprovedWorkflows,
		ctx.Authorization.ApprovedTargets,
		ctx.Authorization.HasExplicitApproval,
	)
	out.WorkingDirectory = ctx.WorkingDirectory
	if ctx.WorkingDirectory != "" {
		out.FileReader = os.ReadFile
	}
	out.ResourceObservations = make([]model.ResourceObservation, 0, len(ctx.Resources.Observations))
	for _, obs := range ctx.Resources.Observations {
		out.ResourceObservations = append(out.ResourceObservations, model.ResourceObservation{
			ExactPath:       obs.ExactPath,
			Category:        obs.Category,
			Exists:          obs.Exists,
			IsEmpty:         obs.IsEmpty,
			ContentClass:    obs.ContentClass,
			Sensitivity:     obs.Sensitivity,
			ContainsSecrets: obs.ContainsSecrets,
			IsExecutable:    obs.IsExecutable,
			Source:          obs.Source,
			ObservedAt:      obs.ObservedAt,
			Confidence:      obs.Confidence,
		})
	}
	return out
}
