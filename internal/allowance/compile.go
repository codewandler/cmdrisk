package allowance

import "github.com/codewandler/cmdrisk/internal/model"

type compiledRule struct {
	id         string
	policyOnly bool
	selectors  []model.Selector
	adjustment model.AllowanceAdjustment
}

func compile(set model.AllowanceSet) ([]compiledRule, error) {
	if err := Validate(set); err != nil {
		return nil, err
	}

	compiled := make([]compiledRule, 0, len(set.Rules))
	for _, rule := range set.Rules {
		compiled = append(compiled, compiledRule{
			id:         rule.ID,
			policyOnly: rule.PolicyOnly,
			selectors:  append([]model.Selector(nil), rule.Selectors...),
			adjustment: model.AllowanceAdjustment(rule.Adjustment),
		})
	}
	return compiled, nil
}

func selectorSpecificity(sel model.Selector) int {
	score := 0
	if sel.ExactPath != "" {
		score += 5
	}
	if sel.PathPrefix != "" {
		score += 3
	}
	if sel.Executable != "" {
		score += 2
	}
	if sel.TargetRole != "" || sel.TargetCategory != "" || sel.Behavior != "" {
		score++
	}
	if sel.Host != "" || sel.Domain != "" || sel.Locality != "" {
		score++
	}
	if sel.RequiresCertainty {
		score++
	}
	return score
}
