package allowance

import (
	"fmt"

	"github.com/codewandler/cmdrisk/internal/model"
)

func Validate(set model.AllowanceSet) error {
	seen := make(map[string]struct{}, len(set.Rules))
	for _, rule := range set.Rules {
		if rule.ID == "" {
			return fmt.Errorf("allowance rule id must not be empty")
		}
		if _, ok := seen[rule.ID]; ok {
			return fmt.Errorf("duplicate allowance rule id %q", rule.ID)
		}
		seen[rule.ID] = struct{}{}
		if len(rule.Selectors) == 0 {
			return fmt.Errorf("allowance rule %q must have at least one selector", rule.ID)
		}
		for _, selector := range rule.Selectors {
			if !selectorHasCriteria(selector) {
				return fmt.Errorf("allowance rule %q selector must include at least one matching criterion", rule.ID)
			}
		}
		if rule.Adjustment.Reason == "" {
			return fmt.Errorf("allowance rule %q must include an adjustment reason", rule.ID)
		}
	}
	return nil
}

func selectorHasCriteria(sel model.Selector) bool {
	return sel.TargetCategory != "" ||
		sel.TargetRole != "" ||
		sel.Behavior != "" ||
		sel.Executable != "" ||
		sel.PathPrefix != "" ||
		sel.ExactPath != "" ||
		sel.Host != "" ||
		sel.Domain != "" ||
		sel.Locality != "" ||
		sel.RequiresCertainty
}
