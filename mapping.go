package cmdrisk

import "github.com/codewandler/cmdrisk/internal/model"

func mapConstraints(constraints []model.PreservedConstraint) []string {
	mapped := make([]string, 0, len(constraints))
	seen := make(map[string]struct{}, len(constraints))
	for _, constraint := range constraints {
		value := string(constraint)
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		mapped = append(mapped, value)
	}
	return mapped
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

func mapAllowanceMatches(matches []model.AllowanceMatch) []AllowanceMatch {
	mapped := make([]AllowanceMatch, 0, len(matches))
	for _, match := range matches {
		mapped = append(mapped, AllowanceMatch{
			RuleID:      match.RuleID,
			Subject:     match.Candidate.Value,
			Reason:      match.Adjustment.Reason,
			PolicyOnly:  match.PolicyOnly,
			Specificity: match.Specificity,
		})
	}
	return mapped
}

func mapRiskDimensions(items []model.DimensionResult) []RiskDimension {
	out := make([]RiskDimension, 0, len(items))
	for _, item := range items {
		if item.Severity == 0 {
			continue
		}
		evidence := make([]string, 0, len(item.Evidence))
		for _, fact := range item.Evidence {
			text := fact.Detail
			if fact.Subject != "" {
				if text != "" {
					text = fact.Subject + ": " + text
				} else {
					text = fact.Subject
				}
			}
			evidence = append(evidence, text)
		}
		out = append(out, RiskDimension{
			Name:     string(item.Name),
			Severity: item.Severity,
			Reason:   item.Reason,
			Evidence: evidence,
		})
	}
	return out
}
