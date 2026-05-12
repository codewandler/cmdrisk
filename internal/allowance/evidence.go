package allowance

import "github.com/codewandler/cmdrisk/internal/model"

func EvidenceForMatch(match model.AllowanceMatch) []model.Fact {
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
