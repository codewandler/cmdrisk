package allowance

import (
	"sort"

	"github.com/codewandler/cmdrisk/internal/model"
)

type Evaluation struct {
	Matches              []model.AllowanceMatch
	PreservedConstraints []model.PreservedConstraint
}

func Evaluate(set model.AllowanceSet, candidates []model.AllowanceCandidate, constraints []model.PreservedConstraint) (Evaluation, error) {
	rules, err := compile(set)
	if err != nil {
		return Evaluation{}, err
	}

	matches := make([]model.AllowanceMatch, 0)
	for _, rule := range rules {
		for _, candidate := range candidates {
			for _, selector := range rule.selectors {
				if !matchSelector(selector, candidate) {
					continue
				}
				matches = append(matches, model.AllowanceMatch{
					RuleID:      rule.id,
					PolicyOnly:  rule.policyOnly,
					Candidate:   candidate,
					Adjustment:  rule.adjustment,
					Specificity: selectorSpecificity(selector),
				})
			}
		}
	}

	sort.SliceStable(matches, func(i, j int) bool {
		return matches[i].Specificity > matches[j].Specificity
	})

	return Evaluation{
		Matches:              matches,
		PreservedConstraints: append([]model.PreservedConstraint(nil), constraints...),
	}, nil
}
