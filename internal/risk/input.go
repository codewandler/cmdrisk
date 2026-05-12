package risk

import "github.com/codewandler/cmdrisk/internal/model"

func Input(context model.AnalysisContext, candidates []model.AllowanceCandidate, matches []model.AllowanceMatch, constraints []model.PreservedConstraint, facts []model.Fact) model.RiskInput {
	return model.RiskInput{
		Context:              context,
		Candidates:           append([]model.AllowanceCandidate(nil), candidates...),
		AllowanceMatches:     append([]model.AllowanceMatch(nil), matches...),
		PreservedConstraints: append([]model.PreservedConstraint(nil), constraints...),
		Facts:                append([]model.Fact(nil), facts...),
	}
}
