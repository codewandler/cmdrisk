package risk

import "github.com/codewandler/cmdrisk/internal/model"

func confidence(input model.RiskInput, dimensions []model.DimensionResult) string {
	uncertainty := severityOf(dimensions, model.DimensionUncertainty)
	switch {
	case uncertainty >= 3:
		return "low"
	case uncertainty == 2:
		return "moderate"
	case len(input.PreservedConstraints) > 0:
		return "moderate"
	default:
		return "high"
	}
}
