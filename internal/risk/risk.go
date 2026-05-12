package risk

import "github.com/codewandler/cmdrisk/internal/model"

func Evaluate(input model.RiskInput) model.RiskResult {
	dimensions := scoreDimensions(input)
	return model.RiskResult{
		Dimensions:   dimensions,
		DerivedFlags: derivedFlags(dimensions, input.PreservedConstraints),
		Confidence:   confidence(input, dimensions),
	}
}
