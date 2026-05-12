package explain

import "github.com/codewandler/cmdrisk/internal/model"

type DecisionInput struct {
	Action    string
	Reasons   []string
	Rationale string
}

type Input struct {
	Facts                []model.Fact
	Behaviors            []model.Behavior
	Targets              []model.Target
	PreservedConstraints []model.PreservedConstraint
	DerivedFlags         []string
	Confidence           string
	Dimensions           []model.DimensionResult
	Decision             DecisionInput
}

type Output struct {
	Summary       string
	PolicyReasons []string
	DerivedFlags  []string
	Confidence    string
	Dimensions    []Dimension
	Facts         []model.Fact
	Behaviors     []model.Behavior
	Constraints   []string
	Targets       []model.Target
}

type Dimension struct {
	Name     string
	Severity int
	Reason   string
	Evidence []string
}

func Build(in Input) Output {
	out := Output{
		Summary:       in.Decision.Rationale,
		PolicyReasons: append([]string(nil), in.Decision.Reasons...),
		DerivedFlags:  append([]string(nil), in.DerivedFlags...),
		Confidence:    in.Confidence,
		Facts:         append([]model.Fact(nil), in.Facts...),
		Behaviors:     append([]model.Behavior(nil), in.Behaviors...),
		Targets:       append([]model.Target(nil), in.Targets...),
	}
	for _, constraint := range in.PreservedConstraints {
		out.Constraints = append(out.Constraints, string(constraint))
	}
	for _, dimension := range in.Dimensions {
		out.Dimensions = append(out.Dimensions, Dimension{
			Name:     string(dimension.Name),
			Severity: dimension.Severity,
			Reason:   dimension.Reason,
			Evidence: formatEvidence(dimension.Evidence),
		})
	}
	return out
}

func formatEvidence(items []model.Fact) []string {
	out := make([]string, 0, len(items))
	for _, fact := range items {
		text := fact.Detail
		if fact.Subject != "" {
			if text != "" {
				text = fact.Subject + ": " + text
			} else {
				text = fact.Subject
			}
		}
		out = append(out, text)
	}
	return out
}
