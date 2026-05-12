package resource

import (
	"strings"

	"github.com/codewandler/cmdrisk/internal/model"
)

func Enrich(targets []model.Target, observations []model.ResourceObservation) ([]model.Target, []model.Fact) {
	out := make([]model.Target, 0, len(targets))
	facts := make([]model.Fact, 0)
	for _, target := range targets {
		enriched := target
		if obs, ok := matchObservation(target, observations); ok {
			enriched.Observation = &model.TargetObservation{
				Exists:          obs.Exists,
				IsEmpty:         obs.IsEmpty,
				ContentClass:    obs.ContentClass,
				Sensitivity:     obs.Sensitivity,
				ContainsSecrets: obs.ContainsSecrets,
				IsExecutable:    obs.IsExecutable,
				Source:          obs.Source,
				ObservedAt:      obs.ObservedAt,
				Confidence:      obs.Confidence,
			}
			facts = append(facts, model.Fact{Kind: "resource_observation", Subject: target.Value, Detail: "matched observed resource state"})
		}
		out = append(out, enriched)
	}
	return out, facts
}

func matchObservation(target model.Target, observations []model.ResourceObservation) (model.ResourceObservation, bool) {
	normalizedTarget := strings.Trim(target.Value, `"'`)
	for _, obs := range observations {
		if obs.ExactPath != "" && normalizedTarget == obs.ExactPath {
			return obs, true
		}
	}
	return model.ResourceObservation{}, false
}
