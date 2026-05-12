package cmdrisk

import (
	"github.com/codewandler/cmdrisk/internal/analysis"
	"github.com/codewandler/cmdrisk/internal/model"
)

type Fact struct {
	Kind    string `json:"kind"`
	Subject string `json:"subject,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

func mapFacts(items []model.Fact) []Fact {
	facts := make([]Fact, 0, len(items))
	for _, item := range items {
		facts = append(facts, Fact{Kind: item.Kind, Subject: item.Subject, Detail: item.Detail})
	}
	return facts
}

func mapTargets(items []model.Target) []Target {
	out := make([]Target, 0, len(items))
	for _, item := range items {
		var observation *TargetObservation
		if item.Observation != nil {
			observation = &TargetObservation{
				Exists:          item.Observation.Exists,
				IsEmpty:         item.Observation.IsEmpty,
				ContentClass:    item.Observation.ContentClass,
				Sensitivity:     item.Observation.Sensitivity,
				ContainsSecrets: item.Observation.ContainsSecrets,
				IsExecutable:    item.Observation.IsExecutable,
				Source:          item.Observation.Source,
				ObservedAt:      item.Observation.ObservedAt,
				Confidence:      item.Observation.Confidence,
			}
		}
		out = append(out, Target{
			Category:    item.Category,
			Role:        item.Role,
			Value:       item.Value,
			Locality:    item.Locality,
			Certain:     item.Certain,
			Observation: observation,
		})
	}
	return out
}

func mapBehaviors(items []model.Behavior) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, string(item))
	}
	return out
}

func mapExpansion(info *analysis.ExpansionInfo) *Expansion {
	if info == nil {
		return nil
	}
	cmds := make([]ExpansionCommand, 0, len(info.Commands))
	for _, cmd := range info.Commands {
		cmds = append(cmds, ExpansionCommand{
			Raw:        cmd.Raw,
			FromTarget: cmd.FromTarget,
			Action:     cmd.Action,
		})
	}
	return &Expansion{
		Runner:         info.Runner,
		DefinitionFile: info.DefinitionFile,
		Target:         info.Target,
		Commands:       cmds,
		Uncertain:      info.Uncertain,
		Warnings:       append([]string(nil), info.Warnings...),
	}
}
