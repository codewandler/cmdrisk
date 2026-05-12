package behavior

import (
	"sort"

	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/codewandler/cmdrisk/internal/semantic"
)

func Classify(ops []model.Operation, targets []model.Target) ([]model.Behavior, []model.Fact) {
	seen := make(map[model.Behavior]struct{})
	facts := make([]model.Fact, 0)

	for _, op := range ops {
		switch op.Kind {
		case string(model.BehaviorFilesystemRead):
			seen[model.BehaviorFilesystemRead] = struct{}{}
		case string(model.BehaviorFilesystemWrite):
			seen[model.BehaviorFilesystemWrite] = struct{}{}
		case string(model.BehaviorFilesystemDelete):
			seen[model.BehaviorFilesystemDelete] = struct{}{}
		case string(model.BehaviorNetworkFetch):
			seen[model.BehaviorNetworkFetch] = struct{}{}
		case string(model.BehaviorRemoteExecution):
			seen[model.BehaviorRemoteExecution] = struct{}{}
		case string(model.BehaviorCommandExecution):
			seen[model.BehaviorCommandExecution] = struct{}{}
		case string(model.BehaviorDynamicExecution):
			seen[model.BehaviorDynamicExecution] = struct{}{}
		case string(model.BehaviorPersistenceModify):
			seen[model.BehaviorPersistenceModify] = struct{}{}
		case string(model.BehaviorRawDeviceWrite):
			seen[model.BehaviorRawDeviceWrite] = struct{}{}
		}
	}

	for _, target := range targets {
		if isPersistenceTarget(target) {
			seen[model.BehaviorPersistenceModify] = struct{}{}
		}
	}

	out := make([]model.Behavior, 0, len(seen))
	for behavior := range seen {
		out = append(out, behavior)
		facts = append(facts, model.Fact{Kind: "behavior", Subject: string(behavior), Detail: "derived from semantic operations"})
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, facts
}

func isPersistenceTarget(target model.Target) bool {
	return target.Role == "persistence_target" || semantic.IsPersistenceTargetPath(target.Value)
}
