package model

import "github.com/codewandler/cmdrisk/internal/parse"

type Operation struct {
	UnitID      string
	Span        parse.Span
	Executable  string
	Kind        string
	TargetValue string
	Certain     bool
	Source      string
}

type Target struct {
	UnitID      string
	Span        parse.Span
	Executable  string
	Category    string
	Role        string
	Value       string
	Locality    string
	Certain     bool
	Source      string
	Observation *TargetObservation
}

type TargetObservation struct {
	Exists          *bool
	IsEmpty         *bool
	ContentClass    string
	Sensitivity     string
	ContainsSecrets *bool
	IsExecutable    *bool
	Source          string
	ObservedAt      string
	Confidence      string
}
type Behavior string

const (
	BehaviorFilesystemRead    Behavior = "filesystem_read"
	BehaviorFilesystemWrite   Behavior = "filesystem_write"
	BehaviorFilesystemDelete  Behavior = "filesystem_delete"
	BehaviorNetworkFetch      Behavior = "network_fetch"
	BehaviorRemoteExecution   Behavior = "remote_execution"
	BehaviorCommandExecution  Behavior = "command_execution"
	BehaviorDynamicExecution  Behavior = "dynamic_execution"
	BehaviorPersistenceModify Behavior = "persistence_modify"
	BehaviorRawDeviceWrite    Behavior = "raw_device_write"
)
