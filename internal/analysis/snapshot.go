package analysis

import "github.com/codewandler/cmdrisk/internal/model"

type Snapshot struct {
	Facts                []model.Fact
	Behaviors            []model.Behavior
	Targets              []model.Target
	AllowanceMatches     []model.AllowanceMatch
	PreservedConstraints []model.PreservedConstraint
	RiskDimensions       []model.DimensionResult
	DerivedFlags         []string
	Confidence           string
	PrimaryExecutable    string
	Subcommand           string
	Operations           []model.Operation
	TargetCandidates     []model.AllowanceCandidate
	Expansion            *ExpansionInfo
}

// ExpansionInfo captures task runner expansion details.
type ExpansionInfo struct {
	Runner         string
	DefinitionFile string
	Target         string
	Commands       []ExpansionCommand
	Uncertain      bool
	Warnings       []string
}

// ExpansionCommand is a single expanded command with its assessment result.
type ExpansionCommand struct {
	Raw        string
	FromTarget string
	Action     string // the decision action for this sub-command
}
