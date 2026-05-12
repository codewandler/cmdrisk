package taskrunner

import (
	"fmt"
	"strings"
)

// ExpandedCommand is a single shell command resolved from a task definition.
type ExpandedCommand struct {
	Raw        string // shell command string from the definition
	FromTarget string // which target produced this command
}

// Warning captures non-fatal issues during expansion.
type Warning struct {
	Code    string
	Message string
}

// ExpansionResult is the output of expanding a task runner invocation.
type ExpansionResult struct {
	Runner         string
	DefinitionFile string
	Target         string
	Commands       []ExpandedCommand
	Warnings       []Warning
	Uncertain      bool
}

// RunnerKind identifies a supported task runner.
type RunnerKind string

const (
	RunnerTask RunnerKind = "task"
)

// Detect checks if the given executable and args represent a task runner invocation.
// Returns the runner kind and target, or empty strings if not a runner.
func Detect(executable string, args []string) (RunnerKind, string) {
	switch executable {
	case "task":
		target := firstNonFlag(args)
		if target == "" {
			return "", ""
		}
		return RunnerTask, target
	}
	return "", ""
}

// Expand resolves a task runner invocation into its constituent shell commands.
func Expand(runner RunnerKind, target string, workDir string, readFile func(string) ([]byte, error)) (ExpansionResult, error) {
	switch runner {
	case RunnerTask:
		return expandTaskfile(target, workDir, readFile)
	default:
		return ExpansionResult{}, fmt.Errorf("unsupported runner: %s", runner)
	}
}

func expandTaskfile(target string, workDir string, readFile func(string) ([]byte, error)) (ExpansionResult, error) {
	path, data, err := findTaskfile(workDir, readFile)
	if err != nil {
		return ExpansionResult{
			Runner:    string(RunnerTask),
			Target:    target,
			Uncertain: true,
			Warnings:  []Warning{{Code: "definition_not_found", Message: err.Error()}},
		}, fmt.Errorf("task expansion: %w", err)
	}

	root, err := parseTaskfile(data)
	if err != nil {
		return ExpansionResult{
			Runner:         string(RunnerTask),
			DefinitionFile: path,
			Target:         target,
			Uncertain:      true,
			Warnings:       []Warning{{Code: "parse_failed", Message: err.Error()}},
		}, fmt.Errorf("task expansion: %w", err)
	}

	commands, warnings, err := resolveTaskfileTarget(root, target, nil)
	if err != nil {
		return ExpansionResult{
			Runner:         string(RunnerTask),
			DefinitionFile: path,
			Target:         target,
			Uncertain:      true,
			Warnings:       append(warnings, Warning{Code: "target_not_found", Message: err.Error()}),
		}, fmt.Errorf("task expansion: %w", err)
	}

	uncertain := false
	for _, w := range warnings {
		switch w.Code {
		case "circular_dependency", "dep_resolution_failed", "task_ref_resolution_failed", "include_not_resolved", "template_variable":
			uncertain = true
		}
		if uncertain {
			break
		}
	}

	return ExpansionResult{
		Runner:         string(RunnerTask),
		DefinitionFile: path,
		Target:         target,
		Commands:       commands,
		Warnings:       warnings,
		Uncertain:      uncertain,
	}, nil
}

func firstNonFlag(args []string) string {
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		return arg
	}
	return ""
}
