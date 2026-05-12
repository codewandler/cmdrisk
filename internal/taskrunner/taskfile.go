package taskrunner

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// taskfileRoot represents the full Taskfile.yaml structure.
type taskfileRoot struct {
	Tasks    map[string]taskfileTask    `yaml:"-"`
	Includes map[string]taskfileInclude `yaml:"includes"`
	RawTasks yaml.Node                  `yaml:"-"`
}

func (r *taskfileRoot) UnmarshalYAML(value *yaml.Node) error {
	// Decode includes and other fields normally
	type plain struct {
		Includes map[string]taskfileInclude `yaml:"includes"`
	}
	var p plain
	if err := value.Decode(&p); err != nil {
		// Non-fatal — includes are optional
		p.Includes = nil
	}
	r.Includes = p.Includes

	// Find the "tasks" key and decode it with our custom logic
	r.Tasks = make(map[string]taskfileTask)
	if value.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i < len(value.Content)-1; i += 2 {
		if value.Content[i].Value == "tasks" {
			return r.decodeTasks(value.Content[i+1])
		}
	}
	return nil
}

func (r *taskfileRoot) decodeTasks(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("tasks must be a mapping")
	}
	for i := 0; i < len(node.Content)-1; i += 2 {
		name := node.Content[i].Value
		taskNode := node.Content[i+1]
		task, err := decodeTask(taskNode)
		if err != nil {
			return fmt.Errorf("decode task %q: %w", name, err)
		}
		r.Tasks[name] = task
	}
	return nil
}

type taskfileInclude struct {
	Taskfile string `yaml:"taskfile"`
	Dir      string `yaml:"dir"`
}

func (inc *taskfileInclude) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		inc.Taskfile = value.Value
		return nil
	}
	type plain taskfileInclude
	return value.Decode((*plain)(inc))
}

type taskfileTask struct {
	Deps []taskfileDep
	Cmds []taskfileCmd
	Dir  string
}

// decodeTask handles all task formats:
//   - string: "echo hello"
//   - array: ["cmd1", "cmd2"]
//   - object: {cmds: [...], deps: [...], ...}
func decodeTask(node *yaml.Node) (taskfileTask, error) {
	switch node.Kind {
	case yaml.ScalarNode:
		// Simple string task: hello: echo "Hello"
		return taskfileTask{
			Cmds: []taskfileCmd{{Cmd: node.Value}},
		}, nil
	case yaml.SequenceNode:
		// Array task: build: [cmd1, cmd2]
		var cmds []taskfileCmd
		for _, item := range node.Content {
			cmd, err := decodeCmd(item)
			if err != nil {
				return taskfileTask{}, err
			}
			cmds = append(cmds, cmd)
		}
		return taskfileTask{Cmds: cmds}, nil
	case yaml.MappingNode:
		return decodeTaskObject(node)
	default:
		return taskfileTask{}, fmt.Errorf("unsupported task format: %v", node.Kind)
	}
}

func decodeTaskObject(node *yaml.Node) (taskfileTask, error) {
	var task taskfileTask
	for i := 0; i < len(node.Content)-1; i += 2 {
		key := node.Content[i].Value
		val := node.Content[i+1]
		switch key {
		case "cmds":
			if val.Kind == yaml.SequenceNode {
				for _, item := range val.Content {
					cmd, err := decodeCmd(item)
					if err != nil {
						return task, fmt.Errorf("decode cmd: %w", err)
					}
					task.Cmds = append(task.Cmds, cmd)
				}
			}
		case "cmd":
			// Single cmd shorthand: {cmd: "go test ./..."}
			if val.Kind == yaml.ScalarNode {
				task.Cmds = append(task.Cmds, taskfileCmd{Cmd: val.Value})
			}
		case "deps":
			if val.Kind == yaml.SequenceNode {
				for _, item := range val.Content {
					dep, err := decodeDep(item)
					if err != nil {
						return task, fmt.Errorf("decode dep: %w", err)
					}
					task.Deps = append(task.Deps, dep)
				}
			}
		case "dir":
			if val.Kind == yaml.ScalarNode {
				task.Dir = val.Value
			}
		}
	}
	return task, nil
}

// taskfileDep represents a dependency on another task.
type taskfileDep struct {
	Task string
}

func decodeDep(node *yaml.Node) (taskfileDep, error) {
	switch node.Kind {
	case yaml.ScalarNode:
		return taskfileDep{Task: node.Value}, nil
	case yaml.MappingNode:
		for i := 0; i < len(node.Content)-1; i += 2 {
			if node.Content[i].Value == "task" {
				return taskfileDep{Task: node.Content[i+1].Value}, nil
			}
		}
		// for: loop deps — extract the task name
		for i := 0; i < len(node.Content)-1; i += 2 {
			if node.Content[i].Value == "for" {
				// Loop dep — we can't fully resolve, but extract the task
				for j := 0; j < len(node.Content)-1; j += 2 {
					if node.Content[j].Value == "task" {
						return taskfileDep{Task: node.Content[j+1].Value}, nil
					}
				}
			}
		}
		return taskfileDep{}, fmt.Errorf("dep object missing 'task' key")
	default:
		return taskfileDep{}, fmt.Errorf("unsupported dep format: %v", node.Kind)
	}
}

// taskfileCmd represents a command within a task.
type taskfileCmd struct {
	Cmd      string // shell command string
	TaskRef  string // reference to another task
	Deferred bool   // whether this is a defer command
}

func decodeCmd(node *yaml.Node) (taskfileCmd, error) {
	switch node.Kind {
	case yaml.ScalarNode:
		return taskfileCmd{Cmd: node.Value}, nil
	case yaml.MappingNode:
		return decodeCmdObject(node)
	default:
		return taskfileCmd{}, fmt.Errorf("unsupported cmd format: %v", node.Kind)
	}
}

func decodeCmdObject(node *yaml.Node) (taskfileCmd, error) {
	var cmd taskfileCmd
	isDefer := false
	hasFor := false

	for i := 0; i < len(node.Content)-1; i += 2 {
		key := node.Content[i].Value
		val := node.Content[i+1]
		switch key {
		case "cmd":
			if val.Kind == yaml.ScalarNode {
				cmd.Cmd = val.Value
			}
		case "task":
			cmd.TaskRef = val.Value
		case "defer":
			isDefer = true
			// defer can be a string or an object with task ref
			if val.Kind == yaml.ScalarNode {
				cmd.Cmd = val.Value
				cmd.Deferred = true
			} else if val.Kind == yaml.MappingNode {
				for j := 0; j < len(val.Content)-1; j += 2 {
					if val.Content[j].Value == "task" {
						cmd.TaskRef = val.Content[j+1].Value
						cmd.Deferred = true
					}
				}
			}
		case "for":
			hasFor = true
			// for loops — the cmd is a sibling key, already captured above
		}
	}

	if isDefer {
		cmd.Deferred = true
	}

	// For loops: cmd is already captured from the "cmd" key above
	if hasFor && cmd.Cmd != "" {
		// We have the command template but can't resolve {{.ITEM}}.
		// Keep the cmd as-is — it will be assessed with template markers.
		_ = hasFor
	}

	return cmd, nil
}

// taskfileNames are the filenames to search for, in priority order.
var taskfileNames = []string{"Taskfile.yaml", "Taskfile.yml", "Taskfile.dist.yaml", "Taskfile.dist.yml"}

// findTaskfile locates a Taskfile starting from dir, searching parent directories.
func findTaskfile(dir string, readFile func(string) ([]byte, error)) (string, []byte, error) {
	if readFile == nil {
		readFile = os.ReadFile
	}
	for i := 0; i < 10; i++ {
		for _, name := range taskfileNames {
			path := filepath.Join(dir, name)
			data, err := readFile(path)
			if err == nil {
				return path, data, nil
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", nil, fmt.Errorf("no Taskfile found")
}

// parseTaskfile parses Taskfile YAML content.
func parseTaskfile(data []byte) (taskfileRoot, error) {
	var root taskfileRoot
	if err := yaml.Unmarshal(data, &root); err != nil {
		return root, fmt.Errorf("parse Taskfile: %w", err)
	}
	if root.Tasks == nil {
		root.Tasks = make(map[string]taskfileTask)
	}
	return root, nil
}

// resolveTaskfileTarget extracts the ordered list of shell commands for a target,
// including dependencies and task references. Returns commands in execution order.
func resolveTaskfileTarget(root taskfileRoot, target string, stack []string) ([]ExpandedCommand, []Warning, error) {
	// Handle namespaced targets from includes (e.g. "backend:build")
	if ns, subTarget, ok := splitNamespace(target); ok {
		inc, exists := root.Includes[ns]
		if !exists {
			return nil, nil, fmt.Errorf("target %q not found: namespace %q has no include", target, ns)
		}
		return nil, []Warning{{
			Code:    "include_not_resolved",
			Message: fmt.Sprintf("included taskfile %q for namespace %q not resolved (target %q)", inc.Taskfile, ns, subTarget),
		}}, nil
	}

	// Cycle detection
	for _, s := range stack {
		if s == target {
			return nil, []Warning{{
				Code:    "circular_dependency",
				Message: fmt.Sprintf("circular dependency detected: %s", target),
			}}, nil
		}
	}

	task, ok := root.Tasks[target]
	if !ok {
		return nil, nil, fmt.Errorf("target %q not found in Taskfile", target)
	}

	stack = append(stack, target)
	var commands []ExpandedCommand
	var warnings []Warning

	// Resolve deps first (they execute before the target's cmds)
	for _, dep := range task.Deps {
		depCmds, depWarnings, err := resolveTaskfileTarget(root, dep.Task, stack)
		if err != nil {
			warnings = append(warnings, Warning{
				Code:    "dep_resolution_failed",
				Message: fmt.Sprintf("failed to resolve dep %q: %v", dep.Task, err),
			})
			continue
		}
		commands = append(commands, depCmds...)
		warnings = append(warnings, depWarnings...)
	}

	// Then the target's own cmds (non-deferred first, deferred after)
	var deferred []taskfileCmd
	for _, cmd := range task.Cmds {
		if cmd.Deferred {
			deferred = append(deferred, cmd)
			continue
		}
		resolved, cmdWarnings := resolveCmd(root, target, cmd, stack)
		commands = append(commands, resolved...)
		warnings = append(warnings, cmdWarnings...)
	}
	// Deferred commands execute on task exit (still need assessment)
	for _, cmd := range deferred {
		resolved, cmdWarnings := resolveCmd(root, target, cmd, stack)
		commands = append(commands, resolved...)
		warnings = append(warnings, cmdWarnings...)
	}

	return commands, warnings, nil
}

// resolveCmd resolves a single command entry, handling task references and shell commands.
func resolveCmd(root taskfileRoot, fromTarget string, cmd taskfileCmd, stack []string) ([]ExpandedCommand, []Warning) {
	// Task reference: {task: other-task}
	if cmd.TaskRef != "" {
		refCmds, refWarnings, err := resolveTaskfileTarget(root, cmd.TaskRef, stack)
		if err != nil {
			return nil, []Warning{{
				Code:    "task_ref_resolution_failed",
				Message: fmt.Sprintf("failed to resolve task reference %q in %q: %v", cmd.TaskRef, fromTarget, err),
			}}
		}
		return refCmds, refWarnings
	}

	// Shell command
	if cmd.Cmd == "" {
		return nil, nil
	}

	var warnings []Warning
	// Warn about template variables that we can't resolve
	if strings.Contains(cmd.Cmd, "{{") {
		warnings = append(warnings, Warning{
			Code:    "template_variable",
			Message: fmt.Sprintf("command contains template variables that cannot be resolved statically: %s", cmd.Cmd),
		})
	}

	return []ExpandedCommand{{
		Raw:        cmd.Cmd,
		FromTarget: fromTarget,
	}}, warnings
}

func splitNamespace(target string) (string, string, bool) {
	idx := strings.Index(target, ":")
	if idx < 0 || idx == 0 || idx == len(target)-1 {
		return "", "", false
	}
	return target[:idx], target[idx+1:], true
}
