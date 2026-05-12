package semantic

import (
	"strings"

	"github.com/codewandler/cmdrisk/internal/cmdinfo"
	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/codewandler/cmdrisk/internal/parse"
)

type Result struct {
	Operations []model.Operation
	Facts      []model.Fact
}

type commandPattern struct {
	argOperations func(unit parse.Unit) []model.Operation
	unitScoped    bool
}

var commandPatterns = map[string]commandPattern{
	"cp":       {argOperations: copyLikeOperations},
	"mv":       {argOperations: copyLikeOperations},
	"install":  {argOperations: copyLikeOperations},
	"scp":      {argOperations: copyLikeOperations},
	"rsync":    {argOperations: copyLikeOperations},
	"tee":      {argOperations: teeOperations},
	"echo":     {argOperations: echoOperations},
	"dd":       {argOperations: ddOperations},
	"mkdir":    {argOperations: mkdirOperations},
	"chmod":    {argOperations: chmodOperations},
	"ab":       {argOperations: abOperations},
	"ssh":      {argOperations: sshOperations},
	"env":      {argOperations: envOperations, unitScoped: true},
	"printenv": {argOperations: envOperations, unitScoped: true},
	// git, go, kubectl are now handled by the cmdinfo registry
}

func Resolve(parsed parse.Result) Result {
	ops := make([]model.Operation, 0, len(parsed.Units)+len(parsed.Redirections)*2)
	facts := make([]model.Fact, 0)
	unitsByID := make(map[string]parse.Unit, len(parsed.Units))
	for _, unit := range parsed.Units {
		unitsByID[unit.ID] = unit
		if unit.Executable == nil {
			continue
		}
		exec := unit.Executable.Text
		resolvedExec, wrapperFacts := unwrapExecutable(unit)
		if resolvedExec != "" {
			exec = resolvedExec
		}
		facts = append(facts, wrapperFacts...)

		// Registry-first: check cmdinfo.Registry
		if def, ok := cmdinfo.Lookup(exec); ok {
			if registryOps := resolveFromRegistry(unit, exec, def); registryOps != nil {
				ops = append(ops, registryOps...)
				continue
			}
			// Registry returned nil — fall through to legacy path
			// (metadata-only entries like rm, cp, curl use legacy arg scanning)
		}

		// Legacy path: operationKindForExecutable + commandPatterns
		baseKind := operationKindForExecutable(exec)
		if baseKind != "" {
			ops = append(ops, model.Operation{UnitID: unit.ID, Span: unit.Executable.Span, Executable: exec, Kind: baseKind, Certain: true, Source: "semantic.executable"})
		}
		if inlineOps := inlineExecutionOperations(unit, exec); len(inlineOps) > 0 {
			ops = append(ops, inlineOps...)
			continue
		}
		if pattern, ok := commandPatterns[exec]; ok && pattern.argOperations != nil && pattern.unitScoped {
			ops = append(ops, pattern.argOperations(unit)...)
		} else {
			for _, arg := range unit.Args {
				ops = append(ops, operationsForArgument(unit, exec, arg)...)
			}
		}
		if exec == unit.Executable.Text && looksExecutablePath(exec) {
			ops = append(ops, model.Operation{UnitID: unit.ID, Span: unit.Executable.Span, Executable: exec, Kind: string(model.BehaviorCommandExecution), TargetValue: exec, Certain: true, Source: "semantic.executable_path"})
		}
	}

	for _, redir := range parsed.Redirections {
		exec := ""
		if unit, ok := unitsByID[redir.UnitID]; ok && unit.Executable != nil {
			resolvedExec, _ := unwrapExecutable(unit)
			if resolvedExec != "" {
				exec = resolvedExec
			} else {
				exec = unit.Executable.Text
			}
		}
		kind := operationKindForRedirection(redir.Operator)
		if kind == "" {
			continue
		}
		ops = append(ops, model.Operation{UnitID: redir.UnitID, Span: redir.Span, Executable: exec, Kind: kind, TargetValue: redir.TargetText, Certain: redir.Certain, Source: "semantic.redirection"})
	}

	if hasRemoteExecutionChain(parsed) {
		ops = append(ops, model.Operation{Kind: string(model.BehaviorRemoteExecution), Certain: true, Source: "semantic.pipeline"})
		facts = append(facts, model.Fact{Kind: "semantic_chain", Subject: "remote_code_execution", Detail: "network fetch pipes into interpreter execution"})
	}

	return Result{Operations: ops, Facts: facts}
}

// resolveFromRegistry produces operations for a command using the cmdinfo registry.
func resolveFromRegistry(unit parse.Unit, exec string, def cmdinfo.CommandDef) []model.Operation {
	args := unit.Args

	// Skip flag prefixes (e.g. go -C <dir> build → subcommand is "build")
	effective := cmdinfo.SkipFlagPrefixes(args, def.FlagPrefixes)

	// Determine subcommand
	subcommand := ""
	var subArgs []parse.ArgRef
	if len(effective) > 0 && len(effective[0].Text) > 0 && effective[0].Text[0] != '-' {
		subcommand = effective[0].Text
		subArgs = effective[1:]
	}

	// Try CustomOps first (escape hatch for complex commands)
	if def.CustomOps != nil {
		if ops := def.CustomOps(exec, unit, subArgs, subcommand); ops != nil {
			return ops
		}
	}

	// Declarative: look up subcommand
	if def.Subcommands != nil && subcommand != "" {
		if sub, ok := def.Subcommands[subcommand]; ok {
			if sub.Behavior == "" {
				return nil // benign subcommand
			}
			return []model.Operation{{
				UnitID:     unit.ID,
				Span:       unit.Executable.Span,
				Executable: exec,
				Kind:       string(sub.Behavior),
				Certain:    true,
				Source:     "semantic.registry." + exec + "." + subcommand,
			}}
		}
		// Unknown subcommand: use FallbackBehavior if set (e.g. yarn <script>)
		if def.FallbackBehavior != "" {
			return []model.Operation{{
				UnitID:     unit.ID,
				Span:       unit.Executable.Span,
				Executable: exec,
				Kind:       string(def.FallbackBehavior),
				Certain:    false,
				Source:     "semantic.registry." + exec + ".fallback",
			}}
		}
	}

	// Fall back to BaseBehavior (bare command, no subcommand)
	if def.BaseBehavior != "" {
		return []model.Operation{{
			UnitID:     unit.ID,
			Span:       unit.Executable.Span,
			Executable: exec,
			Kind:       string(def.BaseBehavior),
			Certain:    true,
			Source:     "semantic.registry." + exec,
		}}
	}

	return nil
}

func unwrapExecutable(unit parse.Unit) (string, []model.Fact) {
	if unit.Executable == nil {
		return "", nil
	}
	exec := unit.Executable.Text

	// Handle ENV_VAR=value prefix: RUST_LOG=debug cargo test
	if looksEnvAssignment(exec) {
		for _, arg := range unit.Args {
			if looksEnvAssignment(arg.Text) {
				continue
			}
			if strings.HasPrefix(arg.Text, "-") {
				continue
			}
			return arg.Text, []model.Fact{{Kind: "wrapper", Subject: exec, Detail: "env assignment prefix"}}
		}
		// All args are assignments or flags, no actual command
		return exec, nil
	}

	switch exec {
	case "sudo", "env", "time", "nohup", "/usr/bin/env", "/bin/env":
		for _, arg := range unit.Args {
			if strings.HasPrefix(arg.Text, "-") {
				continue
			}
			if (exec == "env" || exec == "/usr/bin/env" || exec == "/bin/env") && strings.Contains(arg.Text, "=") && !looksExecutablePath(arg.Text) {
				continue
			}
			return arg.Text, []model.Fact{{Kind: "wrapper", Subject: exec, Detail: "wrapper detected"}}
		}
		return exec, []model.Fact{{Kind: "wrapper", Subject: exec, Detail: "wrapped command unresolved"}}
	default:
		return exec, nil
	}
}

// looksEnvAssignment returns true if s looks like KEY=value where KEY is a
// valid environment variable name (uppercase letters, digits, underscores,
// starting with a letter or underscore).
func looksEnvAssignment(s string) bool {
	idx := strings.Index(s, "=")
	if idx <= 0 {
		return false
	}
	key := s[:idx]
	for i, c := range key {
		if c >= 'A' && c <= 'Z' {
			continue
		}
		if c == '_' {
			continue
		}
		if i > 0 && c >= '0' && c <= '9' {
			continue
		}
		return false
	}
	return true
}

func operationKindForExecutable(executable string) string {
	switch executable {
	case "rm":
		return string(model.BehaviorFilesystemDelete)
	case "cat":
		return string(model.BehaviorFilesystemRead)
	case "curl", "wget", "ab":
		return string(model.BehaviorNetworkFetch)
	case "bash", "sh", "zsh", "fish", "python", "python3", "perl", "ruby", "node", "ssh":
		return string(model.BehaviorCommandExecution)
	case "dd", "mkfs", "wipefs":
		return string(model.BehaviorRawDeviceWrite)
	case "systemctl", "crontab":
		return string(model.BehaviorPersistenceModify)
	case "eval":
		return string(model.BehaviorDynamicExecution)
	case "mkdir", "chmod":
		return string(model.BehaviorFilesystemWrite)
	default:
		if looksExecutablePath(executable) {
			return string(model.BehaviorCommandExecution)
		}
		return ""
	}
}

func operationsForArgument(unit parse.Unit, executable string, arg parse.ArgRef) []model.Operation {
	if pattern, ok := commandPatterns[executable]; ok && pattern.argOperations != nil {
		return filterOperations(pattern.argOperations(unit), arg.Text)
	}
	kind := operationKindForExecutable(executable)
	if kind == "" || !looksEffectfulArgument(executable, arg.Text) {
		return nil
	}
	if executable == "eval" {
		return []model.Operation{{UnitID: unit.ID, Span: arg.Span, Executable: executable, Kind: kind, TargetValue: arg.Text, Certain: false, Source: "semantic.argument"}}
	}
	certain := !strings.Contains(arg.Text, "$") && !strings.Contains(arg.Text, "`") && !strings.Contains(arg.Text, "<(")
	return []model.Operation{{UnitID: unit.ID, Span: arg.Span, Executable: executable, Kind: kind, TargetValue: arg.Text, Certain: certain, Source: "semantic.argument"}}
}

func inlineExecutionOperations(unit parse.Unit, executable string) []model.Operation {
	for i := 0; i < len(unit.Args)-1; i++ {
		flag := unit.Args[i].Text
		if !isInlineExecutionFlag(executable, flag) {
			continue
		}
		payload := unit.Args[i+1]
		return []model.Operation{{
			UnitID:      unit.ID,
			Span:        payload.Span,
			Executable:  executable,
			Kind:        string(model.BehaviorDynamicExecution),
			TargetValue: payload.Text,
			Certain:     true,
			Source:      "semantic.inline_execution",
		}}
	}
	return nil
}

func isInlineExecutionFlag(executable, flag string) bool {
	switch executable {
	case "bash", "sh", "zsh", "fish", "python", "python3":
		return flag == "-c"
	case "node", "perl", "ruby":
		return flag == "-e"
	default:
		return false
	}
}

func filterOperations(ops []model.Operation, target string) []model.Operation {
	if len(ops) == 0 {
		return nil
	}
	filtered := make([]model.Operation, 0, len(ops))
	for _, op := range ops {
		if op.TargetValue == target {
			filtered = append(filtered, op)
		}
	}
	return filtered
}

func copyLikeOperations(unit parse.Unit) []model.Operation {
	if len(unit.Args) < 2 {
		return nil
	}
	return []model.Operation{
		operationFromArg(unit, unit.Args[0], string(model.BehaviorFilesystemRead)),
		operationFromArg(unit, unit.Args[len(unit.Args)-1], string(model.BehaviorFilesystemWrite)),
	}
}

func teeOperations(unit parse.Unit) []model.Operation {
	ops := make([]model.Operation, 0, len(unit.Args))
	for _, arg := range unit.Args {
		if looksPathLike(arg.Text) {
			ops = append(ops, operationFromArg(unit, arg, string(model.BehaviorFilesystemWrite)))
		}
	}
	return ops
}

func ddOperations(unit parse.Unit) []model.Operation {
	ops := make([]model.Operation, 0, len(unit.Args))
	for _, arg := range unit.Args {
		switch {
		case strings.HasPrefix(arg.Text, "if="):
			ops = append(ops, operationFromValue(unit, arg, strings.TrimPrefix(arg.Text, "if="), string(model.BehaviorFilesystemRead)))
		case strings.HasPrefix(arg.Text, "of="):
			value := strings.TrimPrefix(arg.Text, "of=")
			kind := string(model.BehaviorFilesystemWrite)
			if strings.HasPrefix(value, "/dev/") {
				kind = string(model.BehaviorRawDeviceWrite)
			}
			ops = append(ops, operationFromValue(unit, arg, value, kind))
		}
	}
	return ops
}

func mkdirOperations(unit parse.Unit) []model.Operation {
	for i := len(unit.Args) - 1; i >= 0; i-- {
		if !strings.HasPrefix(unit.Args[i].Text, "-") {
			return []model.Operation{operationFromArg(unit, unit.Args[i], string(model.BehaviorFilesystemWrite))}
		}
	}
	return nil
}

func chmodOperations(unit parse.Unit) []model.Operation {
	for i := len(unit.Args) - 1; i >= 0; i-- {
		if !strings.HasPrefix(unit.Args[i].Text, "-") && !looksPermissionMode(unit.Args[i].Text) {
			return []model.Operation{operationFromArg(unit, unit.Args[i], string(model.BehaviorFilesystemWrite))}
		}
	}
	return nil
}

func abOperations(unit parse.Unit) []model.Operation {
	for _, arg := range unit.Args {
		if isURL(arg.Text) || looksEndpointLike(arg.Text) {
			return []model.Operation{operationFromArg(unit, arg, string(model.BehaviorNetworkFetch))}
		}
	}
	return nil
}

func sshOperations(unit parse.Unit) []model.Operation {
	skipNext := false
	for _, arg := range unit.Args {
		if skipNext {
			skipNext = false
			continue
		}
		if arg.Text == "-p" || arg.Text == "-l" || arg.Text == "-i" {
			skipNext = true
			continue
		}
		if strings.HasPrefix(arg.Text, "-") {
			continue
		}
		return []model.Operation{operationFromArg(unit, arg, string(model.BehaviorRemoteExecution))}
	}
	return nil
}





func echoOperations(unit parse.Unit) []model.Operation { return nil }

func envOperations(unit parse.Unit) []model.Operation {
	// env/printenv used as a wrapper (env python script.py) is handled by unwrapExecutable.
	// When env/printenv runs bare or with only VAR=val assignments, it dumps environment
	// variables which may contain secrets, API keys, tokens, etc.
	for _, arg := range unit.Args {
		if strings.HasPrefix(arg.Text, "-") {
			continue
		}
		if strings.Contains(arg.Text, "=") && !looksExecutablePath(arg.Text) {
			continue
		}
		// Found a non-flag, non-assignment arg — this is a wrapped command, not a dump.
		// unwrapExecutable already handled this case.
		return nil
	}
	// Bare env/printenv: dumps all environment variables
	exec := ""
	if unit.Executable != nil {
		exec = unit.Executable.Text
	}
	return []model.Operation{{
		UnitID:     unit.ID,
		Executable: exec,
		Kind:       string(model.BehaviorFilesystemRead),
		TargetValue: "environment_variables",
		Certain:    true,
		Source:     "semantic.env_dump",
	}}
}




// looksRemoteGoPackage returns true if the argument looks like a remote Go package
// (e.g. "github.com/foo/bar@latest") rather than a local path.
func looksRemoteGoPackage(value string) bool {
	// Local paths start with . or / or have no dots before the first /
	if strings.HasPrefix(value, ".") || strings.HasPrefix(value, "/") {
		return false
	}
	// Remote packages contain a dot before the first slash (domain.com/...)
	slashIdx := strings.Index(value, "/")
	if slashIdx < 0 {
		return strings.Contains(value, ".") && strings.Contains(value, "@")
	}
	return strings.Contains(value[:slashIdx], ".")
}

func operationFromArg(unit parse.Unit, arg parse.ArgRef, kind string) model.Operation {
	return operationFromValue(unit, arg, arg.Text, kind)
}

func operationFromValue(unit parse.Unit, arg parse.ArgRef, value string, kind string) model.Operation {
	certain := !strings.Contains(value, "$") && !strings.Contains(value, "`") && !strings.Contains(value, "<(")
	exec := ""
	if unit.Executable != nil {
		exec = unit.Executable.Text
		if resolved, _ := unwrapExecutable(unit); resolved != "" {
			exec = resolved
		}
	}
	return model.Operation{UnitID: unit.ID, Span: arg.Span, Executable: exec, Kind: kind, TargetValue: value, Certain: certain, Source: "semantic.argument"}
}

func looksEffectfulArgument(executable, value string) bool {
	switch executable {
	case "rm", "cat", "curl", "wget", "eval", "ssh", "git", "ab", "kubectl":
		return looksPathLike(value) || isURL(value) || looksQuotedURL(value) || looksEndpointLike(value) || looksGitRemote(value) || looksHostLike(value) || strings.HasPrefix(value, "/dev/") || strings.Contains(value, ".bashrc") || strings.Contains(value, "/etc/cron") || value == "enable"
	case "systemctl", "crontab", "mkdir", "chmod":
		return strings.TrimSpace(value) != ""
	default:
		return false
	}
}

func operationKindForRedirection(operator string) string {
	switch operator {
	case ">", ">>", "<>", "&>", "&>>":
		return string(model.BehaviorFilesystemWrite)
	case "<":
		return string(model.BehaviorFilesystemRead)
	default:
		return ""
	}
}

func hasRemoteExecutionChain(parsed parse.Result) bool {
	fetch := make(map[string]struct{})
	exec := make(map[string]struct{})
	for _, unit := range parsed.Units {
		if unit.Executable == nil {
			continue
		}
		resolved, _ := unwrapExecutable(unit)
		switch resolved {
		case "curl", "wget":
			fetch[unit.ID] = struct{}{}
		case "bash", "sh", "python", "python3", "perl", "ruby", "node":
			exec[unit.ID] = struct{}{}
		}
	}
	for _, edge := range parsed.Edges {
		if edge.Kind != parse.EdgeKindDataFlow {
			continue
		}
		if _, ok := fetch[edge.FromID]; !ok {
			continue
		}
		if _, ok := exec[edge.ToID]; ok {
			return true
		}
	}
	return false
}



func looksPathLike(value string) bool {
	return strings.HasPrefix(value, "/") || strings.HasPrefix(value, "./") || strings.HasPrefix(value, "../") || strings.Contains(value, "/") || strings.HasPrefix(value, "~")
}

func looksExecutablePath(value string) bool {
	return looksPathLike(value) || strings.HasPrefix(value, "/usr/bin/") || strings.HasPrefix(value, "/bin/")
}

func looksEndpointLike(value string) bool {
	value = strings.Trim(value, `"'`)
	if strings.HasPrefix(value, "localhost:") || strings.HasPrefix(value, "0.0.0.0:") {
		return true
	}
	return strings.Count(value, ":") == 1 && !strings.Contains(value, "://") && !strings.Contains(value, "/")
}

func looksHostLike(value string) bool {
	host := value
	if strings.Contains(host, "@") {
		host = strings.SplitN(host, "@", 2)[1]
	}
	return strings.Count(host, ".") >= 1 && !strings.Contains(host, "/") && !strings.Contains(host, "://")
}

func looksGitRemote(value string) bool {
	return strings.Contains(value, "@") && strings.Contains(value, ":") && strings.Contains(value, "/")
}

func looksPermissionMode(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '7' {
			return false
		}
	}
	return true
}

func looksQuotedURL(value string) bool {
	trimmed := strings.Trim(value, `"'`)
	return isURL(trimmed)
}

func isURL(value string) bool {
	value = strings.Trim(value, `"'`)
	return strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://")
}
