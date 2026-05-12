package analysis

import (
	"github.com/codewandler/cmdrisk/internal/cmdinfo"
	"github.com/codewandler/cmdrisk/internal/model"
	internalpolicy "github.com/codewandler/cmdrisk/internal/policy"
)

func PolicyInputFromSnapshot(ctx model.AnalysisContext, behaviors []model.Behavior, targets []model.Target, constraints []model.PreservedConstraint, matches []model.AllowanceMatch) internalpolicy.Input {
	mappedBehaviors := make([]string, 0, len(behaviors))
	for _, behavior := range behaviors {
		mappedBehaviors = append(mappedBehaviors, string(behavior))
	}
	mappedTargets := make([]internalpolicy.TargetSignal, 0, len(targets))
	for _, target := range targets {
		mappedTargets = append(mappedTargets, internalpolicy.TargetSignal{
			Category: target.Category,
			Role:     target.Role,
			Value:    target.Value,
			Locality: target.Locality,
			Certain:  target.Certain,
		})
	}
	mappedConstraints := make([]string, 0, len(constraints))
	for _, constraint := range constraints {
		mappedConstraints = append(mappedConstraints, string(constraint))
	}
	policyOnly := make([]string, 0)
	for _, match := range matches {
		if match.PolicyOnly {
			policyOnly = append(policyOnly, match.RuleID)
		}
	}
	return internalpolicy.Input{
		Context:              ctx,
		Behaviors:            mappedBehaviors,
		Targets:              mappedTargets,
		PreservedConstraints: mappedConstraints,
		PolicyOnlyRuleIDs:    policyOnly,
	}
}

func IsKnownBenignExecutable(executable string) bool {
	switch executable {
	// Shell builtins and navigation
	case "cd", "clear", "pwd", "history", "true", "false", "echo", "printf",
		"alias", "unalias", "export", "set", "unset", "source", "type",
		"hash", "help", "exit", "logout", "return", "shift", "wait",
		"dirs", "pushd", "popd", "jobs", "fg", "bg", "disown",
		"complete", "compgen", "compopt", "bind", "builtin", "command",
		"declare", "local", "readonly", "typeset", "let", "test", "[",
		"trap", "times", "ulimit", "umask", "shopt", "enable",
		// Read-only information commands
		"whoami", "hostname", "uname", "id", "groups", "date", "cal",
		"uptime", "arch", "nproc", "lsb_release", "hostnamectl",
		// Filesystem inspection (read-only)
		"ls", "ll", "la", "dir", "vdir", "stat", "file", "readlink",
		"realpath", "basename", "dirname", "which", "whereis", "whence",
		"tree", "du", "df", "lsblk", "lsof", "lsmod", "lscpu", "lspci", "lsusb",
		"mountpoint", "findmnt",
		// Text processing (stdin/stdout, no side effects)
		"grep", "egrep", "fgrep", "rg", "ag",
		"awk", "gawk", "mawk", "sed",
		"sort", "uniq", "wc", "nl", "tr", "cut", "paste", "join",
		"head", "tail", "less", "more", "column", "fold", "fmt", "expand", "unexpand",
		"rev", "tac", "shuf", "comm", "diff", "colordiff", "sdiff", "patch",
		"strings", "od", "xxd", "hexdump", "base64", "md5sum", "sha256sum",
		"sha1sum", "sha512sum", "cksum", "sum", "b2sum",
		// Process inspection (read-only)
		"ps", "top", "htop", "btop", "pgrep", "pidof", "pstree",
		"free", "vmstat", "iostat", "mpstat", "sar",
		// Misc safe utilities
		"sleep", "seq", "yes", "tput", "reset", "stty",
		"xargs", "find", "locate", "updatedb",
		"man", "info", "apropos", "whatis",
		"bc", "dc", "expr",
		"jq", "yq", "xmllint",
		"iconv", "locale", "getconf":
		return true
	default:
		return false
	}
}

// IsKnownBenignCommand checks if an executable+subcommand pair is known to be
// side-effect-free. This extends IsKnownBenignExecutable for subcommand-driven
// tools like go, git, docker, etc. using the cmdinfo registry.
func IsKnownBenignCommand(executable, subcommand string) bool {
	if IsKnownBenignExecutable(executable) {
		return true
	}
	// Registry-driven: a subcommand with empty Behavior is benign
	if cmdinfo.IsBenignSubcommand(executable, subcommand) {
		return true
	}
	return false
}
