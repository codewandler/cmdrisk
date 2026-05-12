// Package cmdinfo provides a declarative registry of command definitions
// used by the analysis pipeline to classify shell commands.
//
// Each entry describes what behaviors a command (and its subcommands) produce,
// whether targets/endpoints are expected, and which subcommands are benign.
// Complex commands can provide a CustomOps function as an escape hatch.
package cmdinfo

import (
	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/codewandler/cmdrisk/internal/parse"
)

// SubcommandDef describes the risk profile of a single subcommand.
type SubcommandDef struct {
	// Behavior is the primary operation kind this subcommand produces.
	// Empty means benign (no operations, always allow).
	Behavior model.Behavior

	// ExpectsTarget means classification should reject if the semantic layer
	// produces operations but target resolution finds no target.
	ExpectsTarget bool

	// NeedsEndpoint means classification should reject if no network endpoint
	// can be resolved from the arguments.
	NeedsEndpoint bool
}

// FlagPrefix describes a top-level flag that takes a value argument and
// should be skipped when resolving the subcommand.
// Example: go -C <dir> build → skip -C and <dir>, subcommand is "build".
type FlagPrefix struct {
	Flag     string // e.g. "-C"
	HasValue bool   // true if the flag consumes the next arg as its value
}

// CommandDef describes the complete risk profile of an executable.
type CommandDef struct {
	// BaseBehavior is the operation kind when no subcommand-specific entry
	// matches. Empty means the executable is only understood through its
	// subcommands (or is benign when bare).
	BaseBehavior model.Behavior

	// BaseExpectsTarget applies when BaseBehavior is used.
	BaseExpectsTarget bool

	// BaseNeedsEndpoint applies when BaseBehavior is used.
	BaseNeedsEndpoint bool

	// Subcommands maps subcommand names to their definitions.
	// nil means this is not a subcommand-driven tool.
	Subcommands map[string]SubcommandDef

	// CustomOps is an escape hatch for commands that need argument-level
	// analysis beyond what the declarative fields express.
	// When set, it is called INSTEAD of the declarative behavior.
	// Return nil to fall through to declarative resolution.
	CustomOps func(executable string, unit parse.Unit, args []parse.ArgRef, subcommand string) []model.Operation

	// FallbackBehavior, when set, is used for unknown subcommands instead of
	// rejecting them. This is for tools like yarn/npm/cargo where unknown
	// subcommands are user-defined scripts (yarn lint, npm run-script custom).
	// When empty, unknown subcommands are rejected as unsupported.
	FallbackBehavior model.Behavior

	// FlagPrefixes are top-level flags to skip when resolving the subcommand.
	FlagPrefixes []FlagPrefix
}

// Lookup returns the command definition for the given executable, if registered.
func Lookup(executable string) (CommandDef, bool) {
	def, ok := registry[executable]
	return def, ok
}

// SupportsSubcommand returns true if the executable is in the registry and
// the given subcommand is known (or the tool accepts unknown subcommands).
// For commands without subcommands (e.g. npx), any subcommand is supported.
// For commands with FallbackBehavior (e.g. yarn), unknown subcommands are supported.
func SupportsSubcommand(executable, subcommand string) bool {
	def, ok := registry[executable]
	if !ok {
		return false
	}
	if def.Subcommands == nil {
		return true // no subcommand map = not subcommand-driven
	}
	if _, ok = def.Subcommands[subcommand]; ok {
		return true
	}
	// Tools with FallbackBehavior accept unknown subcommands (user scripts)
	return def.FallbackBehavior != ""
}

// IsBenignSubcommand returns true if the executable+subcommand pair is known
// to be side-effect-free (no operations produced).
func IsBenignSubcommand(executable, subcommand string) bool {
	def, ok := registry[executable]
	if !ok {
		return false
	}
	if def.Subcommands == nil {
		return false
	}
	sub, ok := def.Subcommands[subcommand]
	if !ok {
		return false
	}
	return sub.Behavior == ""
}

// ExpectsTarget returns true if the executable+subcommand should be rejected
// when operations exist but no target can be resolved.
func ExpectsTarget(executable, subcommand string) bool {
	def, ok := registry[executable]
	if !ok {
		return false
	}
	if sub, ok := def.Subcommands[subcommand]; ok {
		return sub.ExpectsTarget
	}
	return def.BaseExpectsTarget
}

// NeedsEndpoint returns true if the executable+subcommand should be rejected
// when no network endpoint can be resolved.
func NeedsEndpoint(executable, subcommand string) bool {
	def, ok := registry[executable]
	if !ok {
		return false
	}
	if sub, ok := def.Subcommands[subcommand]; ok {
		return sub.NeedsEndpoint
	}
	return def.BaseNeedsEndpoint
}

// SkipFlagPrefixes advances past any registered flag prefixes in the argument
// list, returning the remaining args and the resolved subcommand.
func SkipFlagPrefixes(args []parse.ArgRef, prefixes []FlagPrefix) []parse.ArgRef {
	if len(prefixes) == 0 {
		return args
	}
	i := 0
	for i < len(args) {
		matched := false
		for _, fp := range prefixes {
			if args[i].Text == fp.Flag {
				if fp.HasValue && i+1 < len(args) {
					i += 2
				} else {
					i++
				}
				matched = true
				break
			}
		}
		if !matched {
			break
		}
	}
	if i >= len(args) {
		return nil
	}
	return args[i:]
}

// IsRegistered returns true if the executable has an entry in the registry.
func IsRegistered(executable string) bool {
	_, ok := registry[executable]
	return ok
}

// AllExecutables returns all registered executable names.
func AllExecutables() []string {
	names := make([]string, 0, len(registry))
	for name := range registry {
		names = append(names, name)
	}
	return names
}
