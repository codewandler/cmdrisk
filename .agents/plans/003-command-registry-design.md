# Plan 003: Command Registry Design

**Date:** 2026-04-29
**Depends on:** Plan 002 (fish history analysis)
**Goal:** Replace scattered switch statements with a declarative command
registry so adding a new executable is a single data entry, not 4-5 file edits.

## Current Architecture (what we're replacing)

Adding a new subcommand-aware executable (like `git`, `go`, `docker`) currently
requires changes in **5 places**:

1. `internal/semantic/resolve.go` — `commandPatterns` map + `fooOperations()` func
2. `internal/classification/outcome.go` — `SupportsFooSubcommand()` + `expectsTarget()` + `requiresEndpoint()`
3. `internal/analysis/policy_input.go` — `IsKnownBenignCommand()`
4. `internal/target/resolve.go` — special target categories (rare)
5. `internal/analysis/build.go` — `primaryExecutableAndSubcommand()` for flag-prefix patterns

All 5 locations encode the **same knowledge** (what subcommands exist, what they
do) in different representations. They must stay in sync manually.

## Design Principles

1. **One source of truth** — each command's behavior is declared once
2. **Declarative for 80% of cases** — simple subcommand→behavior mapping
3. **Escape hatch for complex cases** — custom operation builder function
4. **No new packages for consumers** — the registry is internal, consumed by
   existing pipeline stages
5. **Incremental migration** — existing `commandPatterns` continue to work;
   registry takes priority when an entry exists
6. **Testable** — registry entries can be validated in isolation

## Registry Types

```go
// internal/cmdinfo/registry.go
package cmdinfo

import (
    "github.com/codewandler/cmdrisk/internal/model"
    "github.com/codewandler/cmdrisk/internal/parse"
)

// SubcommandDef describes the risk profile of a single subcommand.
type SubcommandDef struct {
    // Behavior is the primary operation kind this subcommand produces.
    // Empty means benign (no operations).
    Behavior model.Behavior

    // ExpectsTarget means classification should reject if the semantic layer
    // produces operations but target resolution finds no target.
    ExpectsTarget bool

    // NeedsEndpoint means classification should reject if no network endpoint
    // can be resolved from the arguments.
    NeedsEndpoint bool

    // TargetExtractor optionally extracts the target value from arguments.
    // If nil, the default arg-scanning logic applies.
    // Return "" to indicate no target found.
    TargetExtractor func(args []parse.ArgRef) string
}

// FlagPrefix describes a top-level flag that takes a value argument and
// should be skipped when resolving the subcommand.
// Example: go -C <dir> build → skip -C and <dir>, subcommand is "build"
type FlagPrefix struct {
    Flag     string // e.g. "-C"
    HasValue bool   // true if the flag consumes the next arg
}

// CommandDef describes the complete risk profile of an executable.
type CommandDef struct {
    // BaseBehavior is the operation kind when no subcommand-specific entry
    // matches. Empty means the executable is only understood through its
    // subcommands.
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
    // It receives the full parse unit and returns operations.
    // Return nil to fall through to declarative behavior.
    CustomOps func(unit parse.Unit) []model.Operation

    // FlagPrefixes are top-level flags to skip when resolving the subcommand.
    FlagPrefixes []FlagPrefix

    // UnitScoped means the operation builder receives the full unit
    // rather than iterating args individually. This is the default for
    // registry commands (all subcommand-driven tools are unit-scoped).
    // Kept for documentation; all registry entries are unit-scoped.
}
```

## Registry Data

```go
var Registry = map[string]CommandDef{
    // --- Already supported, migrated from commandPatterns ---

    "go": {
        Subcommands: map[string]SubcommandDef{
            "build":    {Behavior: model.BehaviorFilesystemWrite},
            "install":  {}, // CustomOps handles local-vs-remote
            "test":     {Behavior: model.BehaviorCommandExecution},
            "run":      {Behavior: model.BehaviorCommandExecution},
            "generate": {Behavior: model.BehaviorDynamicExecution},
            "get":      {Behavior: model.BehaviorNetworkFetch},
            "clean":    {Behavior: model.BehaviorFilesystemDelete},
            "env":      {Behavior: model.BehaviorFilesystemRead},
            "fmt":      {Behavior: model.BehaviorFilesystemWrite},
            "vet":      {}, // benign
            "doc":      {}, // benign
            "version":  {}, // benign
            "list":     {}, // benign
            "help":     {}, // benign
            "tool":     {}, // CustomOps handles pprof/cover
            "mod":      {}, // CustomOps handles sub-subcommands
            "work":     {}, // CustomOps handles sub-subcommands
        },
        CustomOps:    goOperations, // handles install, tool, mod, work complexity
        FlagPrefixes: []FlagPrefix{{Flag: "-C", HasValue: true}},
    },

    "git": {
        BaseBehavior: model.BehaviorNetworkFetch,
        Subcommands: map[string]SubcommandDef{
            // Network operations (requires_approval)
            "clone":      {Behavior: model.BehaviorNetworkFetch, NeedsEndpoint: true},
            "fetch":      {Behavior: model.BehaviorNetworkFetch},
            "pull":       {Behavior: model.BehaviorNetworkFetch},
            "push":       {Behavior: model.BehaviorNetworkSend},
            "submodule":  {Behavior: model.BehaviorNetworkFetch},
            // Local write operations (allow)
            "checkout":   {Behavior: model.BehaviorFilesystemWrite},
            "switch":     {Behavior: model.BehaviorFilesystemWrite},
            "merge":      {Behavior: model.BehaviorFilesystemWrite},
            "rebase":     {Behavior: model.BehaviorFilesystemWrite},
            "cherry-pick":{Behavior: model.BehaviorFilesystemWrite},
            "revert":     {Behavior: model.BehaviorFilesystemWrite},
            "add":        {Behavior: model.BehaviorFilesystemWrite},
            "reset":      {Behavior: model.BehaviorFilesystemWrite},
            "stash":      {Behavior: model.BehaviorFilesystemWrite},
            "apply":      {Behavior: model.BehaviorFilesystemWrite},
            "init":       {Behavior: model.BehaviorFilesystemWrite},
            // Local delete
            "clean":      {Behavior: model.BehaviorFilesystemDelete},
            "rm":         {Behavior: model.BehaviorFilesystemDelete},
            // VCS metadata (allow — local persistence)
            "commit":     {Behavior: model.BehaviorPersistenceModify},
            "tag":        {Behavior: model.BehaviorPersistenceModify},
            "branch":     {Behavior: model.BehaviorPersistenceModify},
            "config":     {Behavior: model.BehaviorPersistenceModify},
            // Read-only (benign)
            "diff":       {},
            "log":        {},
            "status":     {},
            "show":       {},
            "describe":   {},
            "for-each-ref": {},
            "shortlog":   {},
            "blame":      {},
            "bisect":     {},
            "reflog":     {},
            "ls-files":   {},
            "ls-tree":    {},
            "cat-file":   {},
            "rev-parse":  {},
            "rev-list":   {},
            "remote":     {}, // CustomOps handles "remote add <url>"
        },
        CustomOps: gitOperations, // handles remote add, push/pull target extraction
    },

    "docker": {
        Subcommands: map[string]SubcommandDef{
            "run":       {Behavior: model.BehaviorCommandExecution},
            "exec":      {Behavior: model.BehaviorCommandExecution},
            "build":     {Behavior: model.BehaviorFilesystemWrite},
            "pull":      {Behavior: model.BehaviorNetworkFetch},
            "push":      {Behavior: model.BehaviorNetworkSend},
            "stop":      {Behavior: model.BehaviorPersistenceModify},
            "rm":        {Behavior: model.BehaviorFilesystemDelete},
            "rmi":       {Behavior: model.BehaviorFilesystemDelete},
            "kill":      {Behavior: model.BehaviorPersistenceModify},
            "restart":   {Behavior: model.BehaviorPersistenceModify},
            "compose":   {Behavior: model.BehaviorDynamicExecution},
            "network":   {Behavior: model.BehaviorPersistenceModify},
            "volume":    {Behavior: model.BehaviorPersistenceModify},
            "system":    {Behavior: model.BehaviorFilesystemDelete}, // prune
            "tag":       {Behavior: model.BehaviorFilesystemWrite},
            "cp":        {Behavior: model.BehaviorFilesystemWrite},
            "commit":    {Behavior: model.BehaviorFilesystemWrite},
            "save":      {Behavior: model.BehaviorFilesystemWrite},
            "load":      {Behavior: model.BehaviorFilesystemRead},
            "login":     {Behavior: model.BehaviorNetworkFetch},
            // Read-only
            "ps":        {},
            "images":    {},
            "logs":      {},
            "inspect":   {},
            "stats":     {},
            "top":       {},
            "port":      {},
            "diff":      {},
            "history":   {},
            "info":      {},
            "version":   {},
        },
        FlagPrefixes: []FlagPrefix{
            {Flag: "--context", HasValue: true},
            {Flag: "-H", HasValue: true},
        },
    },

    "cargo": {
        Subcommands: map[string]SubcommandDef{
            "build":    {Behavior: model.BehaviorFilesystemWrite},
            "check":    {Behavior: model.BehaviorFilesystemWrite},
            "clippy":   {Behavior: model.BehaviorFilesystemWrite},
            "test":     {Behavior: model.BehaviorCommandExecution},
            "bench":    {Behavior: model.BehaviorCommandExecution},
            "run":      {Behavior: model.BehaviorCommandExecution},
            "install":  {Behavior: model.BehaviorNetworkFetch},
            "publish":  {Behavior: model.BehaviorNetworkSend},
            "fmt":      {Behavior: model.BehaviorFilesystemWrite},
            "clean":    {Behavior: model.BehaviorFilesystemDelete},
            "doc":      {Behavior: model.BehaviorFilesystemWrite},
            "update":   {Behavior: model.BehaviorNetworkFetch},
            "add":      {Behavior: model.BehaviorNetworkFetch},
            "remove":   {Behavior: model.BehaviorFilesystemWrite},
            "init":     {Behavior: model.BehaviorFilesystemWrite},
            "new":      {Behavior: model.BehaviorFilesystemWrite},
            // Read-only
            "tree":     {},
            "metadata": {},
            "verify-project": {},
            "version":  {},
            "search":   {},
        },
    },

    "npm": {
        Subcommands: map[string]SubcommandDef{
            "install":  {Behavior: model.BehaviorNetworkFetch},
            "ci":       {Behavior: model.BehaviorNetworkFetch},
            "update":   {Behavior: model.BehaviorNetworkFetch},
            "run":      {Behavior: model.BehaviorDynamicExecution},
            "start":    {Behavior: model.BehaviorDynamicExecution},
            "test":     {Behavior: model.BehaviorCommandExecution},
            "build":    {Behavior: model.BehaviorFilesystemWrite},
            "publish":  {Behavior: model.BehaviorNetworkSend},
            "init":     {Behavior: model.BehaviorFilesystemWrite},
            "uninstall":{Behavior: model.BehaviorFilesystemDelete},
            "prune":    {Behavior: model.BehaviorFilesystemDelete},
            "pack":     {Behavior: model.BehaviorFilesystemWrite},
            "link":     {Behavior: model.BehaviorFilesystemWrite},
            "exec":     {Behavior: model.BehaviorDynamicExecution},
            // Read-only
            "list":     {},
            "ls":       {},
            "info":     {},
            "view":     {},
            "why":      {},
            "outdated": {},
            "audit":    {},
            "help":     {},
            "version":  {},
        },
    },

    "yarn": {
        // yarn without subcommand = yarn install
        BaseBehavior: model.BehaviorNetworkFetch,
        Subcommands: map[string]SubcommandDef{
            "add":      {Behavior: model.BehaviorNetworkFetch},
            "install":  {Behavior: model.BehaviorNetworkFetch},
            "remove":   {Behavior: model.BehaviorFilesystemDelete},
            "run":      {Behavior: model.BehaviorDynamicExecution},
            "start":    {Behavior: model.BehaviorDynamicExecution},
            "dev":      {Behavior: model.BehaviorDynamicExecution},
            "test":     {Behavior: model.BehaviorCommandExecution},
            "build":    {Behavior: model.BehaviorFilesystemWrite},
            "publish":  {Behavior: model.BehaviorNetworkSend},
            "init":     {Behavior: model.BehaviorFilesystemWrite},
            "link":     {Behavior: model.BehaviorFilesystemWrite},
            "pack":     {Behavior: model.BehaviorFilesystemWrite},
            "upgrade":  {Behavior: model.BehaviorNetworkFetch},
            // Read-only
            "list":     {},
            "info":     {},
            "why":      {},
            "outdated": {},
            "audit":    {},
            "help":     {},
            "version":  {},
        },
    },

    "npx": {
        // npx always fetches + executes
        BaseBehavior: model.BehaviorDynamicExecution,
    },

    "kubectl": {
        Subcommands: map[string]SubcommandDef{
            "get":           {Behavior: model.BehaviorNetworkFetch},
            "describe":      {Behavior: model.BehaviorNetworkFetch},
            "logs":          {Behavior: model.BehaviorNetworkFetch},
            "top":           {Behavior: model.BehaviorNetworkFetch},
            "apply":         {Behavior: model.BehaviorNetworkSend},
            "create":        {Behavior: model.BehaviorNetworkSend},
            "delete":        {Behavior: model.BehaviorNetworkSend},
            "patch":         {Behavior: model.BehaviorNetworkSend},
            "edit":          {Behavior: model.BehaviorNetworkSend},
            "scale":         {Behavior: model.BehaviorNetworkSend},
            "rollout":       {Behavior: model.BehaviorNetworkSend},
            "autoscale":     {Behavior: model.BehaviorNetworkSend},
            "label":         {Behavior: model.BehaviorNetworkSend},
            "annotate":      {Behavior: model.BehaviorNetworkSend},
            "exec":          {Behavior: model.BehaviorRemoteExecution},
            "run":           {Behavior: model.BehaviorRemoteExecution},
            "cp":            {Behavior: model.BehaviorRemoteExecution},
            "port-forward":  {}, // CustomOps handles address extraction
            "config":        {Behavior: model.BehaviorFilesystemRead},
            // Read-only
            "api-resources": {},
            "api-versions":  {},
            "version":       {},
            "cluster-info":  {},
            "explain":       {},
        },
        CustomOps: kubectlOperations, // handles port-forward, namespace skipping
        FlagPrefixes: []FlagPrefix{
            {Flag: "-n", HasValue: true},
            {Flag: "--namespace", HasValue: true},
            {Flag: "--context", HasValue: true},
            {Flag: "--kubeconfig", HasValue: true},
        },
    },

    "pip": {
        Subcommands: map[string]SubcommandDef{
            "install":   {Behavior: model.BehaviorNetworkFetch},
            "download":  {Behavior: model.BehaviorNetworkFetch},
            "uninstall": {Behavior: model.BehaviorFilesystemDelete},
            "freeze":    {},
            "list":      {},
            "show":      {},
            "check":     {},
            "search":    {},
            "help":      {},
            "version":   {},
        },
    },

    "helm": {
        Subcommands: map[string]SubcommandDef{
            "install":  {Behavior: model.BehaviorNetworkSend},
            "upgrade":  {Behavior: model.BehaviorNetworkSend},
            "uninstall":{Behavior: model.BehaviorNetworkSend},
            "rollback": {Behavior: model.BehaviorNetworkSend},
            "repo":     {Behavior: model.BehaviorNetworkFetch},
            "pull":     {Behavior: model.BehaviorNetworkFetch},
            "push":     {Behavior: model.BehaviorNetworkSend},
            "package":  {Behavior: model.BehaviorFilesystemWrite},
            "template": {Behavior: model.BehaviorFilesystemRead},
            "create":   {Behavior: model.BehaviorFilesystemWrite},
            // Read-only
            "list":     {},
            "status":   {},
            "get":      {},
            "show":     {},
            "search":   {},
            "history":  {},
            "version":  {},
            "env":      {},
        },
    },

    "make": {
        // make reads Makefile and executes arbitrary commands
        BaseBehavior: model.BehaviorDynamicExecution,
    },
}
```

## How the Registry Integrates

### 1. Semantic layer (`internal/semantic/resolve.go`)

The `Resolve()` function checks the registry before falling back to
`commandPatterns`:

```go
func Resolve(parsed parse.Result) Result {
    for _, unit := range parsed.Units {
        exec := resolvedExecutable(unit)

        // Registry-first: check cmdinfo.Registry
        if def, ok := cmdinfo.Lookup(exec); ok {
            ops = append(ops, resolveFromRegistry(unit, def)...)
            continue
        }

        // Legacy: existing commandPatterns
        // ... existing code ...
    }
}

func resolveFromRegistry(unit parse.Unit, def cmdinfo.CommandDef) []model.Operation {
    args := skipFlagPrefixes(unit.Args, def.FlagPrefixes)
    subcommand := firstNonFlagArg(args)

    // Try CustomOps first (escape hatch)
    if def.CustomOps != nil {
        if ops := def.CustomOps(unit); ops != nil {
            return ops
        }
    }

    // Declarative: look up subcommand
    if sub, ok := def.Subcommands[subcommand]; ok {
        if sub.Behavior == "" {
            return nil // benign subcommand
        }
        target := ""
        if sub.TargetExtractor != nil {
            target = sub.TargetExtractor(args[1:])
        }
        return []model.Operation{{
            UnitID: unit.ID, Executable: exec,
            Kind: string(sub.Behavior), TargetValue: target,
            Certain: true, Source: "semantic.registry." + exec + "." + subcommand,
        }}
    }

    // Fall back to BaseBehavior
    if def.BaseBehavior != "" {
        return []model.Operation{{
            UnitID: unit.ID, Executable: exec,
            Kind: string(def.BaseBehavior),
            Certain: true, Source: "semantic.registry." + exec,
        }}
    }

    return nil
}
```

### 2. Classification layer (`internal/classification/outcome.go`)

Replace `SupportsGitSubcommand`, `SupportsGoSubcommand`, `expectsTarget`,
`requiresEndpoint` with registry-driven functions:

```go
func SupportsSubcommand(executable, subcommand string) bool {
    def, ok := cmdinfo.Lookup(executable)
    if !ok { return false }
    if def.Subcommands == nil { return true } // no subcommands = always supported
    _, ok = def.Subcommands[subcommand]
    return ok
}

func expectsTarget(executable, subcommand string) bool {
    def, ok := cmdinfo.Lookup(executable)
    if !ok { return legacyExpectsTarget(executable) }
    if sub, ok := def.Subcommands[subcommand]; ok {
        return sub.ExpectsTarget
    }
    return def.BaseExpectsTarget
}

func requiresEndpoint(executable, subcommand string) bool {
    def, ok := cmdinfo.Lookup(executable)
    if !ok { return legacyRequiresEndpoint(executable) }
    if sub, ok := def.Subcommands[subcommand]; ok {
        return sub.NeedsEndpoint
    }
    return def.BaseNeedsEndpoint
}
```

### 3. Policy input layer (`internal/analysis/policy_input.go`)

Replace `IsKnownBenignCommand` with registry-driven check:

```go
func IsKnownBenignCommand(executable, subcommand string) bool {
    if IsKnownBenignExecutable(executable) { return true }
    def, ok := cmdinfo.Lookup(executable)
    if !ok { return false }
    if def.Subcommands == nil { return false }
    sub, ok := def.Subcommands[subcommand]
    if !ok { return false }
    return sub.Behavior == "" // empty behavior = benign
}
```

### 4. Build layer (`internal/analysis/build.go`)

`primaryExecutableAndSubcommand` uses registry flag prefixes:

```go
func primaryExecutableAndSubcommand(parseResult internalparse.Result) (string, string) {
    for _, unit := range parseResult.Units {
        exec := unit.Executable.Text
        args := unit.Args

        // Skip flag prefixes if registry entry exists
        if def, ok := cmdinfo.Lookup(exec); ok {
            args = skipFlagPrefixes(args, def.FlagPrefixes)
        }

        subcommand := ""
        if len(args) > 0 && args[0].Text != "" && args[0].Text[0] != '-' {
            subcommand = args[0].Text
        }
        return exec, subcommand
    }
    return "", ""
}
```

## ENV_VAR=value Prefix Handling

This is orthogonal to the registry — it's a parse/semantic layer concern.

In `unwrapExecutable()`, add detection for `KEY=value` as executable:

```go
func unwrapExecutable(unit parse.Unit) (string, []model.Fact) {
    if unit.Executable == nil { return "", nil }
    exec := unit.Executable.Text

    // Handle ENV_VAR=value prefix: RUST_LOG=debug cargo test
    if looksEnvAssignment(exec) {
        for _, arg := range unit.Args {
            if looksEnvAssignment(arg.Text) { continue }
            if strings.HasPrefix(arg.Text, "-") { continue }
            return arg.Text, []model.Fact{{Kind: "wrapper", Subject: exec, Detail: "env assignment prefix"}}
        }
        return exec, nil // all args are assignments, no actual command
    }

    // Existing sudo/env/time/nohup handling...
}

func looksEnvAssignment(s string) bool {
    idx := strings.Index(s, "=")
    if idx <= 0 { return false }
    key := s[:idx]
    // Must look like a valid env var name: uppercase letters, digits, underscores
    for _, c := range key {
        if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
            return false
        }
    }
    return true
}
```

## Migration Strategy

1. **Create `internal/cmdinfo/` package** with types + registry data
2. **Add `Lookup()` function** that returns `(CommandDef, bool)`
3. **Wire semantic layer** — check registry before `commandPatterns`
4. **Wire classification layer** — replace `SupportsGitSubcommand` etc.
5. **Wire policy_input layer** — replace `IsKnownBenignCommand` switch
6. **Wire build layer** — use flag prefixes in `primaryExecutableAndSubcommand`
7. **Migrate `go`** to registry (keep `goOperations` as `CustomOps`)
8. **Migrate `git`** to registry (expand `gitOperations` as `CustomOps`)
9. **Add `docker`, `cargo`, `npm`, `yarn`, `npx`, `kubectl`, `pip`, `helm`, `make`**
10. **Add ENV_VAR=value** handling in `unwrapExecutable`
11. **Remove legacy `commandPatterns` entries** that are now in registry
12. **Run fish history** — measure improvement

## Trade-offs

**Pro:**
- Adding a new executable = 1 map entry (10 lines) instead of 4-5 file edits
- Single source of truth eliminates sync bugs
- Easy to audit: `grep` the registry for any executable
- CustomOps escape hatch preserves full expressiveness

**Con:**
- Registry is a large data file (~300 lines) — but it's data, not logic
- CustomOps functions still live in semantic/resolve.go — but they're only
  needed for ~4 commands (go, git, kubectl, env)
- Two systems coexist during migration (registry + commandPatterns) — but
  migration can be done incrementally

**Rejected alternatives:**
- **YAML/JSON config file**: Adds parsing complexity, loses type safety, can't
  express CustomOps. Not worth it for an internal registry.
- **Interface per command**: Too much boilerplate. Each command would need a
  struct + methods. The map is simpler.
- **Code generation**: Overkill for ~20 commands. The map is readable enough.
