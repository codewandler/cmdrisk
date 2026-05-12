# PLAN: Task Runner Support

## Problem

When a user runs `cmdrisk exec "task install"`, cmdrisk sees `task` as an unsupported executable and rejects it. But `task install` is just a wrapper around `go install ./cmd/cmdrisk` — a command cmdrisk can fully understand and assess.

The same problem applies to all task runners:
- `task <target>` (Taskfile.yaml)
- `make <target>` (Makefile)
- `just <target>` (justfile)
- `npm run <script>` / `yarn <script>` / `pnpm <script>` (package.json)
- `gradle <task>` (build.gradle)
- `cargo make <task>` (Makefile.toml)

These are all **indirect execution wrappers** — the real commands live in a definition file.

## Design

### Core Idea

Task runners are treated as a new wrapper class, similar to how `sudo` and `env` are already handled. But unlike `sudo` (which wraps inline), task runners require **file resolution** — reading the task definition file to discover what commands will actually execute.

### Architecture

```
cmdrisk "task install"
  │
  ├─ Parse: executable=task, args=[install]
  │
  ├─ Semantic Resolve: detect task runner wrapper
  │    │
  │    ├─ Identify runner: task → Taskfile.yaml
  │    ├─ Locate definition file (cwd, parent dirs)
  │    ├─ Parse definition file
  │    ├─ Resolve target "install" → ["go install ./cmd/cmdrisk"]
  │    └─ Emit expanded operations from resolved commands
  │
  ├─ For each resolved command:
  │    ├─ Parse as shell command
  │    ├─ Run full semantic → target → behavior pipeline
  │    └─ Merge results into parent assessment
  │
  ├─ Risk scoring on merged result
  ├─ Policy decision
  └─ Output / exec
```

### Runner Registry

A registry maps runner executables to their definition file format and resolution logic:

| Runner | Definition File | Lookup Strategy |
|--------|----------------|-----------------|
| `task` | `Taskfile.yaml`, `Taskfile.yml`, `Taskfile.dist.yaml` | cwd, then parent dirs |
| `make` | `Makefile`, `GNUmakefile`, `makefile` | cwd only |
| `just` | `justfile`, `.justfile` | cwd, then parent dirs |
| `npm run` | `package.json` (scripts section) | cwd, then parent dirs |
| `yarn` | `package.json` (scripts section) | cwd, then parent dirs |
| `pnpm` | `package.json` (scripts section) | cwd, then parent dirs |

### Definition File Parsing

Each runner needs a parser that extracts the shell commands for a given target:

#### Taskfile.yaml
```yaml
tasks:
  install:
    cmds:
      - go install ./cmd/cmdrisk
  deploy:
    deps: [build, test]
    cmds:
      - scp ./bin/app prod:/opt/app/
      - ssh prod systemctl restart app
```

- Parse YAML
- Resolve target name to task entry
- Extract `cmds` list
- Recursively resolve `deps` (dependency tasks execute first)
- Handle `vars`, `env`, `dir` context where feasible
- Variable interpolation: `{{.VAR}}` — resolve where static, mark uncertain where dynamic

#### Makefile
```makefile
install:
	go install ./cmd/cmdrisk

deploy: build test
	scp ./bin/app prod:/opt/app/
	ssh prod systemctl restart app
```

- Parse make target recipes (tab-indented lines after `target:` rules)
- Resolve prerequisites (dependency targets)
- Handle simple variable expansion (`$(VAR)`, `${VAR}`)
- Mark complex make expressions (functions, conditionals) as uncertain

#### justfile
```just
install:
    go install ./cmd/cmdrisk
```

- Similar to Makefile but simpler syntax
- Resolve target recipes
- Handle `set` directives and parameters

#### package.json
```json
{
  "scripts": {
    "build": "tsc && node build.js",
    "deploy": "npm run build && scp dist/ prod:/var/www/"
  }
}
```

- Parse JSON, extract `scripts[target]`
- Each script value is a shell command string
- Handle `npm run <other>` / `yarn <other>` cross-references recursively

### Expansion Model

The expansion produces a list of **resolved shell commands** that the task target will execute. Each command then goes through the existing cmdrisk pipeline independently, and results are merged:

```go
type TaskExpansion struct {
    Runner       string           // "task", "make", etc.
    Target       string           // "install", "deploy", etc.
    DefinitionFile string         // "/home/user/project/Taskfile.yaml"
    Commands     []ExpandedCommand
    Uncertain    bool             // true if expansion is incomplete
    Warnings     []string         // e.g. "variable interpolation not resolved"
}

type ExpandedCommand struct {
    Raw       string   // the shell command string from the definition
    FromTarget string  // which target/dep it came from
    Order     int      // execution order
}
```

### Merging Strategy

When a task expands to N commands, the assessment merges:

- **Behaviors**: union of all command behaviors
- **Targets**: union of all command targets
- **Constraints**: union of all constraints (most conservative wins)
- **Risk dimensions**: max severity per dimension across all commands
- **Confidence**: min confidence across all commands
- **Facts**: all facts collected, plus expansion facts (runner, target, definition file)
- **Decision**: the most restrictive decision across all commands

Example: `task deploy` expands to `[scp ./bin/app prod:/opt/app/, ssh prod systemctl restart app]`
- Behaviors: `filesystem_read`, `network_fetch`, `remote_execution`, `persistence_modify`
- Decision: the worst of the individual decisions

### Recursion Model

Task runner expansion is inherently recursive. There are four distinct recursion patterns:

#### 1. Intra-file dependency chains

A target depends on other targets in the same definition file.

```
task deploy
  └─ deps: [build, test]
       ├─ task build
       │    └─ cmd: "go build ./cmd/cmdrisk"
       └─ task test
            └─ deps: [lint]
                 └─ task lint
                      └─ cmd: "go vet ./..."
```

Deps execute before the target's own cmds. Expansion walks the dep graph depth-first, collecting commands in execution order.

#### 2. Cross-runner recursion

An expanded command is itself a task runner invocation.

```
task deploy
  └─ cmd: "make build"  → detected as runner → recurse
       └─ make build (Makefile)
            └─ cmd: "npm run compile"  → detected as runner → recurse
                 └─ npm compile (package.json)
                      └─ cmd: "tsc && node build.js"  → leaf, assess directly
```

After expanding a command string, it goes through `parse.Command()`. If the parsed executable is a known runner, expansion recurses instead of treating it as a leaf command.

#### 3. Same-runner self-reference

A Makefile recipe invokes `make other-target`, or a Taskfile cmd runs `task other-target`.

```
make deploy
  └─ cmd: "make build"  → same runner, same file → resolve target "build" in same file
       └─ cmd: "go build -o bin/app"
```

This is a special case of cross-runner recursion where the runner and file are the same. Handled identically.

#### 4. Circular dependencies

```
task a → deps: [b]
task b → deps: [a]   ← cycle
```

Must be detected and stopped.

### Recursion Implementation

#### Call Stack

Expansion carries an explicit stack of `(runner, definition_file, target)` tuples:

```go
type ExpansionFrame struct {
    Runner         string // "task", "make", "npm", etc.
    DefinitionFile string // absolute path to the definition file
    Target         string // target/task name being expanded
}

type ExpansionContext struct {
    Stack    []ExpansionFrame
    MaxDepth int              // default: 10
    FileReader func(string) ([]byte, error)
    WorkDir  string
}
```

#### Cycle Detection

Before expanding a target, check if the `(runner, file, target)` tuple already exists on the stack. If yes:
- Emit a fact: `{Kind: "circular_dependency", Subject: "task:deploy", Detail: "cycle detected in expansion"}`
- Emit a constraint: `circular_task_dependency`
- Stop recursion for this branch (do not expand further)
- The command that triggered the cycle is treated as an opaque, uncertain command

#### Depth Limiting

If `len(stack) >= MaxDepth`:
- Emit a fact: `{Kind: "expansion_depth_exceeded", Detail: "max depth 10 reached"}`
- Emit a constraint: `task_expansion_depth_exceeded`
- Stop recursion, treat remaining commands as opaque

#### Expansion Algorithm

```
expand(runner, target, ctx):
    1. Check cycle: if (runner, file, target) in ctx.Stack → return uncertain
    2. Check depth: if len(ctx.Stack) >= MaxDepth → return uncertain
    3. Push (runner, file, target) onto ctx.Stack
    4. Locate definition file for runner in ctx.WorkDir
    5. Parse definition file
    6. Resolve target → get deps + cmds
    7. For each dep:
         expand(runner, dep, ctx)  → collect results
    8. For each cmd string:
         a. parse.Command(cmd)
         b. If parsed executable is a known runner:
              expand(detected_runner, detected_target, ctx)  → collect results
         c. Else:
              treat as leaf → run through semantic/target/behavior pipeline
    9. Pop stack
   10. Return merged results
```

#### Expansion Result Tree

The expansion produces a tree, not a flat list. This preserves provenance for the explanation layer:

```go
type ExpansionNode struct {
    Frame      ExpansionFrame
    Commands   []ResolvedCommand    // leaf commands from this target
    Children   []ExpansionNode      // expanded deps and sub-runner invocations
    Uncertain  bool
    Warnings   []string
}

type ResolvedCommand struct {
    Raw        string               // original command string from definition
    FromTarget string               // which target produced this command
    Order      int                  // execution order within the target
    Leaf       bool                 // true if assessed directly (not a runner)
}
```

The tree is flattened to execution order for assessment, but preserved for `--explain` output so the user sees:

```
task deploy
  ├─ [dep] task build
  │    └─ go build ./cmd/cmdrisk  → allow
  ├─ [dep] task test
  │    └─ go test ./...  → allow
  ├─ scp ./bin/app prod:/opt/app/  → requires_approval (remote target)
  └─ ssh prod systemctl restart app  → requires_approval (remote execution + persistence)

decision: requires_approval (worst of children)
```

### Uncertainty Handling

Task runner expansion introduces new uncertainty sources:

1. **Definition file not found**: Runner detected but no Taskfile/Makefile in cwd or parents → reject with `task_definition_not_found`
2. **Target not found**: Definition file exists but target not defined → reject with `task_target_not_found`
3. **Dynamic content**: Variable interpolation, conditionals, shell expansions in the definition → mark as uncertain, preserve `parser_uncertainty` constraint
4. **Circular dependencies**: Detected via stack → `circular_task_dependency` constraint
5. **Depth exceeded**: Stack overflow → `task_expansion_depth_exceeded` constraint
6. **Partial expansion**: Some commands expanded, others opaque → confidence degrades to `low`, uncertain commands treated conservatively

### Where This Lives

```
internal/
  taskrunner/
    registry.go        # runner detection and dispatch
    registry_test.go
    expand.go          # common expansion logic and merging
    expand_test.go
    taskfile.go        # Taskfile.yaml parser
    taskfile_test.go
    makefile.go        # Makefile parser
    makefile_test.go
    justfile.go        # justfile parser
    justfile_test.go
    packagejson.go     # package.json scripts parser
    packagejson_test.go
```

Integration point: `internal/semantic/resolve.go` detects the task runner executable and delegates to `taskrunner.Expand()`, then feeds the expanded commands back through the parse → semantic → target → behavior pipeline.

### Semantic Resolver Integration

In `resolve.go`, the task runner pattern would work like this:

```go
var commandPatterns = map[string]commandPattern{
    // ... existing patterns ...
    "task":  {argOperations: taskRunnerOperations, unitScoped: true},
    "make":  {argOperations: taskRunnerOperations, unitScoped: true},
    "just":  {argOperations: taskRunnerOperations, unitScoped: true},
}
```

But this is insufficient — task runner expansion needs to run full sub-assessments, not just produce operations. This means the integration point is higher up, likely in `analysis.Build()`:

```go
func Build(parseResult, ctx, allowances) (Snapshot, error) {
    // Detect task runner
    if runner := taskrunner.Detect(parseResult); runner != nil {
        expansion, err := runner.Expand(ctx.WorkingDirectory)
        if err != nil { /* handle */ }
        // Assess each expanded command
        // Merge snapshots
        return mergedSnapshot, nil
    }
    // ... existing pipeline ...
}
```

### Context Requirements

Task runner support needs **working directory context** to locate definition files. This means:

1. `AnalysisContext` needs a `WorkingDirectory string` field
2. The CLI populates it from `os.Getwd()`
3. The library API accepts it via `Request.Context`

### File System Access

This is the first feature that requires cmdrisk to **read files from disk** during analysis. Currently the entire pipeline is pure — it only operates on the command string and caller-provided context.

Options:
1. **Read at analysis time**: `analysis.Build()` reads the definition file directly. Simple but introduces I/O into a previously pure pipeline.
2. **Caller provides file content**: The caller (CLI or library user) reads the file and passes it in via context. Keeps the pipeline pure but pushes complexity to the caller.
3. **Two-phase**: First phase identifies what files are needed (returns a "needs" list), caller provides them, second phase completes analysis.

**Recommendation**: Option 1 for the CLI (it's a local tool, reading a Taskfile is expected). Option 2 available for library users who want to control I/O. Concretely: add an optional `FileReader func(path string) ([]byte, error)` to `AnalysisContext`. CLI sets it to `os.ReadFile`. Library users can provide their own or leave nil (which disables task expansion).

## Implementation Phases

### Phase 1: Taskfile.yaml support
- Runner detection for `task` executable
- Taskfile.yaml/yml parser (YAML, extract cmds + deps)
- Expansion and merging logic
- Working directory context
- File reader integration
- Tests with real Taskfile examples

### Phase 2: Makefile support
- Makefile recipe parser (target: deps \n \t commands)
- Simple variable expansion
- Tests

### Phase 3: package.json support
- JSON scripts parser
- npm/yarn/pnpm detection
- Cross-reference resolution
- Tests

### Phase 4: justfile support
- justfile recipe parser
- Tests

### Phase 5: Refinement
- Recursive dependency resolution across runners
- Better variable interpolation
- Caching (don't re-parse the same file for multiple targets)
- `cmdrisk --explain` output shows expansion trace

## Open Questions

1. **Should expansion be opt-in?** A `--expand-tasks` flag, or always-on? Always-on seems right — if you ask cmdrisk to assess `task deploy`, you want it to understand what `deploy` does.

2. **Depth limit for recursive expansion?** Suggest 5 levels. `task deploy` → `make build` → `npm run compile` → ... should eventually stop.

3. **What about task arguments?** `task build -- --release` passes `--release` to the underlying command. This affects the expanded command string. Handle where possible, mark uncertain otherwise.

4. **What about conditional tasks?** Taskfile supports `status`, `preconditions`, `platforms`. These mean a task might not run or might run differently. Assess the worst case (all commands run).

5. **Make is Turing-complete.** Full Makefile parsing is a rabbit hole. Scope to: simple targets, simple variable expansion, recipe extraction. Anything complex → uncertain.
