# DESIGN: Go Toolchain Support

## Problem

`go` is currently an unsupported executable. All `go` subcommands are rejected, including safe ones like `go build`, `go test`, `go vet`. This also breaks task runner expansion — `task install` expands to `go install ./cmd/cmdrisk` which gets rejected, causing the entire task to require approval.

## Go Subcommand Semantics

The `go` tool is subcommand-driven, like `git`. Each subcommand has distinct risk characteristics:

### Read-only / side-effect-free (benign)

| Subcommand | What it does |
|---|---|
| `go vet ./...` | Static analysis, reads source, no output artifacts |
| `go fmt ./...` | Formats source files in-place (workspace write) |
| `go doc` | Displays documentation |
| `go version` | Prints Go version |
| `go env` | Prints Go environment variables — **sensitive**, same as bare `env` |
| `go list ./...` | Lists packages |
| `go mod graph` | Prints module dependency graph |
| `go mod why` | Explains why a module is needed |
| `go tool` | Runs a Go tool |

### Build / compile (workspace write)

| Subcommand | What it does |
|---|---|
| `go build ./...` | Compiles packages, writes binary to cwd or `-o` path |
| `go install ./cmd/foo` | Compiles and installs binary to `$GOBIN` or `$GOPATH/bin` |
| `go test ./...` | Compiles and runs tests (may write test binaries, coverage files) |

These write to the workspace or `$GOBIN`. They don't touch system paths, don't access the network (unless modules aren't cached), and don't execute arbitrary code beyond what's in the source tree.

### Network access

| Subcommand | What it does |
|---|---|
| `go get github.com/foo/bar` | Downloads modules from the network |
| `go mod download` | Downloads all dependencies |
| `go mod tidy` | May download missing modules |
| `go install github.com/foo/bar@latest` | Downloads AND installs a remote binary |

These fetch remote code. `go install <remote>@version` is particularly dangerous — it downloads and installs a binary from the internet, similar to `curl | bash` in spirit.

### Code execution

| Subcommand | What it does |
|---|---|
| `go run ./cmd/foo` | Compiles and immediately executes |
| `go generate ./...` | Runs arbitrary commands from `//go:generate` directives |
| `go test -run` | Executes test code which may have side effects |

`go run` is command execution. `go generate` is dynamic execution — it runs whatever `//go:generate` comments say, which is opaque to static analysis.

### Cleanup

| Subcommand | What it does |
|---|---|
| `go clean` | Removes build artifacts |
| `go clean -cache` | Removes the build cache |
| `go clean -modcache` | Removes the module cache |
| `go clean -testcache` | Removes test cache |

These are filesystem deletes, but scoped to Go's own directories.

## Design

### Approach: Subcommand-specific semantic patterns

Follow the same pattern as `git` — add `go` to the semantic resolver's `commandPatterns` with subcommand-aware operation generation.

### Subcommand classification

| Subcommand | Behavior | Risk | Decision |
|---|---|---|---|
| `build` | `filesystem_write` (workspace) | low | allow |
| `test` | `command_execution` (workspace) | low | allow |
| `install ./local` | `filesystem_write` (GOBIN) | low | allow |
| `install remote@v` | `network_fetch` + `filesystem_write` | high | requires_approval |
| `vet` | (none — read-only) | none | allow (benign) |
| `fmt` | `filesystem_write` (workspace) | low | allow |
| `doc` | (none — read-only) | none | allow (benign) |
| `version` | (none — read-only) | none | allow (benign) |
| `env` | `filesystem_read` (environment) | high | requires_approval |
| `list` | (none — read-only) | none | allow (benign) |
| `mod tidy` | `network_fetch` (possible) | moderate | requires_approval |
| `mod download` | `network_fetch` | moderate | requires_approval |
| `mod graph` | (none — read-only) | none | allow (benign) |
| `mod why` | (none — read-only) | none | allow (benign) |
| `mod init` | `filesystem_write` (workspace) | low | allow |
| `mod edit` | `filesystem_write` (workspace) | low | allow |
| `get` | `network_fetch` | moderate | requires_approval |
| `run` | `command_execution` | moderate | requires_approval |
| `generate` | `dynamic_execution` | high | requires_approval |
| `clean` | `filesystem_delete` | moderate | requires_approval |

### Implementation

#### 1. Semantic resolver (`internal/semantic/resolve.go`)

Add `"go"` to `commandPatterns` with a `goOperations` function:

```go
"go": {argOperations: goOperations, unitScoped: true},
```

`goOperations` inspects the subcommand and generates appropriate operations:

- `go build`, `go install ./local` → `filesystem_write` operation
- `go test` → `command_execution` operation  
- `go run` → `command_execution` operation
- `go generate` → `dynamic_execution` operation
- `go get`, `go mod download`, `go mod tidy` → `network_fetch` operation
- `go install remote@version` → `network_fetch` + `filesystem_write`
- `go clean` → `filesystem_delete` operation
- `go env` → `filesystem_read` targeting `environment_variables`
- `go vet`, `go fmt`, `go doc`, `go version`, `go list` → no operations (benign)

#### 2. Classification (`internal/classification/outcome.go`)

Add `go` to the subcommand-aware classification, similar to `git`:

```go
case "go":
    return SupportsGoSubcommand(subcommand)
```

With a list of supported subcommands so unsupported ones get `unsupported_subcommand` instead of `unsupported_executable`.

#### 3. Benign subcommands

`go vet`, `go doc`, `go version`, `go list`, `go mod graph`, `go mod why` produce no operations and should classify as `passed` (benign). This requires either:
- Adding them to `IsKnownBenignExecutable` with subcommand awareness, or
- Having `goOperations` return a sentinel that marks the command as benign

The cleaner approach: `IsKnownBenignExecutable` already doesn't handle subcommands. Add a new `IsKnownBenignCommand(executable, subcommand string) bool` that handles `go vet`, `go doc`, etc.

#### 4. Distinguishing local vs remote `go install`

`go install ./cmd/foo` — local, workspace write, safe.
`go install github.com/foo/bar@latest` — remote fetch + install, dangerous.

The distinction: if the argument starts with `.` or `/` or has no `@` version suffix and no dots in the path, it's local. If it contains a domain-like path with `@version`, it's remote.

### What this enables

After implementation:
- `task install` → expands to `go install ./cmd/cmdrisk` → `filesystem_write` → allow ✓
- `task test` → expands to `go test ./...` → `command_execution` → allow ✓
- `task build` → expands to `go build -o cmdrisk ./cmd/cmdrisk` → `filesystem_write` → allow ✓
- `go run ./cmd/cmdrisk` → `command_execution` → requires_approval (executes code)
- `go install github.com/evil/tool@latest` → `network_fetch` → requires_approval
- `go generate ./...` → `dynamic_execution` → requires_approval
- `go env` → `filesystem_read` (secret) → requires_approval

### Files to change

1. `internal/semantic/resolve.go` — add `goOperations` to `commandPatterns`
2. `internal/classification/outcome.go` — add `SupportsGoSubcommand`, wire into classification
3. `internal/analysis/policy_input.go` — add `IsKnownBenignCommand` or extend `IsKnownBenignExecutable`
4. Tests for all of the above
