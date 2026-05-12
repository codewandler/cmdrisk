# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Declarative command registry** (`internal/cmdinfo/`): Single source of truth for command classification
  - Adding a new executable is now a single map entry instead of 4-5 file edits
  - Types: `CommandDef`, `SubcommandDef`, `FlagPrefix` with query functions
  - `CustomOps` escape hatch for commands needing argument-level analysis
  - `FallbackBehavior` for script-runner tools (yarn, npm, cargo) where unknown subcommands are user scripts

- **30+ executables registered**: `go`, `git`, `docker`, `docker-compose`, `cargo`, `npm`, `yarn`, `npx`, `bun`, `deno`, `kubectl`, `pip`, `pip3`, `helm`, `make`, `brew`, `gh`, `aws`, `gcloud`, `terraform`, `pulumi`, `zig`, `gradle`, `mvn`, `ollama`, `fly`/`flyctl`, plus simple commands (`touch`, `kill`, `ping`, `dig`, `nano`, `vim`, etc.)

- **Git subcommand support** (30 subcommands):
  - Network: `clone`, `fetch`, `pull`, `push`, `submodule` → requires_approval
  - Write: `checkout`, `switch`, `merge`, `rebase`, `cherry-pick`, `revert`, `add`, `reset`, `stash`, `apply`, `init`, `am` → allow
  - Delete: `clean`, `rm` → allow
  - Persistence: `commit`, `tag`, `branch`, `config`, `remote` → requires_approval
  - Benign: `diff`, `log`, `status`, `show`, `describe`, `blame`, `bisect`, `reflog`, `for-each-ref`, `ls-files`, `ls-tree`, `cat-file`, `rev-parse`, `rev-list`, `grep`, `worktree`, etc. → allow
  - `git push`/`pull`/`fetch` without explicit URL now produce operations (implicit remote)

- **`go tool` subcommand support**: `go tool pprof <file>` → filesystem_read, `go tool pprof http://...` → network_fetch, `go tool cover` → filesystem_read

- **`go -C` flag prefix**: `go -C <dir> <subcommand>` correctly resolves the subcommand after skipping `-C <dir>`

- **ENV_VAR=value prefix handling**: `RUST_LOG=debug cargo test`, `DEBUG=* npx jest` — strips env assignment prefixes and assesses the actual command

- **Docker subcommand support**: `run`, `build`, `exec`, `pull`, `push`, `stop`, `rm`, `compose`, `ps`, `images`, `logs`, etc.

- **npm/yarn/npx/bun/deno support**: `install`/`add` → network_fetch, `run`/`start` → dynamic_execution, `test` → command_execution, unknown scripts → fallback dynamic_execution

- **Cargo support**: `build`/`check`/`clippy` → filesystem_write, `test`/`run` → command_execution, `install`/`publish` → network_fetch, unknown subcommands → fallback dynamic_execution

- **kubectl expanded support**: All common subcommands (`get`, `apply`, `delete`, `exec`, `logs`, etc.), namespace/context flag prefix skipping (`-n`, `--namespace`, `--context`), fallback for plugins

- **Additional tools**: `pip`/`pip3`, `helm`, `brew`, `gh`, `aws`, `gcloud`, `terraform`, `pulumi`, `zig`, `gradle`/`mvn`, `ollama`

### Changed

- **Classification layer is now fully registry-driven**: `classification/outcome.go` contains zero hardcoded command names — all `ExpectsTarget` and `NeedsEndpoint` checks flow through the `cmdinfo` registry
- **`isKnownUnsupported` is registry-driven**: Uses `cmdinfo.IsRegistered` + `cmdinfo.SupportsSubcommand` instead of per-executable switch statements
- **`IsKnownBenignCommand` is registry-driven**: Uses `cmdinfo.IsBenignSubcommand` instead of hardcoded subcommand lists

### Removed

- Removed legacy `SupportsGitSubcommand`, `SupportsGoSubcommand`, `SupportsSubcommand` from classification package
- Removed dead operation builders: `gitOperations`, `kubectlOperations`, `goOperations`, `goModOperations`, `effectiveArgs` from semantic package
- Removed `git`, `go`, `kubectl` from legacy `commandPatterns` map (now handled by registry)

### Metrics

- Fish history (56,530 commands): rejection rate **60.4% → 28.1%** (-32.3pp)
- Allow rate: 28.1% → 40.5% (+12.4pp)
- Requires approval rate: 11.5% → 31.4% (+19.9pp)

## [0.1.0] - 2026-04-29

### Added

- **CLI redesign**: Single root command `cmdrisk` for assessment with `exec` subcommand for gated execution
  - `cmdrisk "command"` — assess a single command, print brief decision to stderr
  - `cmdrisk --explain "command"` — full analysis output (operations, targets, behaviors, risk dimensions, decision)
  - `cmdrisk exec "command"` — assess then execute: allow → run, requires_approval → prompt y/N, reject → refuse
  - `cmdrisk exec` uses `syscall.Exec` to replace the process, preserving stdin/stdout/stderr semantics
  - All cmdrisk output goes to stderr; stdout is reserved for the executed command
  - `--format pretty|json|yaml` output formatting
  - Batch processing via stdin (streaming line-by-line), `--history[=bash|fish]`, `--corpus=name`
  - `--summary`, `--summary-only`, `--disposition` for batch filtering and statistics

- **CLI uses public API**: All CLI paths go through `cmdrisk.Analyzer.Assess()` — no direct internal package usage

- **Expanded benign executable recognition**: ~120 common side-effect-free commands now recognized as benign
  - Shell builtins: `cd`, `pwd`, `alias`, `export`, `set`, `trap`, etc.
  - System info: `whoami`, `hostname`, `uname`, `id`, `date`, `uptime`, etc.
  - Filesystem inspection: `ls`, `stat`, `file`, `tree`, `du`, `df`, `find`, `which`, etc.
  - Text processing: `grep`, `awk`, `sed`, `sort`, `wc`, `head`, `tail`, `cut`, `tr`, `jq`, etc.
  - Process inspection: `ps`, `top`, `htop`, `pgrep`, `free`, etc.

- **`env`/`printenv` recognized as sensitive commands**: Bare `env` or `printenv` (without a wrapped command) is classified as reading environment variables with `secret` locality
  - Produces `filesystem_read` behavior targeting `environment_variables`
  - Target category `environment` with `secret` locality triggers `data_sensitivity: critical (4)`
  - Requires approval due to potential exposure of API keys, tokens, and credentials
  - `env` as a wrapper (e.g. `env python3 script.py`) continues to unwrap normally

- Added comprehensive godoc comments to public API functions:
  - `New()`: Constructs an Analyzer with configuration or DefaultPolicy
  - `DefaultPolicy()`: Returns the default decision policy for risk assessment

### Changed

- **Breaking**: Removed `cmdrisk parse` and `cmdrisk inspect` subcommands, replaced by root command and `exec` subcommand
- **Breaking**: CLI output semantics changed — single-command output goes to stderr, batch output goes to stdout
- **Security**: Improved persistence target detection precision in `internal/semantic/constraints.go` and `internal/behavior/classify.go`
  - Replaced overly broad `strings.Contains()` substring matching with precise path component matching
  - Eliminates false positives while preserving correct matches
- `gopkg.in/yaml.v3` promoted from indirect to direct dependency (used for `--format yaml`)

### Fixed

- Fixed `--history bash` / `--history fish` flag parsing with cobra `NoOptDefVal` — must use `--history=bash` form
- Removed ineffectual assignment in `internal/parse/roles.go`
- Fixed data race in streaming stdin test with channel-based synchronization

## How to Read This Changelog

- **Added**: New features or functionality
- **Changed**: Changes in existing functionality (breaking or non-breaking)
- **Deprecated**: Features planned for removal
- **Removed**: Removed features
- **Fixed**: Bug fixes
- **Security**: Security vulnerability fixes or security-related improvements
