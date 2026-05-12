# Plan 002: Fish History Classification Gaps

**Date:** 2026-04-29
**Source:** Fish history analysis (56,530 commands, 145K lines)
**Baseline:** 28.1% allow, 11.5% requires_approval, 60.4% reject

## Current State

The rejection rate is 60.4% — most rejections are legitimate developer commands
the engine doesn't recognize. The engine currently handles ~15 executables with
semantic depth (cp, mv, rm, cat, curl, git, kubectl, ssh, go, env, etc.) and
~120 benign executables.

## Findings by Impact

### 1. git subcommands — 5,894 rejections (17.3% of all rejects)

The engine recognizes `git` but only handles `clone`, `fetch`, `pull`, `push`,
`merge`, `remote`. Every other subcommand rejects.

| Subcommand | Count | Expected behavior | Expected operation |
|---|---|---|---|
| `checkout` | 2,375 | allow | `filesystem_write` (local) |
| `push` | 1,539 | requires_approval | `network_send` (remote) — target resolution fails |
| `commit` | 606 | allow | `persistence_modify` (local VCS) |
| `tag` | 299 | allow | `persistence_modify` (local VCS) |
| `merge` | 200 | allow | `filesystem_write` (local) — target resolution fails |
| `diff` | 125 | allow | read-only → benign |
| `log` | 113 | allow | read-only → benign |
| `pull` | 110 | requires_approval | `network_fetch` — target resolution fails |
| `cherry-pick` | 76 | allow | `filesystem_write` (local) |
| `add` | 55 | allow | `filesystem_write` (local staging) |
| `reset` | 48 | allow | `filesystem_write` (local) |
| `rebase` | 46 | allow | `filesystem_write` (local) |
| `branch` | 33 | allow | `persistence_modify` (local) |
| `config` | 23 | allow | `persistence_modify` (local) |
| `fetch` | 22 | requires_approval | `network_fetch` — target resolution fails |
| `rm` | 20 | allow | `filesystem_delete` (local) |
| `status` | 17 | allow | read-only → benign |
| `show` | 12 | allow | read-only → benign |
| `describe` | 14 | allow | read-only → benign |
| `switch` | 10 | allow | `filesystem_write` (local) |
| `submodule` | 9 | requires_approval | `network_fetch` (may clone) |
| `revert` | 8 | allow | `filesystem_write` (local) |
| `stash` | 6 | allow | `filesystem_write` (local) |
| `clean` | 7 | allow | `filesystem_delete` (local) |
| `init` | 5 | allow | `filesystem_write` (local) |
| `apply` | 5 | allow | `filesystem_write` (local) |
| `for-each-ref` | 5 | allow | read-only → benign |
| `clone` | 10 | requires_approval | `network_fetch` — target resolution fails |

**Key insight:** `git push/pull/fetch/clone` fail at *target resolution* — the
engine produces a `network_fetch` operation but can't resolve the target because
it doesn't find a URL/remote in the args (the remote is often implicit, e.g.
`git push origin main` where `origin` is a named remote, not a URL).

### 2. ENV_VAR=value prefix pattern — ~2,000+ rejections

Commands like `RUST_LOG=debug cargo test`, `DEBUG=* npx jest`. The shell parser
sees `RUST_LOG=debug` as the executable. The engine needs to strip `KEY=value`
prefixes at the parse or semantic layer and re-resolve the actual command.

Top patterns:
- `RUST_LOG=debug` (280), `RUST_LOG=info` (258), `RUST_LOG=error` (118), `RUST_LOG=trace` (61)
- `DEBUG=*` (229), `DEBUG='*'` (66)
- `LOGLEVEL=debug` (224), `LOGLEVEL=trace` (51), `LOGLEVEL=info` (35)
- `DOCKER_BUILDKIT=0` (26), `RUST_BACKTRACE=1` (26)

### 3. docker — 2,843 rejections

Needs subcommand-aware handling like `go`:
- `run` → `command_execution` + `network_fetch` (pulls image)
- `build` → `filesystem_write` + `network_fetch`
- `exec` → `command_execution`
- `ps`, `images`, `logs`, `inspect` → read-only (benign)
- `stop`, `rm`, `kill` → `persistence_modify`
- `pull` → `network_fetch`
- `push` → `network_send`
- `compose` → `dynamic_execution` (reads docker-compose.yml)
- `network`, `volume` → `persistence_modify`

### 4. npm/yarn/npx — 4,931 rejections combined

- `yarn`/`npm` `install`/`add` → `network_fetch` + `filesystem_write`
- `yarn`/`npm` `run`/`start`/`dev`/`serve` → `dynamic_execution` (reads package.json)
- `yarn`/`npm` `test` → `command_execution`
- `yarn`/`npm` `build` → `filesystem_write`
- `yarn`/`npm` `publish` → `network_send`
- `npx <pkg>` → `network_fetch` + `dynamic_execution`
- `yarn`/`npm` `init` → `filesystem_write`
- Read-only: `list`, `info`, `why`, `outdated`, `audit`

### 5. cargo — 1,256 rejections

Same pattern as `go`:
- `build`, `check`, `clippy`, `test`, `bench` → `filesystem_write` / `command_execution`
- `run` → `command_execution`
- `install` → `network_fetch` + `filesystem_write`
- `publish` → `network_send`
- `fmt` → `filesystem_write`
- `clean` → `filesystem_delete`
- `doc` → `filesystem_write`
- Read-only: `tree`, `metadata`, `verify-project`, `version`

### 6. kubectl — 677 endpoint_resolution_failed

Already partially recognized but endpoint resolution fails for most subcommands.
Needs broader subcommand handling:
- `get`, `describe`, `logs`, `top` → `network_fetch`
- `apply`, `create`, `delete`, `patch`, `edit` → `network_send`
- `exec`, `run` → `remote_execution`
- `port-forward` → already handled
- `config` → `filesystem_read` (local kubeconfig)
- `api-resources`, `version` → benign

### 7. go tool — 47 rejections

`go tool pprof` and `go tool cover` are the main ones. Both are read-only
analysis tools:
- `go tool pprof <file>` → `filesystem_read`
- `go tool pprof http://...` → `network_fetch`
- `go tool cover` → `filesystem_read`
- `go tool -h` → benign

### 8. go -C <dir> <subcommand> — 7 rejections

Go 1.21+ added `-C <dir>` as a top-level flag before the subcommand. The engine
sees `-C` as the subcommand and rejects. Need to skip `-C <dir>` and parse the
real subcommand.

### 9. sudo unwrap — 1,231 rejections

`sudo` is already handled in `unwrapExecutable()` — it unwraps to the inner
command. But 1,231 commands are still rejected as `unsupported_executable` with
executable `sudo`. This means the unwrap is working (the inner command is
resolved) but the inner command itself is unsupported. These will be fixed
organically as we add more executable support.

### 10. Missing benign executables

Commands that should be in `IsKnownBenignExecutable` but aren't:
- `cat` (31) — already in `operationKindForExecutable` as `filesystem_read`, but
  not benign (it has operations). Actually correct — `cat /etc/passwd` should
  require approval.
- `touch` (50) — `filesystem_write`
- `kill`/`killall` (113) — `persistence_modify` (process signal)
- `ping` (43) — `network_fetch` (ICMP)
- `host`/`dig`/`nslookup` (117) — `network_fetch` (DNS)
- `whois` (25) — `network_fetch`
- `nano`/`vim`/`nvim` (75) — `filesystem_write` (editor)
- `make` (40) — `dynamic_execution` (reads Makefile)
- `ssh` (158) — already handled
- `rm` (182) — already handled
- `chown` (7) — `filesystem_write`
- `tar` (7) — `filesystem_write`/`filesystem_read`
- `zip`/`unzip`/`gzip` (10) — `filesystem_write`

### 11. False approvals (requires_approval that could be allow)

- `echo $VAR` (139) — flagged for `dynamic_execution` due to `$()` subshells,
  but plain `echo $VAR` is benign variable expansion, not command substitution
- `ls $GOPATH` (23) — flagged for `dynamic_execution` due to variable expansion
- `clear && <cmd>` (31) — `clear` is benign but the compound command inherits
  the risk of the second command. This is actually correct behavior.

---

## Architecture Problem

Adding each new executable currently requires touching **4-5 files** with
repetitive boilerplate:

1. **`internal/semantic/resolve.go`** — add to `commandPatterns` map + write
   `fooOperations(unit)` function with subcommand switch
2. **`internal/classification/outcome.go`** — add `SupportsFooSubcommand()` +
   update `expectsTarget()` + update `requiresEndpoint()`
3. **`internal/analysis/policy_input.go`** — update `IsKnownBenignCommand()`
   with benign subcommands
4. **`internal/target/resolve.go`** — add special target categories if needed
5. **`internal/analysis/build.go`** — update `primaryExecutableAndSubcommand()`
   if the executable has flag-prefix patterns (like `go -C`)

Each `fooOperations()` function follows the same pattern:
```go
func fooOperations(unit parse.Unit) []model.Operation {
    if len(unit.Args) == 0 { return nil }
    subcommand := unit.Args[0].Text
    switch subcommand {
    case "build": return []model.Operation{{...BehaviorFilesystemWrite...}}
    case "test":  return []model.Operation{{...BehaviorCommandExecution...}}
    // ... 15 more cases
    default: return nil
    }
}
```

This is the same structure every time. The `SupportsXxxSubcommand`,
`expectsTarget`, `requiresEndpoint`, and `IsKnownBenignCommand` functions are
all just parallel switch statements that must stay in sync.

### Proposed: Declarative command registry

Replace the scattered switch statements with a single declarative registry:

```go
// internal/cmdinfo/registry.go
package cmdinfo

type SubcommandInfo struct {
    Behavior       model.Behavior  // primary behavior
    Benign         bool            // no operations, always allow
    ExpectsTarget  bool            // reject if target can't be resolved
    NeedsEndpoint  bool            // reject if no endpoint found
    TargetFromArgs func(args []parse.ArgRef) string // optional target extractor
}

type CommandInfo struct {
    // Base behavior when no subcommand matches (e.g., curl → network_fetch)
    BaseBehavior   model.Behavior
    ExpectsTarget  bool
    NeedsEndpoint  bool
    // Subcommand map (nil = not a subcommand-driven tool)
    Subcommands    map[string]SubcommandInfo
    // Custom operation builder for complex cases (git remote add, go install remote vs local)
    CustomOps      func(unit parse.Unit) []model.Operation
    // Benign subcommands (no operations, always allow)
    BenignSubs     []string
    // Flag prefixes to skip before subcommand (e.g., go -C <dir>)
    SkipFlags      []FlagSpec
}

var Registry = map[string]CommandInfo{
    "git": {
        BaseBehavior: model.BehaviorNetworkFetch,
        Subcommands: map[string]SubcommandInfo{
            "checkout":    {Behavior: model.BehaviorFilesystemWrite},
            "commit":      {Behavior: model.BehaviorPersistenceModify},
            "push":        {Behavior: model.BehaviorNetworkSend},
            "pull":        {Behavior: model.BehaviorNetworkFetch},
            "clone":       {Behavior: model.BehaviorNetworkFetch, NeedsEndpoint: true},
            "diff":        {Benign: true},
            "log":         {Benign: true},
            "status":      {Benign: true},
            // ...
        },
    },
    "docker": {
        Subcommands: map[string]SubcommandInfo{
            "run":   {Behavior: model.BehaviorCommandExecution},
            "build": {Behavior: model.BehaviorFilesystemWrite},
            "ps":    {Benign: true},
            // ...
        },
    },
    // ...
}
```

**Benefits:**
- Adding a new executable = adding one map entry, no code changes elsewhere
- `SupportsXxxSubcommand`, `expectsTarget`, `requiresEndpoint`,
  `IsKnownBenignCommand` all derive from the registry automatically
- Custom operation builders only needed for complex cases (go install
  local-vs-remote, git remote add)
- Flag-prefix skipping (go -C, docker --context) declared once
- Easy to test: iterate registry entries and verify each produces expected output

**Trade-offs:**
- Declarative approach can't express every nuance (go install local vs remote
  detection, git remote add URL extraction). Need escape hatch via `CustomOps`.
- Migration from current code requires touching all the same files once, but
  then never again for new commands.
- Registry becomes a single large file — but it's data, not logic, so that's
  fine.

---

## Implementation Order

### Phase 1: Registry foundation + git (highest impact)
1. Create `internal/cmdinfo/` package with `CommandInfo` / `SubcommandInfo` types
2. Implement registry-driven resolution in `semantic.Resolve()` — fall back to
   existing `commandPatterns` for non-registry commands
3. Implement registry-driven `SupportsSubcommand()`, `ExpectsTarget()`,
   `NeedsEndpoint()`, `IsBenignCommand()` in classification
4. Migrate `go` to registry (validate no regressions)
5. Add `git` with full subcommand coverage
6. Add `go tool` and `go -C` flag-prefix support

### Phase 2: ENV_VAR=value prefix + more executables
7. Handle `KEY=value` prefix in parser or `unwrapExecutable` — strip env
   assignments, re-resolve the actual command
8. Add `docker` to registry
9. Add `npm`/`yarn`/`npx` to registry
10. Add `cargo` to registry

### Phase 3: kubectl + remaining executables
11. Expand `kubectl` in registry (already partially handled)
12. Add `pip`, `brew`, `helm`, `make` to registry
13. Add missing benign executables to `IsKnownBenignExecutable`

### Phase 4: Measure
14. Re-run fish history, measure new baseline
15. Target: <25% rejection rate (down from 60.4%)

---

## Expected Impact

| Change | Rejects fixed | New disposition |
|---|---|---|
| git subcommands | ~5,900 | mostly allow, some requires_approval |
| ENV_VAR=value prefix | ~2,000 | depends on inner command |
| docker | ~2,800 | mixed |
| npm/yarn/npx | ~4,900 | mixed |
| cargo | ~1,250 | mostly allow |
| kubectl expansion | ~680 | mostly requires_approval |
| go tool + go -C | ~54 | mostly allow |
| **Total** | **~17,600** | |

Projected new baseline: ~16,500 rejects (29%) — down from 34,133 (60.4%).
With additional benign executables and sudo unwrap improvements: ~25-30% reject.
