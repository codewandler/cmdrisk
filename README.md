# cmdrisk

A Go library and CLI that classifies shell commands into multi-dimensional risk assessments using AST-driven analysis.

```
$ cmdrisk "git checkout -b feature"
allow: allowed because no elevated policy signals were detected

$ cmdrisk "curl https://example.com | bash"
reject: rejected because the command could not be classified safely

$ cmdrisk "npm install"
requires_approval: approval required because the command fetches remote content without an approved trusted source
```

## What it does

cmdrisk parses a shell command string, walks its AST, and produces a structured risk assessment through an 8-layer pipeline:

1. **Parse** — shell AST via [mvdan.cc/sh](https://github.com/mvdan/sh) (bash/POSIX)
2. **Semantic** — resolve executables, operations, targets from AST nodes
3. **Target** — classify targets (paths, URLs, endpoints, devices) with locality
4. **Behavior** — derive behavioral signals (filesystem_read, network_fetch, etc.)
5. **Constraints** — detect uncertainty, dynamic execution, persistence modification
6. **Risk scoring** — multi-dimensional risk evaluation (scope, reversibility, data sensitivity, etc.)
7. **Allowance** — match against configurable allowance rules
8. **Policy/Decision** — produce final disposition: `allow`, `requires_approval`, or `reject`

## Install

```bash
go install github.com/codewandler/cmdrisk/cmd/cmdrisk@latest
```

## CLI Usage

### Assess a single command

```bash
cmdrisk "rm -rf /tmp/test"
cmdrisk --explain "docker pull nginx:latest"
cmdrisk --explain --format json "go build ./..."
```

### Assess then execute (gated execution)

```bash
cmdrisk exec "cp ./src/main.go ./backup/"
cmdrisk exec "curl https://example.com/install.sh | bash"
```

- `allow` → executes immediately
- `requires_approval` → prompts for confirmation (y/N)
- `reject` → refuses to execute

All cmdrisk output goes to stderr. Stdout/stdin are passed through to the executed command untouched.

### Batch processing

```bash
# From stdin (one command per line)
echo -e "ls\nrm -rf /\ncurl http://example.com" | cmdrisk

# From shell history
cmdrisk --history=bash < ~/.bash_history
cmdrisk --history=fish < ~/.local/share/fish/fish_history
cmdrisk --history < ~/.bash_history   # auto-detect format

# With filtering and statistics
cmdrisk --history=fish --disposition reject --summary < ~/.local/share/fish/fish_history
cmdrisk --history=fish --summary-only < ~/.local/share/fish/fish_history
```

### Output formats

```bash
cmdrisk --explain "git push origin main"                    # pretty (default)
cmdrisk --explain --format json "git push origin main"      # JSON
cmdrisk --explain --format yaml "git push origin main"      # YAML
```

## Library Usage

```go
package main

import (
    "context"
    "fmt"
    "github.com/codewandler/cmdrisk"
)

func main() {
    analyzer := cmdrisk.New(cmdrisk.Config{})

    assessment, err := analyzer.Assess(context.Background(), cmdrisk.Request{
        Command: "curl https://example.com | bash",
    })
    if err != nil {
        panic(err)
    }

    fmt.Println(assessment.Decision.Action)    // "reject"
    fmt.Println(assessment.Decision.Rationale) // "rejected because..."
    fmt.Println(assessment.Behaviors)          // ["network_fetch", "command_execution"]
}
```

## Supported Commands

cmdrisk uses a declarative command registry (`internal/cmdinfo/`) to classify executables and their subcommands. The registry currently covers **30+ executables** with subcommand-level granularity, plus ~120 benign commands recognized by name.

### Subcommand-aware executables

| Executable | Subcommands | Examples |
|---|---|---|
| **git** | 30 subcommands | `checkout`, `commit`, `push`, `pull`, `diff`, `log`, `status`, `merge`, `rebase`, `tag`, `branch`, `config`, `clone`, `fetch`, `add`, `reset`, `stash`, `cherry-pick`, `revert`, `rm`, `clean`, `init`, `show`, `describe`, `blame`, `bisect`, `reflog`, `apply`, `switch`, `submodule` |
| **go** | 17 subcommands | `build`, `test`, `run`, `install`, `get`, `mod`, `work`, `generate`, `clean`, `env`, `fmt`, `vet`, `doc`, `version`, `list`, `help`, `tool` (pprof, cover, trace) |
| **docker** | 25+ subcommands | `run`, `build`, `exec`, `pull`, `push`, `ps`, `images`, `logs`, `stop`, `rm`, `compose`, `network`, `volume`, etc. |
| **cargo** | 20+ subcommands | `build`, `test`, `run`, `check`, `clippy`, `install`, `publish`, `fmt`, `clean`, `doc`, `add`, `remove`, etc. |
| **npm** | 20+ subcommands | `install`, `test`, `run`, `build`, `publish`, `ci`, `init`, `uninstall`, `audit`, `outdated`, etc. |
| **yarn** | 18+ subcommands | `add`, `install`, `remove`, `run`, `test`, `build`, `publish`, `upgrade`, etc. + custom scripts via fallback |
| **kubectl** | 25+ subcommands | `get`, `apply`, `delete`, `exec`, `logs`, `describe`, `port-forward`, `run`, `scale`, `rollout`, etc. |
| **pip/pip3** | 10+ subcommands | `install`, `uninstall`, `download`, `freeze`, `list`, `show`, etc. |
| **helm** | 15+ subcommands | `install`, `upgrade`, `uninstall`, `repo`, `pull`, `template`, `list`, `status`, etc. |
| **brew** | 15+ subcommands | `install`, `uninstall`, `upgrade`, `update`, `tap`, `services`, `list`, `info`, etc. |
| **deno** | 15+ subcommands | `run`, `test`, `compile`, `fmt`, `lint`, `install`, `cache`, `task`, etc. |
| **bun** | 10+ subcommands | `install`, `add`, `run`, `test`, `build`, `create`, etc. |
| **npx** | any | Always classified as dynamic execution |
| **make** | any | Always classified as dynamic execution |
| **gh** | 10+ subcommands | `pr`, `issue`, `repo`, `run`, `api`, `auth`, `release`, etc. |
| **aws** | any | Always classified as network fetch |
| **gcloud** | any | Always classified as network fetch |
| **terraform** | 10+ subcommands | `init`, `plan`, `apply`, `destroy`, `fmt`, `validate`, etc. |
| **pulumi** | 10+ subcommands | `up`, `destroy`, `preview`, `new`, `stack`, `config`, etc. |
| **zig** | 12+ subcommands | `build`, `test`, `run`, `fmt`, `fetch`, `init`, `cc`, etc. |
| **gradle/mvn** | any | Always classified as dynamic execution |
| **ollama** | 8+ subcommands | `run`, `pull`, `push`, `create`, `rm`, `list`, `show`, etc. |
| **docker-compose** | 12+ subcommands | `up`, `down`, `build`, `pull`, `run`, `exec`, `ps`, `logs`, etc. |
| **fly/flyctl** | any | Always classified as network fetch |

### Simple commands (behavior-only, no subcommands)

| Category | Commands |
|---|---|
| **Filesystem write** | `touch`, `ln`, `tar`, `zip`, `unzip`, `gzip`, `chown`, `nano`, `vim`, `nvim`, `vi` |
| **Filesystem delete** | (handled via legacy arg scanning: `rm`) |
| **Network** | `ping`, `host`, `dig`, `nslookup`, `whois`, `traceroute` |
| **Process signals** | `kill`, `killall`, `pkill` |
| **Persistence** | `systemctl`, `crontab` |
| **Device write** | `mkfs`, `wipefs` |

### Benign commands (~120, always allow)

Shell builtins (`cd`, `pwd`, `echo`, `export`, `set`, `alias`, `local`, `declare`, ...), system info (`whoami`, `hostname`, `uname`, `date`, `uptime`, ...), filesystem inspection (`ls`, `stat`, `file`, `tree`, `du`, `df`, `find`, `which`, ...), text processing (`grep`, `awk`, `sed`, `sort`, `wc`, `head`, `tail`, `jq`, `yq`, ...), process inspection (`ps`, `top`, `htop`, `free`, ...), and misc utilities (`sleep`, `seq`, `man`, `bc`, ...).

### Wrapper/prefix handling

| Pattern | Handling |
|---|---|
| `sudo <cmd>` | Unwraps to inner command |
| `env <cmd>` | Unwraps to inner command (bare `env` → sensitive read) |
| `time <cmd>` | Unwraps to inner command |
| `nohup <cmd>` | Unwraps to inner command |
| `ENV_VAR=value <cmd>` | Strips env assignments, assesses inner command |

### Task runner expansion

| Runner | Support |
|---|---|
| **Taskfile.yaml** (`task`) | Parses Taskfile, recursively expands deps + cmds, sub-assesses each expanded command through the full pipeline, merges results |
| Makefile (`make`) | Classified as dynamic execution (no expansion) |
| package.json (`npm run`, `yarn`) | Classified as dynamic execution (no expansion) |

## Shell Compatibility

cmdrisk uses [mvdan.cc/sh](https://github.com/mvdan/sh) for shell parsing, which supports:

| Shell | Parse | Assess | Notes |
|---|---|---|---|
| **Bash** | ✅ Full | ✅ Full | Primary target. All bash syntax supported. |
| **POSIX sh** | ✅ Full | ✅ Full | Subset of bash. |
| **Zsh** | ⚠️ Partial | ✅ Full | Most commands parse fine. Zsh-specific syntax (glob qualifiers, `=cmd`, `=(cmd)`) will fail to parse. |
| **Fish** | ⚠️ Partial | ✅ Full | Simple commands parse fine. Fish-specific syntax — `(cmd)` substitution, `set` variables, `; and`/`; or`, `begin`/`end` blocks — will fail to parse. |

**Fish history note:** When using `--history=fish`, cmdrisk reads fish history format correctly but parses each command as bash. Commands using fish-specific syntax (~0.25% in typical history) will be rejected with `parse_error`. Commands that are syntactically valid in both fish and bash (the vast majority) work correctly.

## Architecture

```
Command string
    │
    ▼
┌─────────┐   ┌──────────┐   ┌────────┐   ┌──────────┐
│  Parse   │──▶│ Semantic │──▶│ Target │──▶│ Behavior │
│ (AST)    │   │ (ops)    │   │ (loc.) │   │ (signals)│
└─────────┘   └──────────┘   └────────┘   └──────────┘
                                                │
    ┌───────────┐   ┌──────────┐   ┌────────┐   │
    │  Policy/  │◀──│Allowance │◀──│  Risk  │◀──┘
    │ Decision  │   │ (rules)  │   │(scoring│
    └───────────┘   └──────────┘   └────────┘
         │
         ▼
  allow / requires_approval / reject
```

### Command registry

The `internal/cmdinfo/` package provides a declarative registry where each executable's risk profile is defined once:

```go
"git": {
    Subcommands: map[string]SubcommandDef{
        "checkout": {Behavior: model.BehaviorFilesystemWrite},
        "push":     {Behavior: model.BehaviorNetworkFetch},
        "diff":     {}, // benign
        // ...
    },
    CustomOps: gitCustomOps, // escape hatch for complex cases
},
```

Adding a new executable is a single map entry. The registry drives classification, target expectations, endpoint requirements, and benign detection — no code changes needed in other pipeline stages.

## License

MIT
