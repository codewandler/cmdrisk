# Plan 004: Parser Improvements

**Date:** 2026-04-29
**Source:** Fish history parse error analysis (1,136 parse_error rejections)
**Goal:** Reduce parse errors from 1,136 to <200

## Current State

1,136 commands are rejected with `parse_error` reason. Of these:
- **383** are `export VAR=value` — parser produces unit with nil executable
- **362** are `time <cmd>` — parser produces unit with nil executable
- **150** are truncated/multiline `curl` commands from fish history
- **60** are `# comments` — parser produces 0 units
- **55** are `docker` with fish `(readlink ...)` command substitution
- **25** are ANSI-C `$'...'` quoting
- **23** are `ls (yarn global bin)` — fish command substitution
- **10** are `for` loops
- **68** are misc edge cases

## Root Causes

### 1. Shell keywords produce nil executables (745 commands, 66%)

The parser recognizes `export`, `time`, `set` as shell keywords and does
not produce an `Executable` node. The classification layer then sees an
empty `PrimaryExecutable` and falls through to `parse_error`.

**`export VAR=value` (383):**
The parser sees `export` as a variable assignment keyword. It produces a
unit but with `Executable: nil` and no args. The command is benign — it
sets an environment variable in the current shell.

**`time <cmd>` (362):**
The parser sees `time` as a shell keyword. It produces a unit with
`Executable: nil`. The actual command (`cargo test`, `curl ...`) is lost.
`time` is already in `unwrapExecutable` but never gets called because
the parser doesn't produce an executable to unwrap.

### 2. Fish command substitution `(...)` (78 commands, 7%)

Fish uses `(cmd)` instead of `$(cmd)` for command substitution. The
parser doesn't recognize this syntax and fails to parse.

Examples:
- `docker run -v (readlink -f .):/src node:14`
- `ls (yarn global bin)`
- `ls (echo $GOPATH)/pkg`

### 3. Comments (60 commands, 5%)

Lines starting with `#` produce 0 units. The classification layer sees
no executable and returns `parse_error`. These should be filtered out
before reaching the parser, or classified as benign.

### 4. Truncated multiline commands (150 commands, 13%)

Fish history stores multiline commands with `\n` literals. When the
history parser splits on `- cmd:`, some commands are truncated mid-quote.
These are genuine parse failures — the input is incomplete.

### 5. ANSI-C quoting `$'...'` (25 commands, 2%)

Fish and bash support `$'\n'` for literal newlines. The parser doesn't
handle this quoting style.

### 6. `for` loops (10 commands, <1%)

Shell `for` loops are control flow, not simple commands. The parser
doesn't support them.

## Proposed Fixes (by impact)

### Fix 1: Handle `export` as a command (383 → 0)
**Complexity:** Small
**Where:** `internal/parse/` — treat `export` as a regular command, not
a keyword. The first arg is `VAR=value`.

Alternative: Handle in the semantic layer — if the parser produces a
unit with nil executable and the raw command starts with `export`, treat
it as `export` with the assignment as an arg.

Alternative 2: Handle in the pre-processing layer — `export` is already
in `IsKnownBenignExecutable`. If the parser produced an executable node,
it would classify as benign. The fix is to make the parser produce
`Executable: "export"` with `Args: ["VAR=value"]`.

**Expected classification:** `export VAR=value` → benign (allow)
`export TOKEN="secret"` → benign (allow) — setting a variable is not
reading secrets, it's writing to the shell environment.

### Fix 2: Handle `time` as a wrapper prefix (362 → 0)
**Complexity:** Small
**Where:** `internal/parse/` — treat `time` as a regular command (not a
keyword). The semantic layer already handles `time` in `unwrapExecutable`.

If the parser produces `Executable: "time"` with `Args: ["cargo", "test"]`,
then `unwrapExecutable` resolves to `cargo` and everything works.

**Expected classification:** `time cargo test` → same as `cargo test`

### Fix 3: Filter comments before parsing (60 → 0)
**Complexity:** Trivial
**Where:** Either in the fish history parser (`cmd/cmdrisk/main.go`
`fishHistoryEntries`) or in `Analyzer.Assess()` — skip lines starting
with `#` (after trimming whitespace).

**Expected classification:** `# comment` → skip (not assessed)

### Fix 4: Handle fish `(cmd)` as command substitution (78 → 0)
**Complexity:** Medium
**Where:** `internal/parse/` — recognize `(cmd)` as equivalent to
`$(cmd)` and produce an uncertainty marker. The parser already handles
`$(cmd)` — this is adding fish syntax support.

**Expected classification:** `docker run -v (readlink -f .):/src node:14`
→ same as `docker run -v $DIR:/src node:14` (with uncertainty)

### Fix 5: Handle `$'...'` ANSI-C quoting (25 → 0)
**Complexity:** Medium
**Where:** `internal/parse/` lexer — recognize `$'...'` as a quoted
string with escape sequences.

### Fix 6: Truncated multiline commands (150 → ~150)
**Complexity:** N/A — these are genuinely incomplete commands from fish
history. Can't fix without reconstructing the full command.

Could improve the fish history parser to join `\n`-continued lines, but
this is fragile and low priority.

### Fix 7: `for` loops (10 → ~10)
**Complexity:** Large — would require control flow support in the parser.
Not worth it for 10 commands.

## Implementation Order

| Priority | Fix | Commands fixed | Complexity |
|---|---|---|---|
| P0 | `export` as command | 383 | Small |
| P0 | `time` as command | 362 | Small |
| P0 | Filter `#` comments | 60 | Trivial |
| P1 | Fish `(cmd)` substitution | 78 | Medium |
| P2 | `$'...'` ANSI-C quoting | 25 | Medium |
| — | Truncated multiline | 150 | Not fixable |
| — | `for` loops | 10 | Not worth it |

## Expected Impact

Fixes 1-3 alone: 805 parse errors eliminated → **331 remaining** (71% reduction)
Fixes 1-5: 908 eliminated → **228 remaining** (80% reduction)

Combined with the registry improvements (28.1% reject), this would bring
the overall rejection rate to approximately **26.7%**.
