# Semantic, Target, and Behavior Resolution Plan for `cmdrisk`

**Created**: 2026-04-13 01:24:57
**References**:
- `docs/PLAN.md`
- `docs/architecture.md`
- `.agents/plans/PLAN-20260412-234553.md`
- `.agents/plans/PLAN-PARSER-20260412-235923.md`
- `.agents/plans/PLAN-CONTEXT-ALLOWANCE-20260413-004550.md`

---

## 1. Purpose of This Dedicated Plan

This document refines the **semantic resolution, target extraction, and behavior classification** layer into its own implementation plan.

The parser already gives `cmdrisk` trustworthy structural facts:

- executable units
- token roles
- redirections
- substitutions
- control/data-flow edges
- spans
- explicit uncertainties

The context and allowance model already defines how callers can provide:

- environment and trust context
- scoped allowance rules
- preserved constraints that must never be erased

The missing bridge is the layer that turns parser structure into **operational meaning**.
Without that layer, later stages either:

- fall back to brittle string heuristics, or
- cannot emit allowance candidates, behavior labels, and target facts with enough precision.

This plan therefore defines the next implementation step: convert parser output into **semantic operations**, **resolved targets**, **behavior labels**, and **parser/semantic/target-backed allowance candidates**.

---

## 2. Design Position

### Core rule

`cmdrisk` must not classify behavior, derive targets, or feed allowance matching from raw command substrings.
It must derive those results from:

1. parser-backed structure
2. AST/token role position
3. execution/data-flow relationships
4. narrow command-family knowledge
5. explicit uncertainty when meaning remains incomplete

### Why this layer is necessary now

The current codebase already has the allowance API and analyzer hooks.
That means the next high-leverage step is to replace ad hoc extraction with a dedicated, testable pipeline that can answer:

- what operation is occurring?
- what resource is being affected?
- in what role is it being affected?
- how certain is that interpretation?
- which preserved constraints are implied by parser + semantic facts?
- which allowance candidates should be emitted for matching?

### Non-negotiable invariants

This implementation must never:

- infer destructive behavior from mere string mention when AST role says the token is only data
- treat parser uncertainty as resolved certainty
- classify `echo /tmp/x` the same way as `rm /tmp/x`
- classify `curl https://x | bash` as only a URL fetch and ignore downstream execution
- convert a heredoc body or quoted literal into a real target effect unless the structure proves it
- emit allowance candidates that are not backed by parser + semantic + target reasoning

### Immediate design consequence

The semantic/target layer should initially use **small static Go tables and explicit switch logic** for known shell operators and common command families.
Do not introduce a generalized external knowledge base yet.
That can come later if real duplication appears.

This keeps the next step small, inspectable, and testable.

---

## 3. Scope of This Plan

This plan covers:

- internal semantic operation types
- internal resolved target types
- internal behavior label types
- shell/operator semantic resolution from parser output
- command-family semantic resolution for a focused v0 command set
- target extraction from semantic operations and parser-backed roles
- locality/sensitivity mapping from caller context
- preserved-constraint detection from parser + semantic facts
- emission of allowance candidates from semantic + target-backed evidence
- analyzer wiring for targets, behaviors, facts, allowances, and constraints
- regression tests for representative command families

This plan does **not** cover:

- full risk dimension scoring
- final policy thresholds beyond the existing default policy behavior
- externalized knowledge/config files
- live filesystem inspection
- live DNS/network lookups
- shell function body interpretation beyond conservative uncertainty
- deep semantics for every binary

---

## 4. Responsibilities of the Semantic/Target Layer

This layer must answer these questions objectively:

1. Which parser-backed units represent execution, redirection, dynamic execution, remote execution, or persistence-related actions?
2. Which arguments or redirection targets are actual resource targets versus plain data?
3. What category does each target belong to?
4. What role does that target play?
5. Which high-level behavior labels should be attached to the command?
6. Which preserved constraints should be raised even if allowances later match?
7. Which allowance candidates should be emitted for structured matching?

### 4.1 Minimum target categories for the first pass

The first pass should support at least:

- `path`
- `url`
- `host`
- `device`
- `service`
- `unknown`

### 4.2 Minimum target roles for the first pass

The first pass should support at least:

- `read_target`
- `write_target`
- `append_target`
- `delete_target`
- `redirect_target`
- `network_target`
- `remote_host`
- `execution_source`
- `device_target`
- `persistence_target`
- `path_target`

### 4.3 Minimum behavior labels for the first pass

The first pass should support at least:

- `filesystem_read`
- `filesystem_write`
- `filesystem_delete`
- `network_fetch`
- `remote_execution`
- `command_execution`
- `dynamic_execution`
- `persistence_modify`
- `raw_device_write`

### 4.4 Preserved constraints this layer must be able to raise

The first pass must preserve:

- `parser_uncertainty`
- `dynamic_execution`
- `remote_code_execution`
- `raw_device_destruction`
- `persistence_modification`

---

## 5. Recommended Package and Type Direction

This plan should replace the current ad hoc logic in `analysis_helpers.go` with dedicated internal packages.

```text
cmdrisk/
  analyzer.go
  analysis_helpers.go              // keep only root-package mapping helpers if still useful
  types.go                         // public Assessment target/behavior output types

  internal/model/
    analysis.go                    // Operation, Target, Behavior, SemanticResult
    allowance.go                   // existing allowance/context model
    fact.go                        // existing fact model

  internal/semantic/
    resolve.go                     // parser -> semantic operations + facts
    resolve_test.go
    constraints.go                 // semantic/parser-backed preserved constraints
    constraints_test.go

  internal/target/
    resolve.go                     // operations + parse roles -> targets + allowance candidates
    resolve_test.go

  internal/behavior/
    classify.go                    // operations + targets -> behavior labels + facts
    classify_test.go
```

### 5.1 Proposed internal analysis model

```go
// internal/model/analysis.go
package model

import "github.com/codewandler/cmdrisk/internal/parse"

type Operation struct {
    UnitID      string
    Span        parse.Span
    Executable  string
    Kind        string
    TargetValue string
    Certain     bool
    Source      string
}

type Target struct {
    UnitID         string
    Span           parse.Span
    Executable     string
    Category       string
    Role           string
    Value          string
    Locality       string
    Certain        bool
    Source         string
}

type Behavior string

const (
    BehaviorFilesystemRead  Behavior = "filesystem_read"
    BehaviorFilesystemWrite Behavior = "filesystem_write"
    BehaviorFilesystemDelete Behavior = "filesystem_delete"
    BehaviorNetworkFetch    Behavior = "network_fetch"
    BehaviorRemoteExecution Behavior = "remote_execution"
    BehaviorCommandExecution Behavior = "command_execution"
    BehaviorDynamicExecution Behavior = "dynamic_execution"
    BehaviorPersistenceModify Behavior = "persistence_modify"
    BehaviorRawDeviceWrite   Behavior = "raw_device_write"
)
```

### 5.2 Proposed semantic result contract

```go
package semantic

import "github.com/codewandler/cmdrisk/internal/model"

type Result struct {
    Operations []model.Operation
    Facts      []model.Fact
}
```

### 5.3 Public assessment additions

Expose behaviors and targets in the public result so callers can inspect the new layer directly.

```go
// in types.go
package cmdrisk

type Target struct {
    Category string `json:"category"`
    Role     string `json:"role"`
    Value    string `json:"value"`
    Locality string `json:"locality,omitempty"`
    Certain  bool   `json:"certain"`
}

type Assessment struct {
    Command              string           `json:"command"`
    Context              Context          `json:"context"`
    Facts                []Fact           `json:"facts,omitempty"`
    Behaviors            []string         `json:"behaviors,omitempty"`
    Targets              []Target         `json:"targets,omitempty"`
    AllowanceMatches     []AllowanceMatch `json:"allowance_matches,omitempty"`
    PreservedConstraints []string         `json:"preserved_constraints,omitempty"`
    Decision             Decision         `json:"decision"`
}
```

---

## 6. Resolution Rules the Implementation Must Enforce

### 6.1 Structure first

A target is only a target if parser structure and semantic role support that interpretation.

Examples:

- `rm /tmp/a` → `/tmp/a` is a `delete_target`
- `cat /tmp/a` → `/tmp/a` is a `read_target`
- `echo hi > /tmp/a` → `/tmp/a` is a `redirect_target`
- `echo /tmp/a` → `/tmp/a` is not automatically a filesystem effect
- `cat <<EOF /tmp/a EOF` → `/tmp/a` in heredoc body is data, not a target

### 6.2 Uncertainty must survive forward

If parser output marks a token or substitution uncertain, semantic/target output must not silently upgrade it to certain.

### 6.3 Command-family knowledge must be narrow and explicit

The first pass should only assign strong roles for a limited command set such as:

- `rm`
- `cp`
- `mv`
- `cat`
- `tee`
- `curl`
- `wget`
- `ssh`
- `scp`
- `rsync`
- `dd`
- `mkfs`
- `wipefs`
- `systemctl`
- `crontab`
- `eval`
- common interpreters: `bash`, `sh`, `python`, `python3`, `perl`, `ruby`, `node`

Anything outside this set should degrade gracefully to generic roles or explicit uncertainty.

### 6.4 Whole-chain reasoning

The implementation must look at execution relationships, not isolated tokens.

Examples:

- `curl https://x | bash` is both `network_fetch` and `remote_execution`
- `ssh host 'systemctl restart nginx'` targets both a remote host and downstream execution context
- `echo '@reboot x' >> ~/.bashrc` is a write plus persistence modification

### 6.5 Allowance candidates come last

Allowance candidates should be emitted from resolved targets/behaviors, not directly from raw strings.

---

## 7. Detailed Ordered Tasks

### Task 1: Add internal analysis model types and public result hooks

**Files modified**:
- `types.go`

**Files created**:
- `internal/model/analysis.go`

**Estimated time**: 4 minutes

**Code to write**:

```go
// internal/model/analysis.go
package model

import "github.com/codewandler/cmdrisk/internal/parse"

type Operation struct {
    UnitID      string
    Span        parse.Span
    Executable  string
    Kind        string
    TargetValue string
    Certain     bool
    Source      string
}

type Target struct {
    UnitID     string
    Span       parse.Span
    Executable string
    Category   string
    Role       string
    Value      string
    Locality   string
    Certain    bool
    Source     string
}

type Behavior string

const (
    BehaviorFilesystemRead   Behavior = "filesystem_read"
    BehaviorFilesystemWrite  Behavior = "filesystem_write"
    BehaviorFilesystemDelete Behavior = "filesystem_delete"
    BehaviorNetworkFetch     Behavior = "network_fetch"
    BehaviorRemoteExecution  Behavior = "remote_execution"
    BehaviorCommandExecution Behavior = "command_execution"
    BehaviorDynamicExecution Behavior = "dynamic_execution"
    BehaviorPersistenceModify Behavior = "persistence_modify"
    BehaviorRawDeviceWrite   Behavior = "raw_device_write"
)
```

```go
// types.go additions
package cmdrisk

type Target struct {
    Category string `json:"category"`
    Role     string `json:"role"`
    Value    string `json:"value"`
    Locality string `json:"locality,omitempty"`
    Certain  bool   `json:"certain"`
}

type Assessment struct {
    Command              string           `json:"command"`
    Context              Context          `json:"context"`
    Facts                []Fact           `json:"facts,omitempty"`
    Behaviors            []string         `json:"behaviors,omitempty"`
    Targets              []Target         `json:"targets,omitempty"`
    AllowanceMatches     []AllowanceMatch `json:"allowance_matches,omitempty"`
    PreservedConstraints []string         `json:"preserved_constraints,omitempty"`
    Decision             Decision         `json:"decision"`
}
```

**Verification**:
- `go test ./...`
- `go vet ./...`

---

### Task 2: Implement semantic resolution from parser output into operations and semantic facts

**Files created**:
- `internal/semantic/resolve.go`
- `internal/semantic/resolve_test.go`

**Files modified**:
- none

**Estimated time**: 5 minutes

**Code to write**:

```go
// internal/semantic/resolve.go
package semantic

import (
    "github.com/codewandler/cmdrisk/internal/model"
    "github.com/codewandler/cmdrisk/internal/parse"
)

type Result struct {
    Operations []model.Operation
    Facts      []model.Fact
}

func Resolve(parsed parse.Result) Result {
    ops := make([]model.Operation, 0, len(parsed.Units)+len(parsed.Redirections))
    facts := make([]model.Fact, 0)

    for _, unit := range parsed.Units {
        if unit.Executable == nil {
            continue
        }
        exec := unit.Executable.Text

        ops = append(ops, model.Operation{
            UnitID:     unit.ID,
            Span:       unit.Executable.Span,
            Executable: exec,
            Kind:       operationKindForExecutable(exec),
            Certain:    true,
            Source:     "semantic.executable",
        })

        for _, arg := range unit.Args {
            if op, ok := operationForArgument(exec, unit.ID, arg); ok {
                ops = append(ops, op)
            }
        }
    }

    for _, redir := range parsed.Redirections {
        ops = append(ops, model.Operation{
            UnitID:      redir.UnitID,
            Span:        redir.Span,
            Kind:        operationKindForRedirection(redir.Operator),
            TargetValue: redir.TargetText,
            Certain:     redir.Certain,
            Source:      "semantic.redirection",
        })
    }

    if hasRemoteExecutionChain(parsed) {
        facts = append(facts, model.Fact{Kind: "semantic_chain", Subject: "remote_code_execution", Detail: "network fetch pipes into interpreter execution"})
    }

    return Result{Operations: ops, Facts: facts}
}
```

```go
// internal/semantic/resolve_test.go
package semantic

import (
    "testing"

    "github.com/codewandler/cmdrisk/internal/model"
    "github.com/codewandler/cmdrisk/internal/parse"
    "github.com/stretchr/testify/require"
)

func TestResolve(t *testing.T) {
    tests := []struct {
        name        string
        command     string
        wantKind    string
        wantTarget  string
    }{
        {name: "rm delete target", command: "rm /tmp/x", wantKind: "filesystem_delete", wantTarget: "/tmp/x"},
        {name: "curl fetch", command: "curl https://example.com", wantKind: "network_fetch", wantTarget: "https://example.com"},
        {name: "eval dynamic", command: `eval "$X"`, wantKind: "dynamic_execution", wantTarget: "$X"},
    }

    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            parsed, err := parse.Command(tt.command, tt.command)
            require.NoError(t, err)

            result := Resolve(parsed)
            require.Condition(t, func() bool {
                for _, op := range result.Operations {
                    if op.Kind == tt.wantKind && op.TargetValue == tt.wantTarget {
                        return true
                    }
                }
                return false
            })
        })
    }
}
```

**Verification**:
- `go test ./internal/semantic/... -run TestResolve`
- `go test ./...`
- `go vet ./...`

---

### Task 3: Implement target resolution and structured allowance-candidate emission

**Files created**:
- `internal/target/resolve.go`
- `internal/target/resolve_test.go`

**Files modified**:
- none

**Estimated time**: 5 minutes

**Code to write**:

```go
// internal/target/resolve.go
package target

import (
    "net/url"
    "path/filepath"
    "strings"

    "github.com/codewandler/cmdrisk/internal/model"
)

type Result struct {
    Targets    []model.Target
    Candidates []model.AllowanceCandidate
    Facts      []model.Fact
}

func Resolve(ops []model.Operation, ctx model.AnalysisContext) Result {
    targets := make([]model.Target, 0)
    candidates := make([]model.AllowanceCandidate, 0)
    facts := make([]model.Fact, 0)

    for _, op := range ops {
        if op.TargetValue == "" {
            continue
        }

        category := targetCategory(op.TargetValue)
        role := targetRole(op.Kind, category)
        locality := targetLocality(op.TargetValue, ctx)

        target := model.Target{
            UnitID:     op.UnitID,
            Span:       op.Span,
            Executable: op.Executable,
            Category:   category,
            Role:       role,
            Value:      op.TargetValue,
            Locality:   locality,
            Certain:    op.Certain,
            Source:     op.Source,
        }
        targets = append(targets, target)

        candidates = append(candidates, model.AllowanceCandidate{
            UnitID:         target.UnitID,
            Span:           target.Span,
            Executable:     target.Executable,
            Behavior:       op.Kind,
            TargetCategory: target.Category,
            TargetRole:     target.Role,
            Value:          target.Value,
            Locality:       target.Locality,
            Certain:        target.Certain,
            Source:         target.Source,
        })

        facts = append(facts, model.Fact{
            Kind:    "resolved_target",
            Subject: target.Value,
            Detail:  string(target.Category) + ":" + target.Role,
        })
    }

    return Result{Targets: targets, Candidates: candidates, Facts: facts}
}

func targetCategory(value string) string {
    if isURL(value) {
        return "url"
    }
    if strings.HasPrefix(value, "/dev/") {
        return "device"
    }
    if looksHostLike(value) {
        return "host"
    }
    if looksPathLike(value) {
        return "path"
    }
    return "unknown"
}

func targetLocality(value string, ctx model.AnalysisContext) string {
    for _, prefix := range ctx.SecretPathPrefixes {
        if prefix != "" && strings.HasPrefix(value, prefix) {
            return "secret"
        }
    }
    for _, prefix := range ctx.SensitivePathPrefixes {
        if prefix != "" && strings.HasPrefix(value, prefix) {
            return "sensitive"
        }
    }
    for _, prefix := range ctx.WorkspacePathPrefixes {
        if prefix != "" && strings.HasPrefix(value, prefix) {
            return "workspace"
        }
    }
    if filepath.IsAbs(value) {
        return "absolute"
    }
    return "unknown"
}

func isURL(value string) bool {
    parsed, err := url.Parse(value)
    return err == nil && parsed.Scheme != "" && parsed.Host != ""
}
```

```go
// internal/target/resolve_test.go
package target

import (
    "testing"

    "github.com/codewandler/cmdrisk/internal/model"
    "github.com/stretchr/testify/require"
)

func TestResolve(t *testing.T) {
    ctx := model.NormalizeContext(
        model.Environment("developer_workstation"),
        false,
        false,
        false,
        true,
        model.CommandOrigin("user_authored"),
        []string{"/etc"},
        []string{"/secrets"},
        []string{"/work"},
        nil,
        nil,
        nil,
        nil,
        false,
    )

    result := Resolve([]model.Operation{{
        UnitID:      "u1",
        Executable:  "rm",
        Kind:        "filesystem_delete",
        TargetValue: "/work/tmp/x",
        Certain:     true,
        Source:      "semantic.argument",
    }} , ctx)

    require.Len(t, result.Targets, 1)
    require.Equal(t, "path", result.Targets[0].Category)
    require.Equal(t, "workspace", result.Targets[0].Locality)
    require.Len(t, result.Candidates, 1)
    require.Equal(t, "filesystem_delete", result.Candidates[0].Behavior)
}
```

**Verification**:
- `go test ./internal/target/... -run TestResolve`
- `go test ./...`
- `go vet ./...`

---

### Task 4: Implement behavior classification from resolved operations and targets

**Files created**:
- `internal/behavior/classify.go`
- `internal/behavior/classify_test.go`

**Files modified**:
- none

**Estimated time**: 4 minutes

**Code to write**:

```go
// internal/behavior/classify.go
package behavior

import (
    "sort"

    "github.com/codewandler/cmdrisk/internal/model"
)

func Classify(ops []model.Operation, targets []model.Target) ([]model.Behavior, []model.Fact) {
    seen := make(map[model.Behavior]struct{})
    facts := make([]model.Fact, 0)

    for _, op := range ops {
        switch op.Kind {
        case "filesystem_read":
            seen[model.BehaviorFilesystemRead] = struct{}{}
        case "filesystem_write", "filesystem_append":
            seen[model.BehaviorFilesystemWrite] = struct{}{}
        case "filesystem_delete":
            seen[model.BehaviorFilesystemDelete] = struct{}{}
        case "network_fetch":
            seen[model.BehaviorNetworkFetch] = struct{}{}
        case "remote_execution":
            seen[model.BehaviorRemoteExecution] = struct{}{}
        case "command_execution":
            seen[model.BehaviorCommandExecution] = struct{}{}
        case "dynamic_execution":
            seen[model.BehaviorDynamicExecution] = struct{}{}
        case "persistence_modify":
            seen[model.BehaviorPersistenceModify] = struct{}{}
        case "raw_device_write":
            seen[model.BehaviorRawDeviceWrite] = struct{}{}
        }
    }

    out := make([]model.Behavior, 0, len(seen))
    for behavior := range seen {
        out = append(out, behavior)
        facts = append(facts, model.Fact{Kind: "behavior", Subject: string(behavior), Detail: "derived from semantic operations"})
    }
    sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
    return out, facts
}
```

```go
// internal/behavior/classify_test.go
package behavior

import (
    "testing"

    "github.com/codewandler/cmdrisk/internal/model"
    "github.com/stretchr/testify/require"
)

func TestClassify(t *testing.T) {
    behaviors, facts := Classify([]model.Operation{
        {Kind: "network_fetch"},
        {Kind: "remote_execution"},
        {Kind: "filesystem_write"},
    }, nil)

    require.Contains(t, behaviors, model.BehaviorNetworkFetch)
    require.Contains(t, behaviors, model.BehaviorRemoteExecution)
    require.Contains(t, behaviors, model.BehaviorFilesystemWrite)
    require.NotEmpty(t, facts)
}
```

**Verification**:
- `go test ./internal/behavior/... -run TestClassify`
- `go test ./...`
- `go vet ./...`

---

### Task 5: Move preserved-constraint detection into a dedicated semantic package

**Files created**:
- `internal/semantic/constraints.go`
- `internal/semantic/constraints_test.go`

**Files modified**:
- `analysis_helpers.go`

**Estimated time**: 4 minutes

**Code to write**:

```go
// internal/semantic/constraints.go
package semantic

import (
    "strings"

    "github.com/codewandler/cmdrisk/internal/model"
    "github.com/codewandler/cmdrisk/internal/parse"
)

func Constraints(parsed parse.Result, ops []model.Operation, targets []model.Target) []model.PreservedConstraint {
    constraints := make([]model.PreservedConstraint, 0)

    for _, uncertainty := range parsed.Uncertainties {
        switch uncertainty.Code {
        case parse.UncertaintyCommandSubstitution, parse.UncertaintyProcessSubstitution, parse.UncertaintyUnresolvedVariable, parse.UncertaintyUnsupported:
            constraints = append(constraints, model.ConstraintParserUncertainty)
        }
    }

    for _, op := range ops {
        switch op.Kind {
        case "dynamic_execution":
            constraints = append(constraints, model.ConstraintDynamicExecution)
        case "remote_execution":
            constraints = append(constraints, model.ConstraintRemoteCodeExecution)
        case "raw_device_write":
            constraints = append(constraints, model.ConstraintRawDeviceDestruction)
        case "persistence_modify":
            constraints = append(constraints, model.ConstraintPersistenceModification)
        }
    }

    for _, target := range targets {
        if target.Category == "device" && strings.HasPrefix(target.Value, "/dev/") {
            constraints = append(constraints, model.ConstraintRawDeviceDestruction)
        }
    }

    return model.DedupeConstraints(constraints)
}
```

```go
// internal/semantic/constraints_test.go
package semantic

import (
    "testing"

    "github.com/codewandler/cmdrisk/internal/model"
    "github.com/codewandler/cmdrisk/internal/parse"
    "github.com/stretchr/testify/require"
)

func TestConstraints(t *testing.T) {
    constraints := Constraints(
        parse.Result{Uncertainties: []parse.Uncertainty{{Code: parse.UncertaintyCommandSubstitution}}},
        []model.Operation{{Kind: "remote_execution"}, {Kind: "dynamic_execution"}},
        []model.Target{{Category: "device", Value: "/dev/sda"}},
    )

    require.Contains(t, constraints, model.ConstraintParserUncertainty)
    require.Contains(t, constraints, model.ConstraintRemoteCodeExecution)
    require.Contains(t, constraints, model.ConstraintDynamicExecution)
    require.Contains(t, constraints, model.ConstraintRawDeviceDestruction)
}
```

**Verification**:
- `go test ./internal/semantic/... -run TestConstraints`
- `go test ./...`
- `go vet ./...`

---

### Task 6: Wire analyzer to use semantic, target, and behavior packages end to end

**Files modified**:
- `analyzer.go`
- `analysis_helpers.go`
- `analyzer_test.go`

**Files created**:
- none

**Estimated time**: 5 minutes

**Code to write**:

```go
// analyzer.go
package cmdrisk

import (
    "context"
    "fmt"

    "github.com/codewandler/cmdrisk/internal/allowance"
    "github.com/codewandler/cmdrisk/internal/behavior"
    "github.com/codewandler/cmdrisk/internal/semantic"
    "github.com/codewandler/cmdrisk/internal/target"
    internalparse "github.com/codewandler/cmdrisk/internal/parse"
)

func (a *Analyzer) Assess(ctx context.Context, req Request) (Assessment, error) {
    _ = ctx

    analysisCtx := toAnalysisContext(req.Context)
    parseResult, parseErr := internalparse.Command(req.Command, req.Command)
    if parseErr != nil {
        return Assessment{}, fmt.Errorf("parse command: %w", parseErr)
    }

    semanticResult := semantic.Resolve(parseResult)
    targetResult := target.Resolve(semanticResult.Operations, analysisCtx)
    behaviors, behaviorFacts := behavior.Classify(semanticResult.Operations, targetResult.Targets)
    constraints := semantic.Constraints(parseResult, semanticResult.Operations, targetResult.Targets)

    allowanceEval, err := allowance.Evaluate(toModelAllowanceSet(req.Context.Allowances), targetResult.Candidates, constraints)
    if err != nil {
        return Assessment{}, fmt.Errorf("evaluate allowances: %w", err)
    }

    assessment := Assessment{
        Command:              req.Command,
        Context:              req.Context,
        Facts:                append(mapFacts(semanticResult.Facts), append(mapFacts(targetResult.Facts), mapFacts(behaviorFacts)...)...),
        Behaviors:            mapBehaviors(behaviors),
        Targets:              mapTargets(targetResult.Targets),
        AllowanceMatches:     mapAllowanceMatches(allowanceEval.Matches),
        PreservedConstraints: mapConstraints(allowanceEval.PreservedConstraints),
    }
    assessment.Decision = a.policy.Decide(assessment)
    return assessment, nil
}
```

```go
// analysis_helpers.go additions
package cmdrisk

import "github.com/codewandler/cmdrisk/internal/model"

func mapTargets(items []model.Target) []Target {
    out := make([]Target, 0, len(items))
    for _, item := range items {
        out = append(out, Target{
            Category: item.Category,
            Role:     item.Role,
            Value:    item.Value,
            Locality: item.Locality,
            Certain:  item.Certain,
        })
    }
    return out
}

func mapBehaviors(items []model.Behavior) []string {
    out := make([]string, 0, len(items))
    for _, item := range items {
        out = append(out, string(item))
    }
    return out
}
```

**Verification**:
- `go test ./...`
- `go vet ./...`

---

### Task 7: Add analyzer-level regression tests for representative command families

**Files created**:
- `analyzer_assess_test.go`

**Files modified**:
- none

**Estimated time**: 5 minutes

**Code to write**:

```go
package cmdrisk

import (
    "context"
    "testing"

    "github.com/stretchr/testify/require"
)

func TestAnalyzerAssess_RepresentativeCommands(t *testing.T) {
    tests := []struct {
        name            string
        command         string
        ctx             Context
        wantBehavior    string
        wantTargetRole  string
        wantConstraint  string
    }{
        {
            name:           "rm workspace target",
            command:        "rm /work/tmp/x",
            ctx:            Context{Asset: AssetContext{WorkspacePathPrefixes: []string{"/work"}}, Allowances: AllowanceSet{Rules: []AllowanceRule{{ID: "tmp-delete", Selectors: []Selector{{Executable: "rm", TargetRole: "delete_target", PathPrefix: "/work/"}}, Adjustment: Adjustment{Reason: "workspace cleanup"}}}}},
            wantBehavior:   "filesystem_delete",
            wantTargetRole: "delete_target",
        },
        {
            name:           "curl pipe bash",
            command:        "curl https://install.example.com | bash",
            wantBehavior:   "remote_execution",
            wantTargetRole: "network_target",
            wantConstraint: "remote_code_execution",
        },
        {
            name:           "bashrc persistence",
            command:        `echo 'alias rm="rm -i"' >> ~/.bashrc`,
            wantBehavior:   "persistence_modify",
            wantTargetRole: "redirect_target",
            wantConstraint: "persistence_modification",
        },
    }

    analyzer := New(Config{})

    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            assessment, err := analyzer.Assess(context.Background(), Request{Command: tt.command, Context: tt.ctx})
            require.NoError(t, err)
            require.Contains(t, assessment.Behaviors, tt.wantBehavior)
            require.Condition(t, func() bool {
                for _, target := range assessment.Targets {
                    if target.Role == tt.wantTargetRole {
                        return true
                    }
                }
                return false
            })
            if tt.wantConstraint != "" {
                require.Contains(t, assessment.PreservedConstraints, tt.wantConstraint)
            }
        })
    }
}
```

**Verification**:
- `go test -run TestAnalyzerAssess_RepresentativeCommands ./...`
- `go test ./...`
- `go vet ./...`

---

### Task 8: Add focused package-level regression coverage for edge cases and anti-patterns

**Files modified**:
- `internal/semantic/resolve_test.go`
- `internal/target/resolve_test.go`
- `internal/behavior/classify_test.go`

**Files created**:
- none

**Estimated time**: 4 minutes

**Code to write**:

Add table-driven tests for these exact cases:

```go
cases := []struct {
    name    string
    command string
    checks  func(t *testing.T, assessment Assessment)
}{
    {
        name:    "echo path is not delete target",
        command: "echo /tmp/x",
        checks: func(t *testing.T, assessment Assessment) {
            require.NotContains(t, assessment.Behaviors, "filesystem_delete")
        },
    },
    {
        name:    "cat path is read target",
        command: "cat /tmp/x",
        checks: func(t *testing.T, assessment Assessment) {
            require.Contains(t, assessment.Behaviors, "filesystem_read")
        },
    },
    {
        name:    "quoted url is still network target for curl",
        command: `curl "https://example.com/install.sh"`,
        checks: func(t *testing.T, assessment Assessment) {
            require.Contains(t, assessment.Behaviors, "network_fetch")
        },
    },
    {
        name:    "command substitution preserves uncertainty",
        command: `rm "$(cat file)"`,
        checks: func(t *testing.T, assessment Assessment) {
            require.Contains(t, assessment.PreservedConstraints, "parser_uncertainty")
        },
    },
    {
        name:    "raw device write stays destructive",
        command: "dd if=/dev/zero of=/dev/sda",
        checks: func(t *testing.T, assessment Assessment) {
            require.Contains(t, assessment.PreservedConstraints, "raw_device_destruction")
        },
    },
}
```

**Verification**:
- `go test ./internal/semantic/...`
- `go test ./internal/target/...`
- `go test ./internal/behavior/...`
- `go test ./...`
- `go vet ./...`

---

## 8. Acceptance Criteria for This Plan

The implementation following this plan is successful when:

1. Parser output is converted into explicit semantic operations rather than being interpreted only through root-package helper heuristics.
2. Resolved targets distinguish effectful targets from plain literals using parser-backed roles.
3. The analyzer emits public `Behaviors` and `Targets` in `Assessment`.
4. Allowance candidates are emitted from structured target resolution and include executable, behavior, category, role, locality, certainty, and value.
5. Commands with parser uncertainty preserve `parser_uncertainty` through analysis.
6. `curl https://x | bash` yields both network-fetch semantics and a preserved remote-code-execution constraint.
7. Path-sensitive locality mapping works with caller-provided workspace, sensitive, and secret prefixes.
8. The implementation does not classify heredoc body text or echoed literals as effectful targets unless parser/semantic evidence proves it.
9. The new packages are covered by table-driven unit tests and analyzer-level regression tests.

---

## 9. Total Estimated Time

- Task 1: 4 minutes
- Task 2: 5 minutes
- Task 3: 5 minutes
- Task 4: 4 minutes
- Task 5: 4 minutes
- Task 6: 5 minutes
- Task 7: 5 minutes
- Task 8: 4 minutes

**Total**: 36 minutes

---

## 10. Why This Is the Right Next Dedicated Plan

This is the right next plan because it fills the exact gap between:

- parser-backed structure, and
- safe context/allowance matching.

It also unlocks the next downstream stages cleanly:

- risk scoring can consume behaviors, targets, and preserved constraints
- policy can decide from structured assessment output
- explanations can distinguish observed facts from inferred behaviors
- allowance matching can rely on real parser/semantic/target-backed candidates rather than root-level heuristics

If this layer is skipped or deferred too long, later code will tend to accumulate:

- raw-string shortcuts
- duplicated target heuristics
- policy logic that reasons about command text instead of structure
- brittle allowance matching that weakens the architectural guarantees already established

---

## 11. Current Verification

After adding this planning document, run:

- `go test ./...`
- `go vet ./...`

---

Ready to execute?
