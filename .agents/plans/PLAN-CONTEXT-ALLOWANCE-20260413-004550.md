# Context and Allowance Model Plan for `cmdrisk`

**Created**: 2026-04-13 00:45:50
**References**:
- `docs/PLAN.md`
- `docs/architecture.md`
- `.agents/plans/PLAN-20260412-234553.md`
- `.agents/plans/PLAN-PARSER-20260412-235923.md`

---

## 1. Purpose of This Dedicated Plan

This document refines the **context and allowance model** into its own implementation plan.

The parser gives `cmdrisk` trustworthy structural facts.
The next high-leverage step is to define how callers provide context and narrowly-scoped allowances **without weakening the structural truth established by parsing**.

This plan is the direct follow-up to the parser plan because the parser already established the key prerequisites:

- exact unit IDs
- exact spans
- token roles
- target candidates
- ambiguity markers
- execution relationships

Those parser-backed facts are what make robust permissions possible.
Without them, any allowlist or trust override would collapse back into brittle string matching.

---

## 2. Design Position

### Core rule

`cmdrisk` must separate:

1. **observed facts** — produced by normalization, parsing, semantics, and target resolution
2. **caller context** — environment, trust, authorization, and asset metadata
3. **allowance rules** — scoped adjustments that refine how later stages interpret or decide on already-observed facts

Allowances must **never create facts that were not observed**.
They may only match parser/semantic/target-backed evidence and then:

- lower severity in narrowly justified cases
- raise severity in suspicious cases
- refine policy recommendations
- document why an override applied

### Non-negotiable invariants

The context/allowance model must never permit these failure modes:

- treating unknown structure as safe
- erasing parser uncertainty
- converting remote code execution into benign behavior merely because a source is allowlisted
- converting destructive system-wide operations into safe behavior merely because a path prefix partially matches
- applying permissions to raw strings rather than structural roles

### Design consequence

The allowance system must match against **selectors over structured evidence**, not against raw command substrings.

Examples of valid selectors:

- role = `redirect_target` and path prefix = `/tmp/`
- target category = `url` and domain = `github.com`
- behavior = `filesystem_delete` and target locality = `workspace`
- unit executable = `rm` and target role = `delete_target`
- trust source = `user_authored`

Examples of invalid shortcuts:

- command contains `rm /tmp`
- string contains `curl https://trusted.example`
- command starts with `sudo`

---

## 3. Scope of This Plan

This plan covers:

- public context types exposed to embedders
- public allowance-rule types exposed to embedders
- internal normalized representation of those inputs
- validation rules for safe allowance configuration
- matching allowances against parser/semantic/target-backed candidates
- separating **assessment adjustments** from **policy-only hints**
- preserving invariant constraints even when allowances match
- emitting structured evidence explaining matched allowances

This plan does **not** cover:

- shell parsing itself
- semantic resolution itself
- target extraction itself
- full risk scoring implementation
- final policy thresholds
- a user-facing DSL or external config file grammar
- live filesystem or network lookups

The output of this plan should be an implementation path for a safe, inspectable, Go-native API.

---

## 4. Responsibilities of the Context and Allowance Model

The context/allowance layer must answer these questions objectively:

1. What environment and trust information is the caller allowed to supply?
2. Which caller inputs affect analysis versus policy only?
3. How does an allow rule identify the exact fact it applies to?
4. What evidence is recorded when a rule matches?
5. Which conditions can never be weakened by allow rules?
6. How are ambiguous or partial matches surfaced instead of silently accepted?

### 4.1 Public context must model at least these dimensions

- execution environment
- privilege level
- automation mode
- sandbox/disposable status
- asset sensitivity hints
- trust/source hints
- authorization/workflow hints

### 4.2 Public allowances must express at least these ideas

- permitted target categories
- permitted path prefixes or exact paths
- permitted hostnames or URL domains
- permitted behaviors within specific scopes
- trusted source markers
- policy-only allowances for known workflows
- explicit severity adjustments with reason strings

### 4.3 The model must preserve these boundaries

#### Assessment-affecting inputs
These may influence later scoring inputs because they change interpretation of the environment or trust model:

- `IsPrivileged`
- `Environment`
- `Sandboxed`
- `Disposable`
- trusted source metadata
- approved target scopes
- sensitivity overrides

#### Policy-only inputs
These must not rewrite the observed analysis facts. They may only influence final decision mapping:

- approval already granted
- standard maintenance window
- workflow identifier
- operator identity or team
- organization policy mode

#### Forbidden weakening
These must remain preserved even when allowances match:

- parser uncertainty
- unresolved variable / command substitution ambiguity
- explicit remote execution chains
- explicit destructive device/disk targets
- explicit persistence targets
- explicit network-to-interpreter execution chains

---

## 5. Proposed Package and Type Direction

The implementation should keep public API types in the root package and matching/evaluation internals private.

```text
cmdrisk/
  types.go                        // public Request, Context, AllowanceSet types
  decision.go                     // public decision / policy interfaces
  analyzer.go                     // later pipeline wiring

  internal/model/
    allowance.go                  // normalized internal context + allowance types
    candidates.go                 // parser/semantic/target-backed selector candidates

  internal/allowance/
    validate.go                   // config validation and invariant checks
    compile.go                    // normalize public rules into internal matchers
    match.go                      // selector matching against candidates
    evaluate.go                   // produce adjustments + preserved constraints
    evidence.go                   // matched-rule evidence rendering
```

### Why a dedicated `internal/allowance` package?

Because the allowance model is neither purely policy nor purely target resolution.
It is a bridge layer that:

- consumes parser/semantic/target facts
- consumes caller context
- emits matched allowances, constraints, and adjustments
- must remain explainable and testable on its own

---

## 6. Recommended Internal Model

### 6.1 Public API sketch

```go
package cmdrisk

type Context struct {
    Environment   Environment
    User          string
    IsPrivileged  bool
    Sandboxed     bool
    Disposable    bool
    Interactive   bool
    Asset         AssetContext
    Trust         TrustContext
    Authorization AuthorizationContext
    Allowances    AllowanceSet
}

type AssetContext struct {
    SensitivePathPrefixes []string
    SecretPathPrefixes    []string
    WorkspacePathPrefixes []string
}

type TrustContext struct {
    CommandOrigin      CommandOrigin
    TrustedSourceHosts []string
    TrustedURLDomains  []string
}

type AuthorizationContext struct {
    ApprovedWorkflows []string
    ApprovedTargets   []string
    HasExplicitApproval bool
}

type AllowanceSet struct {
    Rules []AllowanceRule
}

type AllowanceRule struct {
    ID          string
    Description string
    Selectors   []Selector
    Adjustment  Adjustment
    PolicyOnly  bool
}
```

### 6.2 Public selector sketch

```go
type Selector struct {
    TargetCategory string
    TargetRole     string
    Behavior       string
    Executable     string
    PathPrefix     string
    ExactPath      string
    Host           string
    Domain         string
    Locality       string
    RequiresCertainty bool
}

type Adjustment struct {
    SeverityDelta int
    TrustBoost    int
    Reason        string
}
```

### 6.3 Internal candidate model sketch

```go
package model

type AllowanceCandidate struct {
    UnitID         string
    Span           parse.Span
    Executable     string
    Behavior       string
    TargetCategory string
    TargetRole     string
    Value          string
    Locality       string
    Certain        bool
    Source         string
}

type AllowanceMatch struct {
    RuleID      string
    Candidate   AllowanceCandidate
    PolicyOnly  bool
    Adjustment  AllowanceAdjustment
    Evidence    []Fact
}

type PreservedConstraint string

const (
    ConstraintParserUncertainty       PreservedConstraint = "parser_uncertainty"
    ConstraintDynamicExecution        PreservedConstraint = "dynamic_execution"
    ConstraintRemoteCodeExecution     PreservedConstraint = "remote_code_execution"
    ConstraintRawDeviceDestruction    PreservedConstraint = "raw_device_destruction"
    ConstraintPersistenceModification PreservedConstraint = "persistence_modification"
)
```

---

## 7. Matching Rules the Implementation Must Enforce

### 7.1 Structural matching only

A rule may match only if it can be resolved against a structured candidate derived from parser/semantic/target output.

### 7.2 Certainty-sensitive matching

If a selector requires certainty, it must not match candidates marked uncertain.

### 7.3 Narrowest wins, but all matches are recorded

If multiple rules match the same candidate:

- record all matches for audit
- prefer the most specific rule for adjustment application
- preserve any stronger constraint emitted elsewhere

### 7.4 Policy-only rules never mutate assessment facts

They may affect final action mapping later, but they do not rewrite behaviors, targets, or uncertainties.

### 7.5 Invariant constraints dominate reductions

If a command contains a preserved constraint such as remote-code-execution or parser uncertainty, an allowance may annotate it but not erase it.

---

## 8. Detailed Ordered Tasks

### Task 1: Add the public context and allowance API types

**Files modified**:
- `types.go`

**Files created**:
- none

**Estimated time**: 4 minutes

**Code to write**:

```go
package cmdrisk

type Environment string

const (
    EnvironmentDeveloperWorkstation Environment = "developer_workstation"
    EnvironmentCI                   Environment = "ci"
    EnvironmentServer               Environment = "server"
    EnvironmentProduction           Environment = "production"
)

type CommandOrigin string

const (
    CommandOriginUserAuthored     CommandOrigin = "user_authored"
    CommandOriginCopiedFromWeb    CommandOrigin = "copied_from_web"
    CommandOriginMachineGenerated CommandOrigin = "machine_generated"
)

type Context struct {
    Environment   Environment
    User          string
    IsPrivileged  bool
    Sandboxed     bool
    Disposable    bool
    Interactive   bool
    Asset         AssetContext
    Trust         TrustContext
    Authorization AuthorizationContext
    Allowances    AllowanceSet
}

type AssetContext struct {
    SensitivePathPrefixes []string
    SecretPathPrefixes    []string
    WorkspacePathPrefixes []string
}

type TrustContext struct {
    CommandOrigin      CommandOrigin
    TrustedSourceHosts []string
    TrustedURLDomains  []string
}

type AuthorizationContext struct {
    ApprovedWorkflows  []string
    ApprovedTargets    []string
    HasExplicitApproval bool
}

type AllowanceSet struct {
    Rules []AllowanceRule
}

type AllowanceRule struct {
    ID          string
    Description string
    Selectors   []Selector
    Adjustment  Adjustment
    PolicyOnly  bool
}

type Selector struct {
    TargetCategory   string
    TargetRole       string
    Behavior         string
    Executable       string
    PathPrefix       string
    ExactPath        string
    Host             string
    Domain           string
    Locality         string
    RequiresCertainty bool
}

type Adjustment struct {
    SeverityDelta int
    TrustBoost    int
    Reason        string
}
```

**Verification**:
- `go test ./...`
- `go vet ./...`

---

### Task 2: Add normalized internal allowance and context types

**Files created**:
- `internal/model/allowance.go`

**Files modified**:
- none

**Estimated time**: 4 minutes

**Code to write**:

```go
package model

import (
    "github.com/codewandler/cmdrisk"
    "github.com/codewandler/cmdrisk/internal/parse"
)

type AnalysisContext struct {
    Environment   cmdrisk.Environment
    IsPrivileged  bool
    Sandboxed     bool
    Disposable    bool
    Interactive   bool
    CommandOrigin cmdrisk.CommandOrigin
    SensitivePathPrefixes []string
    SecretPathPrefixes    []string
    WorkspacePathPrefixes []string
    TrustedSourceHosts    []string
    TrustedURLDomains     []string
    ApprovedWorkflows     []string
    ApprovedTargets       []string
    HasExplicitApproval   bool
}

type AllowanceCandidate struct {
    UnitID         string
    Span           parse.Span
    Executable     string
    Behavior       string
    TargetCategory string
    TargetRole     string
    Value          string
    Locality       string
    Certain        bool
    Source         string
}

type AllowanceAdjustment struct {
    SeverityDelta int
    TrustBoost    int
    Reason        string
}

type AllowanceMatch struct {
    RuleID     string
    PolicyOnly bool
    Candidate  AllowanceCandidate
    Adjustment AllowanceAdjustment
    Specificity int
}

type PreservedConstraint string
```

**Verification**:
- `go test ./internal/model/...`
- `go test ./...`
- `go vet ./...`

---

### Task 3: Add validation for allowance safety and configuration errors

**Files created**:
- `internal/allowance/validate.go`
- `internal/allowance/validate_test.go`

**Files modified**:
- none

**Estimated time**: 5 minutes

**Code to write**:

```go
package allowance

import (
    "fmt"

    "github.com/codewandler/cmdrisk"
)

func Validate(set cmdrisk.AllowanceSet) error {
    seen := make(map[string]struct{}, len(set.Rules))
    for _, rule := range set.Rules {
        if rule.ID == "" {
            return fmt.Errorf("allowance rule id must not be empty")
        }
        if _, ok := seen[rule.ID]; ok {
            return fmt.Errorf("duplicate allowance rule id %q", rule.ID)
        }
        seen[rule.ID] = struct{}{}
        if len(rule.Selectors) == 0 {
            return fmt.Errorf("allowance rule %q must have at least one selector", rule.ID)
        }
        if rule.Adjustment.Reason == "" {
            return fmt.Errorf("allowance rule %q must include an adjustment reason", rule.ID)
        }
    }
    return nil
}
```

```go
func TestValidate(t *testing.T) {
    tests := []struct {
        name string
        set  cmdrisk.AllowanceSet
        want string
    }{
        {
            name: "duplicate id",
            set: cmdrisk.AllowanceSet{Rules: []cmdrisk.AllowanceRule{{ID: "dup", Selectors: []cmdrisk.Selector{{Executable: "rm"}}, Adjustment: cmdrisk.Adjustment{Reason: "x"}}, {ID: "dup", Selectors: []cmdrisk.Selector{{Executable: "cp"}}, Adjustment: cmdrisk.Adjustment{Reason: "y"}}}},
            want: "duplicate allowance rule id",
        },
    }

    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            err := Validate(tt.set)
            require.ErrorContains(t, err, tt.want)
        })
    }
}
```

**Verification**:
- `go test ./internal/allowance/... -run TestValidate`
- `go test ./...`
- `go vet ./...`

---

### Task 4: Compile public rules into internal matchers with explicit specificity

**Files created**:
- `internal/allowance/compile.go`
- `internal/allowance/compile_test.go`

**Files modified**:
- `internal/allowance/validate.go`

**Estimated time**: 4 minutes

**Code to write**:

```go
package allowance

import (
    "github.com/codewandler/cmdrisk"
    "github.com/codewandler/cmdrisk/internal/model"
)

type compiledRule struct {
    id         string
    policyOnly bool
    selectors  []cmdrisk.Selector
    adjustment model.AllowanceAdjustment
}

func compile(set cmdrisk.AllowanceSet) ([]compiledRule, error) {
    if err := Validate(set); err != nil {
        return nil, err
    }

    compiled := make([]compiledRule, 0, len(set.Rules))
    for _, rule := range set.Rules {
        compiled = append(compiled, compiledRule{
            id:         rule.ID,
            policyOnly: rule.PolicyOnly,
            selectors:  rule.Selectors,
            adjustment: model.AllowanceAdjustment(rule.Adjustment),
        })
    }
    return compiled, nil
}

func selectorSpecificity(sel cmdrisk.Selector) int {
    score := 0
    if sel.ExactPath != "" {
        score += 5
    }
    if sel.PathPrefix != "" {
        score += 3
    }
    if sel.Executable != "" {
        score += 2
    }
    if sel.TargetRole != "" || sel.TargetCategory != "" || sel.Behavior != "" {
        score++
    }
    return score
}
```

**Verification**:
- `go test ./internal/allowance/... -run 'TestCompile|TestSelectorSpecificity'`
- `go test ./...`
- `go vet ./...`

---

### Task 5: Build the selector matcher against parser/semantic/target-backed candidates

**Files created**:
- `internal/allowance/match.go`
- `internal/allowance/match_test.go`

**Files modified**:
- none

**Estimated time**: 5 minutes

**Code to write**:

```go
package allowance

import (
    "strings"

    "github.com/codewandler/cmdrisk"
    "github.com/codewandler/cmdrisk/internal/model"
)

func matchSelector(sel cmdrisk.Selector, candidate model.AllowanceCandidate) bool {
    if sel.RequiresCertainty && !candidate.Certain {
        return false
    }
    if sel.Executable != "" && sel.Executable != candidate.Executable {
        return false
    }
    if sel.Behavior != "" && sel.Behavior != candidate.Behavior {
        return false
    }
    if sel.TargetCategory != "" && sel.TargetCategory != candidate.TargetCategory {
        return false
    }
    if sel.TargetRole != "" && sel.TargetRole != candidate.TargetRole {
        return false
    }
    if sel.Locality != "" && sel.Locality != candidate.Locality {
        return false
    }
    if sel.ExactPath != "" && sel.ExactPath != candidate.Value {
        return false
    }
    if sel.PathPrefix != "" && !strings.HasPrefix(candidate.Value, sel.PathPrefix) {
        return false
    }
    if sel.Host != "" && sel.Host != candidate.Value {
        return false
    }
    if sel.Domain != "" && !strings.HasSuffix(candidate.Value, sel.Domain) {
        return false
    }
    return true
}
```

```go
func TestMatchSelector(t *testing.T) {
    tests := []struct {
        name      string
        selector  cmdrisk.Selector
        candidate model.AllowanceCandidate
        want      bool
    }{
        {
            name: "matches delete under tmp path prefix",
            selector: cmdrisk.Selector{
                Executable:     "rm",
                TargetRole:     "delete_target",
                PathPrefix:     "/tmp/",
                RequiresCertainty: true,
            },
            candidate: model.AllowanceCandidate{
                Executable: "rm",
                TargetRole: "delete_target",
                Value:      "/tmp/x",
                Certain:    true,
            },
            want: true,
        },
        {
            name: "rejects uncertain candidate when certainty required",
            selector: cmdrisk.Selector{PathPrefix: "/tmp/", RequiresCertainty: true},
            candidate: model.AllowanceCandidate{Value: "/tmp/$X", Certain: false},
            want: false,
        },
    }

    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            require.Equal(t, tt.want, matchSelector(tt.selector, tt.candidate))
        })
    }
}
```

**Verification**:
- `go test ./internal/allowance/... -run TestMatchSelector`
- `go test ./...`
- `go vet ./...`

---

### Task 6: Evaluate matches and preserve invariant constraints

**Files created**:
- `internal/allowance/evaluate.go`
- `internal/allowance/evaluate_test.go`

**Files modified**:
- `internal/model/allowance.go`

**Estimated time**: 5 minutes

**Code to write**:

```go
package allowance

import (
    "sort"

    "github.com/codewandler/cmdrisk"
    "github.com/codewandler/cmdrisk/internal/model"
)

type Evaluation struct {
    Matches              []model.AllowanceMatch
    PreservedConstraints []model.PreservedConstraint
}

func Evaluate(set cmdrisk.AllowanceSet, candidates []model.AllowanceCandidate, constraints []model.PreservedConstraint) (Evaluation, error) {
    rules, err := compile(set)
    if err != nil {
        return Evaluation{}, err
    }

    matches := make([]model.AllowanceMatch, 0)
    for _, rule := range rules {
        for _, candidate := range candidates {
            for _, selector := range rule.selectors {
                if !matchSelector(selector, candidate) {
                    continue
                }
                matches = append(matches, model.AllowanceMatch{
                    RuleID:      rule.id,
                    PolicyOnly:  rule.policyOnly,
                    Candidate:   candidate,
                    Adjustment:  rule.adjustment,
                    Specificity: selectorSpecificity(selector),
                })
            }
        }
    }

    sort.SliceStable(matches, func(i, j int) bool {
        return matches[i].Specificity > matches[j].Specificity
    })

    return Evaluation{
        Matches:              matches,
        PreservedConstraints: append([]model.PreservedConstraint(nil), constraints...),
    }, nil
}
```

```go
func TestEvaluate_PreservesConstraints(t *testing.T) {
    eval, err := Evaluate(
        cmdrisk.AllowanceSet{Rules: []cmdrisk.AllowanceRule{{
            ID: "trusted-install-script",
            Selectors: []cmdrisk.Selector{{Domain: "example.com"}},
            Adjustment: cmdrisk.Adjustment{SeverityDelta: -1, Reason: "trusted source"},
        }}},
        []model.AllowanceCandidate{{TargetCategory: "url", Value: "install.example.com", Certain: true}},
        []model.PreservedConstraint{model.ConstraintRemoteCodeExecution},
    )
    require.NoError(t, err)
    require.NotEmpty(t, eval.Matches)
    require.Contains(t, eval.PreservedConstraints, model.ConstraintRemoteCodeExecution)
}
```

**Verification**:
- `go test ./internal/allowance/... -run TestEvaluate_PreservesConstraints`
- `go test ./...`
- `go vet ./...`

---

### Task 7: Emit structured evidence for matched allowances

**Files created**:
- `internal/allowance/evidence.go`
- `internal/allowance/evidence_test.go`

**Files modified**:
- `internal/model/allowance.go`

**Estimated time**: 4 minutes

**Code to write**:

```go
package allowance

import "github.com/codewandler/cmdrisk/internal/model"

func EvidenceForMatch(match model.AllowanceMatch) []model.Fact {
    return []model.Fact{
        {
            Kind:   "allowance_match",
            Subject: match.Candidate.Value,
            Detail:  "allowance rule matched parser-backed candidate",
        },
        {
            Kind:   "allowance_rule",
            Subject: match.RuleID,
            Detail:  match.Adjustment.Reason,
        },
    }
}
```

```go
func TestEvidenceForMatch(t *testing.T) {
    facts := EvidenceForMatch(model.AllowanceMatch{
        RuleID: "workspace-read",
        Candidate: model.AllowanceCandidate{Value: "/work/project/file.txt"},
        Adjustment: model.AllowanceAdjustment{Reason: "workspace reads approved"},
    })
    require.Len(t, facts, 2)
    require.Equal(t, "allowance_match", facts[0].Kind)
    require.Equal(t, "workspace-read", facts[1].Subject)
}
```

**Verification**:
- `go test ./internal/allowance/... -run TestEvidenceForMatch`
- `go test ./...`
- `go vet ./...`

---

### Task 8: Add analyzer/assessment hooks for allowance evidence and policy hints

**Files modified**:
- `types.go`
- `analyzer.go`
- `decision.go`

**Files created**:
- none

**Estimated time**: 4 minutes

**Code to write**:

```go
package cmdrisk

type Assessment struct {
    Command              string
    Context              Context
    AllowanceMatches     []AllowanceMatch
    PreservedConstraints []string
    Decision             Decision
}

type AllowanceMatch struct {
    RuleID      string
    Subject     string
    Reason      string
    PolicyOnly  bool
    Specificity int
}
```

```go
// inside analyzer pipeline, after target/behavior candidate extraction:
allowanceEval, err := allowance.Evaluate(req.Context.Allowances, candidates, constraints)
if err != nil {
    return Assessment{}, fmt.Errorf("evaluate allowances: %w", err)
}

assessment.AllowanceMatches = mapAllowanceMatches(allowanceEval.Matches)
assessment.PreservedConstraints = mapConstraints(allowanceEval.PreservedConstraints)
```

**Verification**:
- `go test ./...`
- `go vet ./...`

---

### Task 9: Add end-to-end allowance regression cases

**Files created**:
- `internal/allowance/testdata/allowances.json`
- `internal/allowance/integration_test.go`

**Files modified**:
- none

**Estimated time**: 5 minutes

**Code to write**:

```go
func TestAllowanceEvaluation_Integration(t *testing.T) {
    tests := []struct {
        name        string
        command     string
        ctx         cmdrisk.Context
        candidates  []model.AllowanceCandidate
        constraints []model.PreservedConstraint
        wantMatch   string
        wantConstraint model.PreservedConstraint
    }{
        {
            name:    "rm in workspace tmp allowed with exact role",
            command: "rm /tmp/build-artifact",
            ctx: cmdrisk.Context{Allowances: cmdrisk.AllowanceSet{Rules: []cmdrisk.AllowanceRule{{
                ID: "tmp-delete",
                Selectors: []cmdrisk.Selector{{Executable: "rm", TargetRole: "delete_target", PathPrefix: "/tmp/", RequiresCertainty: true}},
                Adjustment: cmdrisk.Adjustment{SeverityDelta: -1, Reason: "temporary workspace cleanup"},
            }}}},
            candidates: []model.AllowanceCandidate{{Executable: "rm", TargetRole: "delete_target", Value: "/tmp/build-artifact", Certain: true}},
            wantMatch: "tmp-delete",
        },
        {
            name:    "trusted domain does not erase remote code execution",
            command: "curl https://install.example.com | bash",
            ctx: cmdrisk.Context{Allowances: cmdrisk.AllowanceSet{Rules: []cmdrisk.AllowanceRule{{
                ID: "trusted-domain",
                Selectors: []cmdrisk.Selector{{Domain: "example.com"}},
                Adjustment: cmdrisk.Adjustment{SeverityDelta: -1, Reason: "trusted domain"},
            }}}},
            candidates: []model.AllowanceCandidate{{TargetCategory: "url", Value: "install.example.com", Certain: true}},
            constraints: []model.PreservedConstraint{model.ConstraintRemoteCodeExecution},
            wantMatch: "trusted-domain",
            wantConstraint: model.ConstraintRemoteCodeExecution,
        },
    }

    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            eval, err := allowance.Evaluate(tt.ctx.Allowances, tt.candidates, tt.constraints)
            require.NoError(t, err)
            require.Condition(t, func() bool {
                for _, match := range eval.Matches {
                    if match.RuleID == tt.wantMatch {
                        return true
                    }
                }
                return false
            })
            if tt.wantConstraint != "" {
                require.Contains(t, eval.PreservedConstraints, tt.wantConstraint)
            }
        })
    }
}
```

**Verification**:
- `go test ./internal/allowance/...`
- `go test ./...`
- `go vet ./...`

---

## 9. Acceptance Criteria for This Plan

The implementation following this plan is successful when:

1. Callers can provide execution, trust, asset, and authorization context through a Go API.
2. Callers can express scoped allowance rules without using raw command string matching.
3. Allowance matching requires parser/semantic/target-backed candidates.
4. Uncertain candidates do not match certainty-required selectors.
5. Rule matches are preserved as structured evidence with rule ID, subject, and reason.
6. Preserved constraints survive all allowance matches.
7. Policy-only rules are represented distinctly from assessment-affecting rules.
8. The design is fully testable with table-driven tests and integration cases.

---

## 10. Total Estimated Time

- Task 1: 4 minutes
- Task 2: 4 minutes
- Task 3: 5 minutes
- Task 4: 4 minutes
- Task 5: 5 minutes
- Task 6: 5 minutes
- Task 7: 4 minutes
- Task 8: 4 minutes
- Task 9: 5 minutes

**Total**: 40 minutes

---

## 11. Why This Is the Right Next Dedicated Plan After Parser

The parser plan explicitly identified this as the next focused design problem.
That recommendation is correct because:

- parser output is now rich enough to support role-aware allowances
- permission brittleness was the main concern driving deeper refinement
- semantics, target resolution, behavior, risk, and policy will all benefit from having stable caller context and override boundaries defined early
- if this layer is not defined now, later stages will likely grow ad hoc exceptions and raw-string shortcuts

This plan keeps the system honest:

- structure first
- context second
- policy last

That preserves explainability and avoids false confidence.

---

## 12. Current Verification

After adding this planning document, run:

- `go test ./...`
- `go vet ./...`

---

Ready to execute?
