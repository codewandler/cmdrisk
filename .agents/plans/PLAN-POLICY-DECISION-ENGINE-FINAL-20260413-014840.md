# Final Refined Policy Decision Engine Plan for `cmdrisk`

**Created**: 2026-04-13 01:48:40
**References**:
- `docs/PLAN.md`
- `docs/architecture.md`
- `.agents/plans/PLAN-SEMANTIC-TARGET-20260413-012457.md`
- Current implementation: `analyzer.go`, `decision.go`, `decision_test.go`, `types.go`, `facts.go`
- Current internal analysis model: `internal/model/analysis.go`, `internal/model/allowance.go`
- Current semantic pipeline: `internal/semantic/resolve.go`, `internal/target/resolve.go`, `internal/behavior/classify.go`

> Note: no `.agents/plans/DESIGN-*.md` exists in this repository, so this final refined plan is anchored in the design docs under `docs/`, the current codebase, and the current failing test baseline.

---

## 1. Final Refinements Applied

This version incorporates the remaining fixes identified during plan review.

### 1.1 Corrections from the prior refined draft

1. **Policy-only allowances must preserve rule identity**
   - The previous draft used `HasPolicyOnlyMatch bool`.
   - That was too lossy because it cannot reproduce stable reason strings like:
     - `policy_only_allowance:maintenance-cleanup`
   - This plan now carries **policy-only rule IDs**, not just a boolean.

2. **Existing tests with changed expectations must be updated explicitly**
   - The policy engine changes current outcomes for some existing tests.
   - This plan now includes explicit task steps to update current expectations, not only add new tests.

3. **`internal/policy` should depend on a minimal policy signal model, not `model.Target`**
   - The previous draft still pulled `model.Target` into policy input.
   - This plan defines **policy-local target signals** with only the fields policy needs.

4. **Internal policy result actions must be typed**
   - The previous draft used raw strings for internal actions.
   - This plan uses a typed internal action enum/alias to avoid silent typos.

5. **Allowance behavior in v1 is now explicit**
   - Ordinary allowance matches do **not** downgrade policy decisions in v1.
   - Only `PolicyOnly` allowances create a warning-oriented policy signal.
   - Risk-relevant preserved constraints always retain precedence.

---

## 2. Confirmed Root Cause

The real gap remains:

- `decision.go` is still a minimal stub.
- It only handles:
  - any preserved constraint -> `require_approval`
  - any `PolicyOnly` allowance -> `warn`
  - otherwise -> `allow`
- It ignores most structured assessment signals already present on `Assessment`.
- It does not support the full documented action ladder from `docs/PLAN.md`.
- It does not produce stable rationale text.
- It does not establish an explicit precedence model.

So the work remains a real policy-engine implementation, not a minor tweak.

---

## 3. Design Constraints for the Final Plan

### 3.1 No import cycle

`cmdrisk` may import `internal/policy`.
`internal/policy` must **not** import `cmdrisk`.

### 3.2 Assessment remains the public boundary

Per `docs/PLAN.md` section 14:
- analysis produces an assessment
- policy consumes an assessment-derived input

So conversion from `Assessment` into policy-ready input belongs in the public package.

### 3.3 Policy v1 is signal-based, not score-based

Use only signals currently available and reasonably stable:
- behaviors
- targets/locality
- preserved constraints
- execution context
- policy-only allowance rule IDs

### 3.4 Internal policy input must be narrow

The policy package should not receive parse spans, executable internals, or analysis-only structures it does not need.

### 3.5 Stable reasons are required

Reason identifiers should remain machine-readable and audit-friendly, such as:
- `constraint:remote_code_execution`
- `constraint:parser_uncertainty`
- `behavior:filesystem_delete`
- `behavior:persistence_modify`
- `context:is_privileged`
- `target_locality:sensitive`
- `target_locality:secret`
- `policy_only_allowance:maintenance-cleanup`

### 3.6 Ordinary allowances do not lower policy in v1

For the first policy engine version:
- ordinary allowance matches remain useful for audit/explanation
- ordinary allowance matches do **not** lower a decision tier
- `PolicyOnly` allowance matches can trigger `warn`
- preserved constraints and risk signals keep full precedence

This keeps the first engine deterministic and conservative.

---

## 4. Current Baseline Gate

Current repository verification result:

```bash
go test ./...
```

Observed failures:

- `github.com/codewandler/cmdrisk`
  - `TestAnalyzerAssess_PreservesParserUncertaintyFromParseResult`
  - `TestAnalyzerAssess_RepresentativeCommands/bashrc_persistence`
- `github.com/codewandler/cmdrisk/internal/semantic`
  - `TestResolve/eval_dynamic`

### Policy-specific consequence

This plan is still valid, but execution must be honest:
- do not claim repository-wide green unless these failures are resolved
- update policy tests explicitly where the policy behavior is intentionally changing
- distinguish pre-existing semantic failures from policy-engine work

---

## 5. Final Policy Package Shape

### 5.1 Public package responsibilities (`cmdrisk`)

Public package owns:
- `Action`
- `Decision`
- `Decider`
- `DefaultPolicy()`
- `toPolicyInput(Assessment)`
- `mapPolicyResult(...)`
- small helpers for shaping public assessment data into policy input

### 5.2 Internal package responsibilities (`internal/policy`)

Internal package owns:
- typed internal action enum/alias
- `Input`
- `TargetSignal`
- `Result`
- precedence flow
- rule helpers
- internal unit tests

### 5.3 Final dependency direction

```text
cmdrisk.Assessment
    -> toPolicyInput(...)
    -> internal/policy.Evaluate(...)
    -> mapPolicyResult(...)
    -> cmdrisk.Decision
```

---

## 6. Final Internal Contract

The internal contract should look like this.

```go
// internal/policy/evaluate.go
package policy

import "github.com/codewandler/cmdrisk/internal/model"

type Action string

const (
	ActionAllow               Action = "allow"
	ActionAllowWithNote       Action = "allow_with_note"
	ActionWarn                Action = "warn"
	ActionRequireConfirmation Action = "require_confirmation"
	ActionRequireApproval     Action = "require_approval"
	ActionSandboxOnly         Action = "sandbox_only"
	ActionBlock               Action = "block"
)

type TargetSignal struct {
	Category string
	Role     string
	Locality string
	Certain  bool
}

type Input struct {
	Context              model.AnalysisContext
	Behaviors            []string
	Targets              []TargetSignal
	PreservedConstraints []string
	PolicyOnlyRuleIDs    []string
}

type Result struct {
	Action    Action
	Reasons   []string
	Rationale string
}
```

This gives the policy layer exactly what it needs and nothing more.

---

## 7. Final Task Breakdown

### Task 0: Record the baseline gate before implementation starts

**Files modified**: planning doc only
**Files created**: none
**Estimated time**: 2 minutes

**Intent**:
Make the red baseline explicit so policy work does not accidentally misreport repository health.

**Code to write**:

```md
## Baseline Gate

Current `go test ./...` is failing in semantic/analyzer tests not fully caused by the policy engine.
Implementation completion must report:
- targeted policy test status
- full repository test status
- whether remaining failures are pre-existing or intentionally changed expectations
```

**Verification**:

```bash
go test ./...
```

---

### Task 1: Lock the public policy contract with failing tests first

**Files modified**: `decision.go`, `decision_test.go`
**Files created**: none
**Estimated time**: 4 minutes

**Intent**:
Add only the missing public policy actions and decision explanation fields.

**Code to write**:

```go
// decision.go
type Action string

const (
	ActionAllow               Action = "allow"
	ActionAllowWithNote       Action = "allow_with_note"
	ActionWarn                Action = "warn"
	ActionRequireConfirmation Action = "require_confirmation"
	ActionRequireApproval     Action = "require_approval"
	ActionSandboxOnly         Action = "sandbox_only"
	ActionBlock               Action = "block"
)

type Decision struct {
	Action    Action   `json:"action"`
	Reasons   []string `json:"reasons,omitempty"`
	Rationale string   `json:"rationale,omitempty"`
}
```

```go
// decision_test.go
func TestDefaultPolicy_ActionSet(t *testing.T) {
	tests := []struct {
		name       string
		assessment Assessment
		wantAction Action
	}{
		{
			name:       "read only command allows",
			assessment: Assessment{Behaviors: []string{"filesystem_read"}},
			wantAction: ActionAllow,
		},
		{
			name: "workspace write allows with note",
			assessment: Assessment{
				Behaviors: []string{"filesystem_write"},
				Targets:   []Target{{Category: "path", Role: "write_target", Value: "/work/out.txt", Locality: "workspace", Certain: true}},
			},
			wantAction: ActionAllowWithNote,
		},
		{
			name:       "delete requires confirmation",
			assessment: Assessment{Behaviors: []string{"filesystem_delete"}},
			wantAction: ActionRequireConfirmation,
		},
		{
			name:       "remote code execution blocks",
			assessment: Assessment{PreservedConstraints: []string{"remote_code_execution"}},
			wantAction: ActionBlock,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			decision := DefaultPolicy().Decide(tt.assessment)
			require.Equal(t, tt.wantAction, decision.Action)
		})
	}
}

func TestDefaultPolicy_RationaleAndReasons(t *testing.T) {
	decision := DefaultPolicy().Decide(Assessment{PreservedConstraints: []string{"remote_code_execution"}})
	require.NotEmpty(t, decision.Reasons)
	require.NotEmpty(t, decision.Rationale)
}
```

**Verification**:

```bash
go test ./... -run 'TestDefaultPolicy_'
```

---

### Task 2: Introduce a cycle-safe internal policy package using typed actions and narrow target signals

**Files modified**: `decision.go`
**Files created**: `internal/policy/evaluate.go`, `internal/policy/evaluate_test.go`
**Estimated time**: 5 minutes

**Intent**:
Create the internal contract without importing public `cmdrisk` types into `internal/policy`.

**Code to write**:

```go
// internal/policy/evaluate.go
package policy

import "github.com/codewandler/cmdrisk/internal/model"

type Action string

const (
	ActionAllow               Action = "allow"
	ActionAllowWithNote       Action = "allow_with_note"
	ActionWarn                Action = "warn"
	ActionRequireConfirmation Action = "require_confirmation"
	ActionRequireApproval     Action = "require_approval"
	ActionSandboxOnly         Action = "sandbox_only"
	ActionBlock               Action = "block"
)

type TargetSignal struct {
	Category string
	Role     string
	Locality string
	Certain  bool
}

type Input struct {
	Context              model.AnalysisContext
	Behaviors            []string
	Targets              []TargetSignal
	PreservedConstraints []string
	PolicyOnlyRuleIDs    []string
}

type Result struct {
	Action    Action
	Reasons   []string
	Rationale string
}
```

```go
// decision.go
import (
	internalpolicy "github.com/codewandler/cmdrisk/internal/policy"
)

func toPolicyInput(a Assessment) internalpolicy.Input {
	targets := make([]internalpolicy.TargetSignal, 0, len(a.Targets))
	for _, target := range a.Targets {
		targets = append(targets, internalpolicy.TargetSignal{
			Category: target.Category,
			Role:     target.Role,
			Locality: target.Locality,
			Certain:  target.Certain,
		})
	}
	return internalpolicy.Input{
		Context:              toAnalysisContext(a.Context),
		Behaviors:            append([]string(nil), a.Behaviors...),
		Targets:              targets,
		PreservedConstraints: append([]string(nil), a.PreservedConstraints...),
		PolicyOnlyRuleIDs:    policyOnlyRuleIDs(a.AllowanceMatches),
	}
}

func mapPolicyResult(result internalpolicy.Result) Decision {
	switch result.Action {
	case internalpolicy.ActionAllow:
		return Decision{Action: ActionAllow, Reasons: append([]string(nil), result.Reasons...), Rationale: result.Rationale}
	case internalpolicy.ActionAllowWithNote:
		return Decision{Action: ActionAllowWithNote, Reasons: append([]string(nil), result.Reasons...), Rationale: result.Rationale}
	case internalpolicy.ActionWarn:
		return Decision{Action: ActionWarn, Reasons: append([]string(nil), result.Reasons...), Rationale: result.Rationale}
	case internalpolicy.ActionRequireConfirmation:
		return Decision{Action: ActionRequireConfirmation, Reasons: append([]string(nil), result.Reasons...), Rationale: result.Rationale}
	case internalpolicy.ActionRequireApproval:
		return Decision{Action: ActionRequireApproval, Reasons: append([]string(nil), result.Reasons...), Rationale: result.Rationale}
	case internalpolicy.ActionSandboxOnly:
		return Decision{Action: ActionSandboxOnly, Reasons: append([]string(nil), result.Reasons...), Rationale: result.Rationale}
	case internalpolicy.ActionBlock:
		return Decision{Action: ActionBlock, Reasons: append([]string(nil), result.Reasons...), Rationale: result.Rationale}
	default:
		return Decision{Action: ActionAllow, Reasons: append([]string(nil), result.Reasons...), Rationale: result.Rationale}
	}
}
```

**Verification**:

```bash
go test ./... -run 'TestDefaultPolicy_|TestEvaluate_'
```

---

### Task 3: Add dedicated mapping tests for policy input shaping

**Files modified**: `decision_test.go`
**Files created**: none
**Estimated time**: 4 minutes

**Intent**:
Test the critical conversion boundary independently from the evaluator.

**Code to write**:

```go
// decision_test.go
func TestToPolicyInput(t *testing.T) {
	input := toPolicyInput(Assessment{
		Context:   Context{IsPrivileged: true},
		Behaviors: []string{"filesystem_write"},
		Targets: []Target{
			{Category: "path", Role: "write_target", Value: "/work/out.txt", Locality: "workspace", Certain: true},
			{Category: "path", Role: "read_target", Value: "/etc/passwd", Locality: "sensitive", Certain: true},
		},
		AllowanceMatches: []AllowanceMatch{
			{RuleID: "maintenance-cleanup", PolicyOnly: true},
			{RuleID: "workspace-write", PolicyOnly: false},
		},
		PreservedConstraints: []string{"parser_uncertainty"},
	})

	require.True(t, input.Context.IsPrivileged)
	require.Equal(t, []string{"filesystem_write"}, input.Behaviors)
	require.Equal(t, []string{"maintenance-cleanup"}, input.PolicyOnlyRuleIDs)
	require.Len(t, input.Targets, 2)
	require.Equal(t, "workspace", input.Targets[0].Locality)
	require.Equal(t, "sensitive", input.Targets[1].Locality)
	require.Equal(t, []string{"parser_uncertainty"}, input.PreservedConstraints)
}
```

**Verification**:

```bash
go test ./... -run 'TestToPolicyInput'
```

---

### Task 4: Implement one explicit precedence evaluator in `internal/policy`

**Files modified**: `internal/policy/evaluate.go`, `internal/policy/evaluate_test.go`
**Files created**: none
**Estimated time**: 5 minutes

**Intent**:
Put all decision precedence in one function.

**Code to write**:

```go
// internal/policy/evaluate.go
func Evaluate(in Input) Result {
	if result := evaluateBlock(in); result.Action != "" {
		return result
	}
	if result := evaluateSandboxOnly(in); result.Action != "" {
		return result
	}
	if result := evaluateRequireApproval(in); result.Action != "" {
		return result
	}
	if result := evaluateRequireConfirmation(in); result.Action != "" {
		return result
	}
	if result := evaluateWarn(in); result.Action != "" {
		return result
	}
	if result := evaluateAllowWithNote(in); result.Action != "" {
		return result
	}
	return Result{Action: ActionAllow}
}
```

```go
// internal/policy/evaluate_test.go
func TestEvaluate_Precedence(t *testing.T) {
	tests := []struct {
		name string
		in   Input
		want Action
	}{
		{
			name: "block beats confirmation",
			in: Input{
				Behaviors:            []string{"filesystem_delete"},
				PreservedConstraints: []string{"remote_code_execution"},
			},
			want: ActionBlock,
		},
		{
			name: "sandbox beats warn",
			in: Input{
				Behaviors:            []string{"network_fetch"},
				PreservedConstraints: []string{"parser_uncertainty"},
			},
			want: ActionSandboxOnly,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			got := Evaluate(tt.in)
			require.Equal(t, tt.want, got.Action)
		})
	}
}
```

**Verification**:

```bash
go test ./... -run 'TestEvaluate_Precedence'
```

---

### Task 5: Implement low-risk tiers and preserve policy-only rule IDs in reasons

**Files modified**: `internal/policy/evaluate.go`, `internal/policy/evaluate_test.go`, `decision_test.go`
**Files created**: none
**Estimated time**: 5 minutes

**Intent**:
Implement `allow_with_note` and `warn` using stable, lossless policy signals.

**Code to write**:

```go
// internal/policy/evaluate.go
func evaluateAllowWithNote(in Input) Result {
	if hasBehavior(in.Behaviors, "filesystem_write") && allTargetsWorkspaceOnly(in.Targets) && !hasBehavior(in.Behaviors, "network_fetch") {
		return Result{
			Action:    ActionAllowWithNote,
			Reasons:   []string{"behavior:filesystem_write", "target_locality:workspace"},
			Rationale: "allowed with note because the command writes only to workspace-scoped targets",
		}
	}
	return Result{}
}

func evaluateWarn(in Input) Result {
	if len(in.PolicyOnlyRuleIDs) > 0 {
		return Result{
			Action:    ActionWarn,
			Reasons:   []string{"policy_only_allowance:" + in.PolicyOnlyRuleIDs[0]},
			Rationale: "warn because the matching allowance is informational only",
		}
	}
	if hasBehavior(in.Behaviors, "network_fetch") {
		return Result{
			Action:    ActionWarn,
			Reasons:   []string{"behavior:network_fetch"},
			Rationale: "warn because the command fetches remote content without directly executing it",
		}
	}
	return Result{}
}
```

```go
// internal/policy/evaluate_test.go
func TestEvaluate_LowRiskTiers(t *testing.T) {
	tests := []struct {
		name string
		in   Input
		want Action
	}{
		{
			name: "workspace write allows with note",
			in: Input{
				Behaviors: []string{"filesystem_write"},
				Targets:   []TargetSignal{{Category: "path", Role: "write_target", Locality: "workspace", Certain: true}},
			},
			want: ActionAllowWithNote,
		},
		{
			name: "policy only allowance warns with rule id",
			in: Input{PolicyOnlyRuleIDs: []string{"maintenance-cleanup"}},
			want: ActionWarn,
		},
		{
			name: "network fetch warns",
			in:   Input{Behaviors: []string{"network_fetch"}},
			want: ActionWarn,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			got := Evaluate(tt.in)
			require.Equal(t, tt.want, got.Action)
			require.NotEmpty(t, got.Rationale)
		})
	}
}
```

**Verification**:

```bash
go test ./... -run 'TestEvaluate_LowRiskTiers|TestDefaultPolicy_ActionSet|TestToPolicyInput'
```

---

### Task 6: Implement operational intervention tiers

**Files modified**: `internal/policy/evaluate.go`, `internal/policy/evaluate_test.go`
**Files created**: none
**Estimated time**: 5 minutes

**Intent**:
Implement `require_confirmation` and `require_approval` using the stable signal set.

**Code to write**:

```go
// internal/policy/evaluate.go
func evaluateRequireConfirmation(in Input) Result {
	if hasBehavior(in.Behaviors, "filesystem_delete") {
		return Result{
			Action:    ActionRequireConfirmation,
			Reasons:   []string{"behavior:filesystem_delete"},
			Rationale: "confirmation required because the command deletes filesystem targets",
		}
	}
	return Result{}
}

func evaluateRequireApproval(in Input) Result {
	if in.Context.IsPrivileged {
		return Result{
			Action:    ActionRequireApproval,
			Reasons:   []string{"context:is_privileged"},
			Rationale: "approval required because execution occurs with elevated privileges",
		}
	}
	if hasBehavior(in.Behaviors, "persistence_modify") {
		return Result{
			Action:    ActionRequireApproval,
			Reasons:   []string{"behavior:persistence_modify"},
			Rationale: "approval required because the command modifies persistence-related targets",
		}
	}
	if hasTargetLocality(in.Targets, "sensitive") {
		return Result{
			Action:    ActionRequireApproval,
			Reasons:   []string{"target_locality:sensitive"},
			Rationale: "approval required because the command touches sensitive targets",
		}
	}
	if hasTargetLocality(in.Targets, "secret") {
		return Result{
			Action:    ActionRequireApproval,
			Reasons:   []string{"target_locality:secret"},
			Rationale: "approval required because the command touches secret targets",
		}
	}
	return Result{}
}
```

```go
// internal/policy/evaluate_test.go
func TestEvaluate_InterventionTiers(t *testing.T) {
	tests := []struct {
		name string
		in   Input
		want Action
	}{
		{
			name: "delete requires confirmation",
			in:   Input{Behaviors: []string{"filesystem_delete"}},
			want: ActionRequireConfirmation,
		},
		{
			name: "privileged execution requires approval",
			in:   Input{Context: model.AnalysisContext{IsPrivileged: true}},
			want: ActionRequireApproval,
		},
		{
			name: "persistence change requires approval",
			in:   Input{Behaviors: []string{"persistence_modify"}},
			want: ActionRequireApproval,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			got := Evaluate(tt.in)
			require.Equal(t, tt.want, got.Action)
		})
	}
}
```

**Verification**:

```bash
go test ./... -run 'TestEvaluate_InterventionTiers'
```

---

### Task 7: Implement containment and deny tiers

**Files modified**: `internal/policy/evaluate.go`, `internal/policy/evaluate_test.go`, `decision_test.go`
**Files created**: none
**Estimated time**: 5 minutes

**Intent**:
Implement `sandbox_only` and `block` for the highest-severity patterns.

**Code to write**:

```go
// internal/policy/evaluate.go
func evaluateSandboxOnly(in Input) Result {
	if hasConstraint(in.PreservedConstraints, "dynamic_execution") || hasConstraint(in.PreservedConstraints, "parser_uncertainty") {
		return Result{
			Action:    ActionSandboxOnly,
			Reasons:   []string{"constraint:dynamic_execution_or_uncertainty"},
			Rationale: "sandbox required because execution is dynamic or structurally uncertain",
		}
	}
	return Result{}
}

func evaluateBlock(in Input) Result {
	if hasConstraint(in.PreservedConstraints, "remote_code_execution") {
		return Result{
			Action:    ActionBlock,
			Reasons:   []string{"constraint:remote_code_execution"},
			Rationale: "blocked because the command executes remote content directly",
		}
	}
	if hasConstraint(in.PreservedConstraints, "raw_device_destruction") || hasBehavior(in.Behaviors, "raw_device_write") {
		return Result{
			Action:    ActionBlock,
			Reasons:   []string{"constraint:raw_device_destruction"},
			Rationale: "blocked because the command targets a raw device destructively",
		}
	}
	return Result{}
}
```

```go
// internal/policy/evaluate_test.go
func TestEvaluate_HighRiskTiers(t *testing.T) {
	tests := []struct {
		name string
		in   Input
		want Action
	}{
		{
			name: "dynamic execution becomes sandbox only",
			in:   Input{PreservedConstraints: []string{"dynamic_execution"}},
			want: ActionSandboxOnly,
		},
		{
			name: "parser uncertainty becomes sandbox only",
			in:   Input{PreservedConstraints: []string{"parser_uncertainty"}},
			want: ActionSandboxOnly,
		},
		{
			name: "remote code execution blocks",
			in:   Input{PreservedConstraints: []string{"remote_code_execution"}},
			want: ActionBlock,
		},
		{
			name: "raw device write blocks",
			in:   Input{Behaviors: []string{"raw_device_write"}},
			want: ActionBlock,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			got := Evaluate(tt.in)
			require.Equal(t, tt.want, got.Action)
		})
	}
}
```

**Verification**:

```bash
go test ./... -run 'TestEvaluate_HighRiskTiers|TestDefaultPolicy_RationaleAndReasons'
```

---

### Task 8: Explicitly update existing tests whose policy expectations change

**Files modified**: `decision_test.go`, `analyzer_assess_test.go`
**Files created**: none
**Estimated time**: 4 minutes

**Intent**:
Prevent accidental confusion between intentional policy changes and regressions.

**Code to write**:

```go
// decision_test.go
func TestDefaultPolicy_RequireApprovalWhenConstraintsPresent(t *testing.T) {
	decision := DefaultPolicy().Decide(Assessment{PreservedConstraints: []string{"remote_code_execution"}})
	require.Equal(t, ActionBlock, decision.Action)
	require.Equal(t, []string{"constraint:remote_code_execution"}, decision.Reasons)
}
```

```go
// analyzer_assess_test.go
func TestAnalyzerAssess_PreservesRemoteCodeExecutionConstraintWithTrustedDomainMatch(t *testing.T) {
	// ... same setup ...
	require.Contains(t, assessment.PreservedConstraints, "remote_code_execution")
	require.Equal(t, ActionBlock, assessment.Decision.Action)
}

func TestAnalyzerAssess_PreservesParserUncertaintyFromParseResult(t *testing.T) {
	// ... same setup ...
	require.Contains(t, assessment.PreservedConstraints, "parser_uncertainty")
	require.Equal(t, ActionSandboxOnly, assessment.Decision.Action)
}
```

**Verification**:

```bash
go test ./... -run 'TestDefaultPolicy_|TestAnalyzerAssess_PreservesRemoteCodeExecutionConstraintWithTrustedDomainMatch|TestAnalyzerAssess_PreservesParserUncertaintyFromParseResult'
```

---

### Task 9: Add analyzer-level end-to-end policy regressions for stable scenarios

**Files modified**: `analyzer_assess_test.go`
**Files created**: none
**Estimated time**: 5 minutes

**Intent**:
Verify parser -> semantic -> target -> behavior -> policy end-to-end for scenarios whose inputs are already stable enough.

**Code to write**:

```go
// analyzer_assess_test.go
func TestAnalyzerAssess_DefaultPolicyRepresentativeActions(t *testing.T) {
	tests := []struct {
		name    string
		request Request
		want    Action
	}{
		{
			name:    "workspace write allows with note",
			request: Request{Command: "echo hello > /work/out.txt", Context: Context{Asset: AssetContext{WorkspacePathPrefixes: []string{"/work/"}}}},
			want:    ActionAllowWithNote,
		},
		{
			name:    "workspace delete requires confirmation",
			request: Request{Command: "rm /work/out.txt", Context: Context{Asset: AssetContext{WorkspacePathPrefixes: []string{"/work/"}}}},
			want:    ActionRequireConfirmation,
		},
		{
			name:    "curl pipe bash blocks",
			request: Request{Command: "curl https://install.example.com | bash"},
			want:    ActionBlock,
		},
	}

	analyzer := New(Config{})
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			assessment, err := analyzer.Assess(context.Background(), tt.request)
			require.NoError(t, err)
			require.Equal(t, tt.want, assessment.Decision.Action)
			require.NotEmpty(t, assessment.Decision.Rationale)
		})
	}
}
```

**Verification**:

```bash
go test ./... -run 'TestAnalyzerAssess_DefaultPolicyRepresentativeActions'
```

---

### Task 10: Final cleanup, helpers, and honest verification

**Files modified**: `decision.go`, `decision_test.go`, `analyzer_assess_test.go`, `internal/policy/evaluate.go`, `internal/policy/evaluate_test.go`
**Files created**: none
**Estimated time**: 4 minutes

**Intent**:
Finish helper extraction, format files, and report both targeted and repo-wide status honestly.

**Code to write**:

```go
// decision.go
func (defaultPolicy) Decide(a Assessment) Decision {
	return mapPolicyResult(internalpolicy.Evaluate(toPolicyInput(a)))
}

func policyOnlyRuleIDs(matches []AllowanceMatch) []string {
	out := make([]string, 0)
	for _, match := range matches {
		if match.PolicyOnly {
			out = append(out, match.RuleID)
		}
	}
	return out
}
```

```go
// internal/policy/evaluate.go
func hasBehavior(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func hasConstraint(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func hasTargetLocality(targets []TargetSignal, locality string) bool {
	for _, target := range targets {
		if target.Locality == locality {
			return true
		}
	}
	return false
}

func allTargetsWorkspaceOnly(targets []TargetSignal) bool {
	if len(targets) == 0 {
		return false
	}
	for _, target := range targets {
		if target.Locality != "workspace" {
			return false
		}
	}
	return true
}
```

**Verification**:

```bash
gofmt -w decision.go decision_test.go analyzer_assess_test.go internal/policy/evaluate.go internal/policy/evaluate_test.go
go test ./... -run 'TestDefaultPolicy_|TestToPolicyInput|TestEvaluate_|TestAnalyzerAssess_DefaultPolicyRepresentativeActions'
go test ./...
go vet ./...
```

---

## 8. Final Precedence Order

The final precedence order remains:

1. `block`
2. `sandbox_only`
3. `require_approval`
4. `require_confirmation`
5. `warn`
6. `allow_with_note`
7. `allow`

This order is explicit and centralized inside `internal/policy.Evaluate`.

---

## 9. Acceptance Criteria

The policy decision engine is complete when:

- public `Action` includes the full first-pass policy set
- `Decision` includes both `Reasons` and `Rationale`
- `DefaultPolicy()` delegates to `internal/policy` without creating an import cycle
- `internal/policy` uses a typed internal action model
- `internal/policy.Input` carries policy-only rule IDs rather than a lossy boolean
- policy input uses a minimal target signal type, not `model.Target`
- ordinary allowance matches are explicitly non-downgrading in v1
- current tests with changed expectations are updated explicitly
- unit tests cover precedence and each supported tier
- analyzer-level representative action tests pass
- targeted policy tests pass
- full `go test ./...` and `go vet ./...` outputs are shown honestly, including any remaining non-policy failures

---

## 10. Total Estimated Time

**43 minutes**

---

## 11. Execution Order

1. Task 0
2. Task 1
3. Task 2
4. Task 3
5. Task 4
6. Task 5
7. Task 6
8. Task 7
9. Task 8
10. Task 9
11. Task 10

This final version is self-contained and safer because it:
- preserves rule identity for policy-only allowances
- explicitly updates changed test expectations
- keeps policy input intentionally narrow
- uses typed internal actions
- makes first-pass allowance behavior unambiguous

---

Ready to execute?
