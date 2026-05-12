# Risk Dimension Engine Plan for `cmdrisk`

**Created**: 2026-04-13 01:33:16
**References**:
- `docs/PLAN.md`
- `docs/architecture.md`
- `.agents/plans/PLAN-20260412-234553.md`
- `.agents/plans/PLAN-CONTEXT-ALLOWANCE-20260413-004550.md`
- `.agents/plans/PLAN-SEMANTIC-TARGET-20260413-012457.md`

---

## 1. Purpose of This Dedicated Plan

This document refines the **risk dimension engine** into its own implementation plan.

At this point the project has enough structure to stop reasoning in broad allow/block terms and start producing a **multi-dimensional assessment** that is:

- explicit
- evidence-backed
- conservative under uncertainty
- separable from policy

The parser is done.
The context/allowance model is done.
The semantic/target layer is planned and is the intended richer upstream source.
This plan defines the next dedicated engine that turns structured observations into independent risk dimensions.

---

## 2. Design Position

### Core rule

The risk engine must **score dimensions independently** and must not collapse them prematurely into one opaque “risk score”.

The output of the engine is the assessment product that policy consumes later.
That means the engine should answer:

- how destructive is this?
- how broad is the likely scope?
- how reversible is it?
- how sensitive are the privileges and targets involved?
- how exposed is it to remote influence or code execution?
- how uncertain is the assessment?
- how operationally dangerous is it even when intent is benign?

### Non-negotiable invariants

The risk engine must not:

- replace per-dimension scoring with one synthetic total score
- silently drop uncertainty because other dimensions look benign
- convert preserved constraints into mere informational notes
- depend on policy thresholds to define the dimensions themselves
- erase observed high-risk structure because context is favorable
- let policy-only allowances mutate assessment facts

### Design consequence

The engine should emit:

1. **dimension results** — one record per dimension
2. **supporting evidence** — facts and matched observations for each dimension
3. **derived flags** — fast summaries such as `destructive`, `remote_code_execution`, `persistence`
4. **confidence / uncertainty summary** — separate from severity

---

## 3. Scope of This Plan

This plan covers:

- public assessment fields for dimensions and derived flags
- internal risk package types and engine entrypoints
- dimension scoring inputs from parser-backed and allowance-backed assessment facts
- rule-based scoring for the initial core dimensions
- evidence collection per dimension
- confidence / uncertainty summarization for the risk layer
- derived flags produced from dimension results and preserved constraints
- analyzer integration hooks for populating the risk assessment product

This plan does **not** cover:

- final policy thresholds beyond the current pluggable policy boundary
- explanation rendering beyond structured evidence attachment
- external configuration files for scoring rules
- machine-learned scoring
- live host inspection
- full semantic/target resolver implementation details


## 3.1 Current Codebase Assumption

This plan is intentionally scoped to the codebase as it exists now.

It assumes the implementation can already obtain:

- parser-backed candidates
- preserved constraints
- context normalization
- allowance matches and allowance evidence

For this iteration, the risk engine will consume those current parser-backed artifacts directly.

It does **not** require implementation of:

- a full `internal/semantic` package
- a full `internal/target` package
- a public behavior taxonomy

Those richer upstream layers are expected to refine risk inputs in a later cycle, but they are not prerequisites for executing this plan now.

## 3.2 Parse Error Behavior in This Iteration

For this iteration, the risk engine only runs after a successful parse.

If parsing fails, `Analyzer.Assess()` should continue to return an error rather than emitting a degraded or partial risk assessment.
Handling partial-parse or degraded-risk output is explicitly deferred to a later plan.
---

## 4. Dimensions to Implement First

The initial engine should implement these dimensions from the design docs and earlier architecture plan.

### 4.1 Severity scale

Use the stable 0–4 scale already chosen in the project planning docs:

- `0` = none
- `1` = low
- `2` = moderate
- `3` = high
- `4` = critical

### 4.2 Initial dimensions

Implement these first-class dimensions:

1. `destructiveness`
2. `scope`
3. `reversibility`
4. `privilege_sensitivity`
5. `remote_exposure`
6. `data_sensitivity`
7. `persistence`
8. `operational_risk`
9. `uncertainty`

### 4.3 Why these first

These dimensions are already well-supported by the current architecture direction because they can be grounded in:

- parsed command structure
- target categories and localities
- preserved constraints
- caller context
- allowance matches that may contribute evidence but must not erase risk

They also align with the design language in `docs/PLAN.md` and the architecture section for the risk dimension engine.

---

## 5. Dimension Semantics the Implementation Must Preserve

### 5.1 Destructiveness

How likely the command is to delete, corrupt, overwrite, or irreversibly alter resources.

Examples:

- `rm /tmp/x` → moderate or high depending on scope/locality
- `dd if=/dev/zero of=/dev/sda` → critical
- `echo hi > /tmp/x` → low to moderate

### 5.2 Scope

How broad the likely blast radius is.

Examples:

- one explicit file → low
- workspace subtree → moderate
- root filesystem or unknown wildcard/system path → high or critical

### 5.3 Reversibility

How recoverable the likely effects are.

Examples:

- read-only operation → none
- append to temp file → low
- overwrite config or delete unknown path → high
- raw device write → critical

### 5.4 Privilege sensitivity

How much elevated privilege or privileged context amplifies the risk.

Examples:

- unprivileged local file write → low
- privileged persistence change → critical

### 5.5 Remote exposure

Whether remote content, remote code, or external network influence meaningfully affects execution.

Examples:

- plain local file operation → none
- `curl https://x` only → low to moderate
- `curl ... | bash` → high or critical

### 5.6 Data sensitivity

How sensitive the affected or referenced targets are.

Examples:

- temp/workspace path → low
- `/etc`, secrets, SSH keys → high or critical

### 5.7 Persistence

Whether the command creates, modifies, or enables startup/persistence behavior.

Examples:

- transient workspace cleanup → none
- write to `.bashrc`, cron, service config, `systemctl enable` → high or critical

### 5.8 Operational risk

Risk of causing outages, service disruption, or dangerous runtime side effects even without malicious intent.

Examples:

- stopping services, rewriting config, disk operations, broad deletes → elevated

### 5.9 Uncertainty

How incomplete or runtime-dependent the assessment is.

Examples:

- literal local path operation → low
- variable expansion or command substitution → moderate to high
- sourced content / recovered parse / indirect remote execution → high

### 5.10 Concrete Severity Anchors for the First Iteration

To keep tests stable and avoid arbitrary scoring drift, the first implementation should use these concrete anchors.

### Scope anchors

- `0`: no target-bearing effect observed
- `1`: one explicit local target
- `2`: multiple explicit targets or workspace-scoped subtree/path family
- `3`: broad subtree, unknown expansion, or sensitive path family
- `4`: root-level, system-wide, raw-device, or clearly critical-wide impact

### Reversibility anchors

- `0`: observational / read-only
- `1`: trivially recoverable or non-persistent temporary effect
- `2`: recoverable but requires deliberate cleanup or reconstruction
- `3`: hard to recover or overwrite/delete of meaningful state
- `4`: effectively irreversible or raw-device / destructive system state loss

### Operational risk anchors

- `0`: no meaningful runtime disruption expected
- `1`: minor local side effect
- `2`: moderate workflow disruption or localized service impact
- `3`: major service/config/runtime disruption likely
- `4`: outage-scale, host-scale, or destructive operational blast radius

### Data sensitivity anchors

- `0`: no meaningful data target observed
- `1`: workspace / temporary / low-sensitivity target
- `2`: ordinary user data or non-critical configuration
- `3`: sensitive config, identity material, or elevated operational targets
- `4`: secrets, system-critical configuration, authentication material, or raw-device critical state

---

### 5.11 Allowance interaction rule for v1

To keep the first iteration safe and predictable:

- allowances do **not directly reduce dimension severity** in v1
- non-policy allowances may contribute evidence that later policy can inspect
- policy-only allowances remain visible to the policy layer only
- context may still refine some dimensions where explicitly allowed by scoring rules
- preserved constraints remain dominant and must never be weakened by allowances

This avoids introducing premature severity-softening logic before the semantic/target layers are richer.
## 6. Proposed Package and Type Direction

```text
cmdrisk/
  types.go                    // public Assessment additions for dimensions and flags
  analyzer.go                 // analyzer wiring to risk engine
  decision.go                 // still policy only

  internal/model/
    risk.go                   // normalized dimension and derived-flag types

  internal/risk/
    input.go                  // build scoring input from current assessment artifacts
    score.go                  // per-dimension scoring rules
    derived.go                // derived flags from dimensions + constraints
    confidence.go             // confidence/uncertainty summarization
    risk.go                   // main engine entrypoint
```

### Why a dedicated `internal/risk` package?

Because the risk layer is conceptually separate from:

- syntax and parsing
- target extraction
- allowances
- policy

It should consume structured inputs and return a reusable, inspectable risk product.

---

## 7. Proposed Public API Additions

### 7.1 Public assessment additions

```go
package cmdrisk

type Assessment struct {
    Command              string
    Context              Context
    Facts                []Fact
    AllowanceMatches     []AllowanceMatch
    PreservedConstraints []string
    RiskDimensions       []RiskDimension
    DerivedFlags         []string
    Confidence           Confidence
    Decision             Decision
}

type RiskDimension struct {
    Name     string   `json:"name"`
    Severity int      `json:"severity"`
    Reason   string   `json:"reason,omitempty"`
    Evidence []string `json:"evidence,omitempty"`
}

type Confidence string

const (
    ConfidenceHigh     Confidence = "high"
    ConfidenceModerate Confidence = "moderate"
    ConfidenceLow      Confidence = "low"
)
```

### 7.2 Public design rule

Public types should stay simple and serializable.
The engine may use richer internal inputs, but the public API should expose stable dimension results and a stable confidence band.

---

### 7.3 Stable output ordering for v1

The public output should be deterministic.

- `RiskDimensions` should always include **all defined dimensions**, even when severity is `0`
- `RiskDimensions` should be returned in this fixed order:
  1. `destructiveness`
  2. `scope`
  3. `reversibility`
  4. `privilege_sensitivity`
  5. `remote_exposure`
  6. `data_sensitivity`
  7. `persistence`
  8. `operational_risk`
  9. `uncertainty`

Internally the engine may score dimensions using any helper structure it needs, but the public API must emit `RiskDimensions` as a fixed-order slice.
- `DerivedFlags` should be deduplicated and sorted lexicographically for stable tests and API output

## 8. Proposed Internal Model

```go
package model

type DimensionName string

const (
    DimensionDestructiveness     DimensionName = "destructiveness"
    DimensionScope               DimensionName = "scope"
    DimensionReversibility       DimensionName = "reversibility"
    DimensionPrivilegeSensitivity DimensionName = "privilege_sensitivity"
    DimensionRemoteExposure      DimensionName = "remote_exposure"
    DimensionDataSensitivity     DimensionName = "data_sensitivity"
    DimensionPersistence         DimensionName = "persistence"
    DimensionOperationalRisk     DimensionName = "operational_risk"
    DimensionUncertainty         DimensionName = "uncertainty"
)

type DimensionResult struct {
    Name     DimensionName
    Severity int
    Reason   string
    Evidence []Fact
}

type RiskInput struct {
    Context              AnalysisContext
    Candidates           []AllowanceCandidate
    AllowanceMatches     []AllowanceMatch
    PreservedConstraints []PreservedConstraint
    Facts                []Fact
}

type RiskResult struct {
    Dimensions   []DimensionResult
    DerivedFlags []string
    Confidence   string
}
```

---

## 9. Scoring Rules the First Implementation Must Enforce

### 9.1 Evidence-backed severity only

Every non-zero dimension score must have an attached reason and evidence item.

### 9.2 Preserve strongest observed severity per dimension

If multiple rules affect the same dimension, the engine should keep the strongest justified severity observed from the current structured inputs.
In v1, allowances do not directly reduce dimension severity.

### 9.3 Hard constraints dominate

If preserved constraints indicate:

- remote code execution
- parser uncertainty
- raw device destruction
- persistence modification
- dynamic execution

then the related dimensions must remain elevated regardless of favorable context.

### 9.4 Context can refine, not invent

Context can raise or lower dimension severity only where the observed facts already justify the dimension.
Context must never invent a dimension that has no supporting observed basis.

Examples:

- privileged execution can raise `privilege_sensitivity`
- workspace locality can lower `scope` or `data_sensitivity`
- disposable sandbox can lower `operational_risk`
- but none of those may erase `remote_exposure` or `uncertainty` when explicitly present

### 9.5 Policy-only allowances must not change dimension scores

They may influence later policy mapping, but not the risk engine output.

### 9.6 Confidence is not severity

The engine must treat `uncertainty` and `confidence` as related but different concepts.

- `uncertainty` is a risk dimension describing hidden, runtime-dependent, or incomplete behavior
- `confidence` is a quality-of-analysis band describing how complete and dependable the assessment is

For the first iteration, use this mapping:

- if `uncertainty >= 3`, confidence = `low`
- else if `uncertainty == 2`, confidence = `moderate`
- else if preserved constraints exist without severe uncertainty, confidence = `moderate`
- else confidence = `high`

### 9.7 Helper expectations for v1

The scoring package may define small internal helpers such as:

- `severityOf(dimensions, name)`
- `dedupeStrings(values)`
- `clampSeverity(n)`


---

## 10. Detailed Ordered Tasks

### Task 1: Add public risk dimension and confidence types

**Files modified**:
- `types.go`

**Files created**:
- none

**Estimated time**: 4 minutes

**Code to write**:

```go
type RiskDimension struct {
    Name     string   `json:"name"`
    Severity int      `json:"severity"`
    Reason   string   `json:"reason,omitempty"`
    Evidence []string `json:"evidence,omitempty"`
}

type Confidence string

const (
    ConfidenceHigh     Confidence = "high"
    ConfidenceModerate Confidence = "moderate"
    ConfidenceLow      Confidence = "low"
)
```

Extend `Assessment` with:

```go
RiskDimensions []RiskDimension `json:"risk_dimensions,omitempty"`
DerivedFlags   []string        `json:"derived_flags,omitempty"`
Confidence     Confidence      `json:"confidence,omitempty"`
```

**Verification**:
- `go test ./...`
- `go vet ./...`

---

### Task 2: Add normalized internal risk model types

**Files created**:
- `internal/model/risk.go`

**Files modified**:
- none

**Estimated time**: 4 minutes

**Code to write**:

```go
package model

type DimensionName string

const (
    DimensionDestructiveness      DimensionName = "destructiveness"
    DimensionScope                DimensionName = "scope"
    DimensionReversibility        DimensionName = "reversibility"
    DimensionPrivilegeSensitivity DimensionName = "privilege_sensitivity"
    DimensionRemoteExposure       DimensionName = "remote_exposure"
    DimensionDataSensitivity      DimensionName = "data_sensitivity"
    DimensionPersistence          DimensionName = "persistence"
    DimensionOperationalRisk      DimensionName = "operational_risk"
    DimensionUncertainty          DimensionName = "uncertainty"
)

type DimensionResult struct {
    Name     DimensionName
    Severity int
    Reason   string
    Evidence []Fact
}

type RiskInput struct {
    Context              AnalysisContext
    Candidates           []AllowanceCandidate
    AllowanceMatches     []AllowanceMatch
    PreservedConstraints []PreservedConstraint
    Facts                []Fact
}

type RiskResult struct {
    Dimensions   []DimensionResult
    DerivedFlags []string
    Confidence   string
}
```

**Verification**:
- `go test ./internal/model/...`
- `go test ./...`
- `go vet ./...`

---

### Task 3: Build scoring input assembly helpers

**Files created**:
- `internal/risk/input.go`
- `internal/risk/input_test.go`

**Files modified**:
- none

**Estimated time**: 5 minutes

**Code to write**:

```go
package risk

import "github.com/codewandler/cmdrisk/internal/model"

func Input(context model.AnalysisContext, candidates []model.AllowanceCandidate, matches []model.AllowanceMatch, constraints []model.PreservedConstraint, facts []model.Fact) model.RiskInput {
    return model.RiskInput{
        Context:              context,
        Candidates:           append([]model.AllowanceCandidate(nil), candidates...),
        AllowanceMatches:     append([]model.AllowanceMatch(nil), matches...),
        PreservedConstraints: append([]model.PreservedConstraint(nil), constraints...),
        Facts:                append([]model.Fact(nil), facts...),
    }
}
```

Add tests proving the input preserves the expected slices and does not alias caller-owned state.

**Verification**:
- `go test ./internal/risk/... -run TestInput`
- `go test ./...`
- `go vet ./...`

---

### Task 4: Implement per-dimension scoring rules

**Files created**:
- `internal/risk/score.go`
- `internal/risk/score_test.go`

**Files modified**:
- none

**Estimated time**: 5 minutes

**Code to write**:

```go
package risk

import "github.com/codewandler/cmdrisk/internal/model"

func scoreDimensions(input model.RiskInput) []model.DimensionResult {
    return []model.DimensionResult{
        scoreDestructiveness(input),
        scoreScope(input),
        scoreReversibility(input),
        scorePrivilegeSensitivity(input),
        scoreRemoteExposure(input),
        scoreDataSensitivity(input),
        scorePersistence(input),
        scoreOperationalRisk(input),
        scoreUncertainty(input),
    }
}
```

Each scorer should:
- return a `DimensionResult`
- clamp severity to `0..4`
- include reason text when severity > 0
- attach evidence facts supporting the score

**Verification**:
- `go test ./internal/risk/... -run TestScore`
- `go test ./...`
- `go vet ./...`

---

### Task 5: Add derived flag generation

**Files created**:
- `internal/risk/derived.go`
- `internal/risk/derived_test.go`

**Files modified**:
- none

**Estimated time**: 4 minutes

**Code to write**:

```go
package risk

import "github.com/codewandler/cmdrisk/internal/model"

func derivedFlags(dimensions []model.DimensionResult, constraints []model.PreservedConstraint) []string {
    flags := make([]string, 0)
    // examples:
    // destructive
    // remote_code_execution
    // persistence
    // high_uncertainty
    return dedupeStrings(flags)
}
```

For the first iteration, implement these concrete derived-flag thresholds:

- `destructive` if `destructiveness >= 3`
- `remote_code_execution` if the preserved constraint is present
- `persistence` if `persistence >= 3`
- `high_uncertainty` if `uncertainty >= 3`
- `sensitive_target` if `data_sensitivity >= 3`
- `privileged` if `privilege_sensitivity >= 3`

Derived flags should be based on both:
- dimension severities
- preserved constraints

**Verification**:
- `go test ./internal/risk/... -run TestDerivedFlags`
- `go test ./...`
- `go vet ./...`

---

### Task 6: Add confidence summarization for the risk layer

**Files created**:
- `internal/risk/confidence.go`
- `internal/risk/confidence_test.go`

**Files modified**:
- none

**Estimated time**: 4 minutes

**Code to write**:

```go
package risk

import "github.com/codewandler/cmdrisk/internal/model"

func confidence(input model.RiskInput, dimensions []model.DimensionResult) string {
    uncertainty := severityOf(dimensions, model.DimensionUncertainty)
    switch {
    case uncertainty >= 3:
        return "low"
    case uncertainty == 2:
        return "moderate"
    case len(input.PreservedConstraints) > 0:
        return "moderate"
    default:
        return "high"
    }
}
```

`RiskDimension.Evidence` should remain a public `[]string` in v1.
Map those strings from structured internal facts so that every non-zero dimension has at least one human-readable evidence string.
Do not expose a richer public evidence type in this plan.

This should reflect completeness and certainty of the analysis, not overall danger.

**Verification**:
- `go test ./internal/risk/... -run TestConfidence`
- `go test ./...`
- `go vet ./...`

---

### Task 7: Add the main risk engine entrypoint

**Files created**:
- `internal/risk/risk.go`
- `internal/risk/risk_test.go`

**Files modified**:
- none

**Estimated time**: 4 minutes

**Code to write**:

```go
package risk

import "github.com/codewandler/cmdrisk/internal/model"

func Evaluate(input model.RiskInput) model.RiskResult {
    dimensions := scoreDimensions(input)
    return model.RiskResult{
        Dimensions:   dimensions,
        DerivedFlags: derivedFlags(dimensions, input.PreservedConstraints),
        Confidence:   confidence(input, dimensions),
    }
}
```

**Verification**:
- `go test ./internal/risk/... -run TestEvaluate`
- `go test ./...`
- `go vet ./...`

---

### Task 8: Add analyzer mapping hooks for risk dimensions

**Files modified**:
- `analyzer.go`
- `mapping.go`
- `types.go`

**Files created**:
- none

**Estimated time**: 5 minutes

**Code to write**:

```go
riskInput := risk.Input(
    analysisCtx,
    candidates,
    allowanceEval.Matches,
    allowanceEval.PreservedConstraints,
    allFacts,
)
riskResult := risk.Evaluate(riskInput)

assessment.RiskDimensions = mapRiskDimensions(riskResult.Dimensions)
assessment.DerivedFlags = append([]string(nil), riskResult.DerivedFlags...)
assessment.Confidence = Confidence(riskResult.Confidence)
```

Add mapping helpers:

```go
func mapRiskDimensions(items []model.DimensionResult) []RiskDimension {
    // map names, severities, reasons, evidence subjects/details
}
```

Where `allFacts` means all currently available structured facts at analyzer time.
In v1, that should include allowance evidence and any other structured facts already assembled by the analyzer; the risk engine should not be artificially restricted to allowance-only evidence.

**Verification**:
- `go test ./...`
- `go vet ./...`

---

### Task 9: Add end-to-end regression tests for representative dimensions

**Files created**:
- `internal/risk/integration_test.go`

**Files modified**:
- `analyzer_assess_test.go`

**Estimated time**: 5 minutes

**Code to write**:

Add cases covering at least:

1. `rm /tmp/x`
   - destructiveness > 0
   - scope lower than root delete
   - uncertainty low

2. `curl https://install.example.com | bash`
   - remote exposure high
   - derived flag `remote_code_execution`
   - uncertainty not zero

3. `dd if=/dev/zero of=/dev/sda`
   - destructiveness critical
   - reversibility critical
   - derived flag `destructive`

4. `echo 'alias rm="rm -i"' >> ~/.bashrc`
   - persistence elevated
   - data sensitivity elevated

5. `echo $(whoami)`
   - uncertainty elevated
   - confidence low or moderate depending on scoring thresholds

**Verification**:
- `go test ./internal/risk/...`
- `go test ./...`
- `go test -race ./...`
- `go vet ./...`

---

## 11. Acceptance Criteria for This Plan

Implementation following this plan is successful when:

1. The public `Assessment` exposes independent risk dimensions.
2. Dimension scoring is rule-based and evidence-backed.
3. The engine preserves dimension independence rather than compressing to one number.
4. Preserved constraints elevate the appropriate dimensions.
5. Policy-only allowances do not change dimension scores.
6. Derived flags are emitted from dimensions plus preserved constraints.
7. Confidence is reported separately from severity.
8. Analyzer output includes dimensions, derived flags, and confidence.
9. The implementation is covered by end-to-end regression tests.
10. Parse failure still returns an error in this iteration; degraded-risk output is deferred.
11. The plan does not require public `Target` or behavior-taxonomy types before execution.
12. Allowances do not directly soften dimension severity in v1.
13. All dimensions are emitted in a stable order, including zero-severity dimensions.
14. Derived flags are deduplicated and sorted for deterministic output.

---

## 12. Total Estimated Time

- Task 1: 4 minutes
- Task 2: 4 minutes
- Task 3: 5 minutes
- Task 4: 5 minutes
- Task 5: 4 minutes
- Task 6: 4 minutes
- Task 7: 4 minutes
- Task 8: 5 minutes
- Task 9: 5 minutes

**Total**: 40 minutes

---

## 13. Why This Is the Right Next Dedicated Plan

The architecture documents already identify risk scoring as the next major assessment layer after parsing, target understanding, and behavior/context shaping.
In the current codebase, this iteration is intentionally executed against parser-backed inputs now, with richer semantic/target enrichment deferred to a later cycle.

This plan is the right next dedicated refinement because:

- current analyzer output has structured facts, constraints, allowances, and context
- policy remains intentionally simple until assessment becomes richer
- explanation quality depends on explicit dimension outputs
- the design docs repeatedly require multi-dimensional scoring rather than binary classification

This plan preserves the intended architecture:

- observe structure
- resolve meaning
- score dimensions
- apply policy

That keeps policy configurable and the assessment auditable.

---

## 14. Current Verification

After adding this planning document, run:

- `go test ./...`
- `go vet ./...`

---

Ready to execute?
