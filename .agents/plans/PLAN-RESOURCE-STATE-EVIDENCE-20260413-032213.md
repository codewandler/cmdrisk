# Resource-State Evidence Plan for `cmdrisk`

**Created**: 2026-04-13 03:22:13
**References**:
- `docs/PLAN.md`
- `docs/architecture.md`
- `.agents/plans/PLAN-CONTEXT-ALLOWANCE-20260413-004550.md`
- `.agents/plans/PLAN-SEMANTIC-TARGET-20260413-012457.md`
- `.agents/plans/PLAN-FINAL-COMBINED-CLASSIFICATION-AND-AUDIT-20260413-024603.md`
- Current implementation: `types.go`, `conversions.go`, `facts.go`, `internal/model/allowance.go`, `internal/model/analysis.go`, `internal/model/risk.go`, `internal/analysis/build.go`, `internal/target/resolve.go`, `internal/risk/score.go`, `decision.go`, `analyzer.go`

> Note: no `.agents/plans/DESIGN-*.md` exists in this repository. This plan is grounded in the current architecture/design docs and the active context/allowance + semantic/target pipeline.

> Local working tree note: there are unrelated uncommitted changes in `analyzer.go`, `decision.go`, `cmd/cmdrisk/main_test.go`, and `internal/parse/roles.go`. This plan should stay isolated from those edits unless a later implementation step proves a direct dependency.

---

## 1. Goal

Add **optional caller-supplied resource-state evidence** so `cmdrisk` can refine risk and explanation based on structured facts about resolved targets, without breaking the current AST-first architecture and without making the analyzer inspect the live filesystem implicitly.

This should enable cases such as:

- `cat .env` + observed empty file → lower confidentiality concern than a generic read
- `cat .env` + observed secret-bearing config → higher data-sensitivity concern
- `bash ./script.sh` + observed executable binary/text metadata → richer explanation of execution source

The implementation must preserve these invariants:

1. command semantics still come from parse + semantic + target resolution
2. resource-state evidence is **supplemental context**, not a replacement for parser-backed facts
3. no implicit live filesystem reads occur inside the core analysis pipeline
4. observed state may refine scoring/explanation, but must not erase structural behaviors or preserved constraints
5. all matching remains against structured targets, not raw command substrings

---

## 2. Design Summary

Introduce a new context surface:

- public `Context.Resources`
- internal `model.AnalysisContext.ResourceObservations`
- optional per-target `Observation`

Then add one new internal enrichment stage between target resolution and behavior/risk evaluation:

1. parse command
2. semantic resolve operations
3. target resolve structured targets
4. **resource enrichment attaches matching observed state to targets**
5. behavior / allowance / risk / explanation consume enriched targets

Matching should initially be conservative and deterministic:

- exact target-value match first
- normalized quoted-path match second
- no fuzzy heuristics
- no implicit working-directory expansion in v1

---

## 3. Scope

### In scope

- public API types for caller-supplied resource observations
- internal normalized representation of those observations
- target enrichment stage that matches resolved targets to observations
- `Target` exposure of optional observation data
- `risk` engine use of observed state for `data_sensitivity` and `uncertainty`
- explanation/facts showing when observed state influenced the result
- table-driven tests across conversion, enrichment, analyzer, explanation, and risk layers

### Out of scope

- automatic filesystem probing from inside `cmdrisk`
- reading raw file contents into the analyzer
- broad wildcard/fuzzy matching for resource observations
- using observed state directly in allowance selectors in this first iteration
- path canonicalization against a caller working directory
- network fetching or endpoint probing
- changing the policy engine or public decision/disposition contract to react directly to resource observations in this first iteration

---

## 4. Acceptance Criteria

This plan is complete when:

1. callers can provide structured resource observations through the public Go API
2. those observations are carried into the internal analysis context unchanged
3. resolved targets can surface attached observations in `Assessment.Targets` and `Explanation.Evidence.Targets`
4. `scoreDataSensitivity` distinguishes at least:
   - observed empty ordinary resource
   - observed non-secret resource
   - observed secret/sensitive resource
   while preserving stronger structural sensitivity signals when they already exist
5. observation-derived reasoning appears in explanation/evidence without hiding structural behaviors
6. commands without matching observations behave exactly as they do today
7. policy/disposition does not change solely because of resource observations in this iteration unless an already-existing structural policy signal would have produced that disposition anyway
8. `go test ./...` passes
9. `go vet ./...` passes

---

## 5. Ordered Tasks

### Task 1: Add public resource-observation API types and pin the new public shape with failing tests

**Files modified**: `types.go`, `conversions_test.go`
**Files created**: none
**Estimated time**: 4 minutes

**Code to write**:

```go
// types.go
type ResourceContext struct {
	Observations []ResourceObservation `json:"observations,omitempty"`
}

type ResourceObservation struct {
	ExactPath         string `json:"exact_path,omitempty"`
	Category          string `json:"category,omitempty"`
	Exists            *bool  `json:"exists,omitempty"`
	IsEmpty           *bool  `json:"is_empty,omitempty"`
	ContentClass      string `json:"content_class,omitempty"`
	Sensitivity       string `json:"sensitivity,omitempty"`
	ContainsSecrets   *bool  `json:"contains_secrets,omitempty"`
	IsExecutable      *bool  `json:"is_executable,omitempty"`
	Source            string `json:"source,omitempty"`
	ObservedAt        string `json:"observed_at,omitempty"`
	Confidence        string `json:"confidence,omitempty"`
}

type TargetObservation struct {
	Exists          *bool  `json:"exists,omitempty"`
	IsEmpty         *bool  `json:"is_empty,omitempty"`
	ContentClass    string `json:"content_class,omitempty"`
	Sensitivity     string `json:"sensitivity,omitempty"`
	ContainsSecrets *bool  `json:"contains_secrets,omitempty"`
	IsExecutable    *bool  `json:"is_executable,omitempty"`
	Source          string `json:"source,omitempty"`
	ObservedAt      string `json:"observed_at,omitempty"`
	Confidence      string `json:"confidence,omitempty"`
}
```

Update existing structs:

```go
// types.go
type Context struct {
	// existing fields...
	Resources ResourceContext `json:"resources,omitempty"`
}

type Target struct {
	Category    string             `json:"category"`
	Role        string             `json:"role"`
	Value       string             `json:"value"`
	Locality    string             `json:"locality,omitempty"`
	Certain     bool               `json:"certain"`
	Observation *TargetObservation `json:"observation,omitempty"`
}
```

Before implementing, add/extend tests that refer to `Context.Resources`, `ResourceObservation`, and `Target.Observation` so the desired public API is pinned even if the test compile fails initially.

**Verification**:
```bash
gofmt -w types.go conversions_test.go
go test ./... -run 'Test(ToAnalysisContext|MapTargets)'
```

---

### Task 2: Add internal model types and context plumbing

**Files modified**: `internal/model/allowance.go`, `internal/model/analysis.go`, `conversions.go`, `conversions_test.go`
**Files created**: none
**Estimated time**: 5 minutes

**Code to write**:

```go
// internal/model/allowance.go
type ResourceObservation struct {
	ExactPath       string
	Category        string
	Exists          *bool
	IsEmpty         *bool
	ContentClass    string
	Sensitivity     string
	ContainsSecrets *bool
	IsExecutable    *bool
	Source          string
	ObservedAt      string
	Confidence      string
}

type AnalysisContext struct {
	// existing fields...
	ResourceObservations []ResourceObservation
}
```

```go
// internal/model/analysis.go
type TargetObservation struct {
	Exists          *bool
	IsEmpty         *bool
	ContentClass    string
	Sensitivity     string
	ContainsSecrets *bool
	IsExecutable    *bool
	Source          string
	ObservedAt      string
	Confidence      string
}

type Target struct {
	UnitID      string
	Span        parse.Span
	Executable  string
	Category    string
	Role        string
	Value       string
	Locality    string
	Certain     bool
	Source      string
	Observation *TargetObservation
}
```

```go
// conversions.go
func toAnalysisContext(ctx Context) model.AnalysisContext {
	out := model.NormalizeContext(
		model.Environment(ctx.Environment),
		ctx.IsPrivileged,
		ctx.Sandboxed,
		ctx.Disposable,
		ctx.Interactive,
		model.CommandOrigin(ctx.Trust.CommandOrigin),
		ctx.Asset.SensitivePathPrefixes,
		ctx.Asset.SecretPathPrefixes,
		ctx.Asset.WorkspacePathPrefixes,
		ctx.Trust.TrustedSourceHosts,
		ctx.Trust.TrustedURLDomains,
		ctx.Authorization.ApprovedWorkflows,
		ctx.Authorization.ApprovedTargets,
		ctx.Authorization.HasExplicitApproval,
	)
	out.ResourceObservations = make([]model.ResourceObservation, 0, len(ctx.Resources.Observations))
	for _, obs := range ctx.Resources.Observations {
		out.ResourceObservations = append(out.ResourceObservations, model.ResourceObservation{
			ExactPath:       obs.ExactPath,
			Category:        obs.Category,
			Exists:          obs.Exists,
			IsEmpty:         obs.IsEmpty,
			ContentClass:    obs.ContentClass,
			Sensitivity:     obs.Sensitivity,
			ContainsSecrets: obs.ContainsSecrets,
			IsExecutable:    obs.IsExecutable,
			Source:          obs.Source,
			ObservedAt:      obs.ObservedAt,
			Confidence:      obs.Confidence,
		})
	}
	return out
}
```

Add one test proving observations survive conversion.

**Important**: do **not** change the `model.NormalizeContext(...)` function signature in this iteration; too many existing tests and helper call sites construct contexts directly through that helper.

**Verification**:
```bash
gofmt -w internal/model/allowance.go internal/model/analysis.go conversions.go conversions_test.go
go test ./... -run 'TestToAnalysisContext'
```

---

### Task 3: Add a dedicated target-enrichment package

**Files modified**: `internal/analysis/build.go`
**Files created**: `internal/resource/enrich.go`, `internal/resource/enrich_test.go`
**Estimated time**: 5 minutes

**Code to write**:

```go
// internal/resource/enrich.go
package resource

import (
	"strings"

	"github.com/codewandler/cmdrisk/internal/model"
)

func Enrich(targets []model.Target, observations []model.ResourceObservation) ([]model.Target, []model.Fact) {
	out := make([]model.Target, 0, len(targets))
	facts := make([]model.Fact, 0)
	for _, target := range targets {
		enriched := target
		if obs, ok := matchObservation(target, observations); ok {
			enriched.Observation = &model.TargetObservation{
				Exists:          obs.Exists,
				IsEmpty:         obs.IsEmpty,
				ContentClass:    obs.ContentClass,
				Sensitivity:     obs.Sensitivity,
				ContainsSecrets: obs.ContainsSecrets,
				IsExecutable:    obs.IsExecutable,
				Source:          obs.Source,
				ObservedAt:      obs.ObservedAt,
				Confidence:      obs.Confidence,
			}
			facts = append(facts, model.Fact{Kind: "resource_observation", Subject: target.Value, Detail: observationSummary(obs)})
		}
		out = append(out, enriched)
	}
	return out, facts
}
```

```go
// internal/resource/enrich.go
func matchObservation(target model.Target, observations []model.ResourceObservation) (model.ResourceObservation, bool) {
	normalizedTarget := strings.Trim(target.Value, `"'`)
	for _, obs := range observations {
		if obs.ExactPath != "" && normalizedTarget == obs.ExactPath {
			return obs, true
		}
	}
	return model.ResourceObservation{}, false
}
```

Wire it in `internal/analysis/build.go`:

```go
targetResult := target.Resolve(semanticResult.Operations, ctx)
behaviors, behaviorFacts := behavior.Classify(semanticResult.Operations, targetResult.Targets)
constraints := semantic.Constraints(parseResult, semanticResult.Operations, targetResult.Targets)
allowanceEval, err := allowance.Evaluate(allowances, targetResult.Candidates, constraints)
if err != nil {
	return Snapshot{}, fmt.Errorf("evaluate allowances: %w", err)
}
enrichedTargets, resourceFacts := resource.Enrich(targetResult.Targets, ctx.ResourceObservations)
...
facts = append(facts, resourceFacts...)
...
riskInput.Targets = append([]model.Target(nil), enrichedTargets...)
...
Targets: append([]model.Target(nil), enrichedTargets...),
```

**Important**: keep behavior classification, semantic constraints, and allowance matching based on the original parser/semantic/target pipeline. Resource enrichment should refine later scoring and explanation, not alter the pre-existing structural fact pipeline.

**Verification**:
```bash
gofmt -w internal/analysis/build.go internal/resource/enrich.go internal/resource/enrich_test.go
go test ./... -run 'TestEnrich'
```

---

### Task 4: Expose observations in public targets and explanation evidence

**Files modified**: `facts.go`, `types.go`, `conversions_test.go`, `analyzer_assess_test.go`
**Files created**: none
**Estimated time**: 4 minutes

**Code to write**:

```go
// facts.go
func mapTargets(items []model.Target) []Target {
	out := make([]Target, 0, len(items))
	for _, item := range items {
		var observation *TargetObservation
		if item.Observation != nil {
			observation = &TargetObservation{
				Exists:          item.Observation.Exists,
				IsEmpty:         item.Observation.IsEmpty,
				ContentClass:    item.Observation.ContentClass,
				Sensitivity:     item.Observation.Sensitivity,
				ContainsSecrets: item.Observation.ContainsSecrets,
				IsExecutable:    item.Observation.IsExecutable,
				Source:          item.Observation.Source,
				ObservedAt:      item.Observation.ObservedAt,
				Confidence:      item.Observation.Confidence,
			}
		}
		out = append(out, Target{
			Category:    item.Category,
			Role:        item.Role,
			Value:       item.Value,
			Locality:    item.Locality,
			Certain:     item.Certain,
			Observation: observation,
		})
	}
	return out
}
```

No new analyzer wiring is needed if `snapshot.Targets` and `mapTargets` are updated consistently; explanation evidence already flows through `mapTargets(out.Targets)`.

Add tests proving `Assessment.Targets` and `Explanation.Evidence.Targets` include observation data.

Use targeted assertions for observed targets instead of whole-struct equality when `Observation` is populated.

**Verification**:
```bash
gofmt -w facts.go conversions_test.go types.go
go test ./... -run 'TestMapTargets|TestAnalyzerAssess'
```

---

### Task 5: Refine risk scoring with observed resource state

**Files modified**: `internal/risk/score.go`, `internal/risk/score_test.go`, `internal/risk/integration_test.go`
**Files created**: none
**Estimated time**: 5 minutes

**Code to write**:

```go
// internal/risk/score.go
func scoreDataSensitivity(input model.RiskInput) model.DimensionResult {
	severity := 0
	reason := ""
	evidence := make([]model.Fact, 0)
	for _, target := range input.Targets {
		observedSeverity, observedReason, observedEvidence := observationSensitivity(target)
		structuralSeverity, structuralReason, structuralEvidence := structuralSensitivity(target)

		if observedSeverity > severity {
			severity = observedSeverity
			reason = observedReason
			evidence = append([]model.Fact(nil), observedEvidence...)
		}
		if structuralSeverity > severity {
			severity = structuralSeverity
			reason = structuralReason
			evidence = append([]model.Fact(nil), structuralEvidence...)
		}
	}
	return newDimension(model.DimensionDataSensitivity, severity, reason, evidence)
}
```

Introduce small helpers such as `observationSensitivity(target model.Target)` and `structuralSensitivity(target model.Target)` so the new logic is easy to test independently.

Also refine uncertainty modestly:

```go
// internal/risk/score.go
if target.Observation != nil && target.Observation.Confidence == "low" {
	evidence = append(evidence, factForTarget(target, "resource observation confidence is low"))
}
```

Add table-driven tests for:
- no observation → existing behavior unchanged
- empty ordinary file observation → low sensitivity
- observed non-secret resource → stays below secret/sensitive outcomes
- observed secrets → critical sensitivity
- sensitivity=secret beats workspace locality
- empty observation does **not** suppress stronger structural path sensitivity when a target is already structurally sensitive

**Verification**:
```bash
gofmt -w internal/risk/score.go internal/risk/score_test.go internal/risk/integration_test.go
go test ./... -run 'Test.*DataSensitivity|Test.*Uncertainty|TestIntegration_RepresentativeDimensions'
```

---

### Task 6: Add analyzer-level regression tests for the `.env` use case

**Files modified**: `analyzer_assess_test.go`
**Files created**: none
**Estimated time**: 4 minutes

**Code to write**:

```go
// analyzer_assess_test.go
func TestAnalyzerAssess_CatEnvObservedEmptyLowersSensitivity(t *testing.T) {
	empty := true
	assessment, err := New(Config{}).Assess(context.Background(), Request{
		Command: "cat .env",
		Context: Context{
			Resources: ResourceContext{Observations: []ResourceObservation{{
				ExactPath: ".env",
				IsEmpty:   &empty,
				Source:    "workspace_scan",
				Confidence:"high",
			}}},
		},
	})
	require.NoError(t, err)
	require.Contains(t, assessment.Behaviors, "filesystem_read")
	require.NotEmpty(t, assessment.Targets)
	require.NotNil(t, assessment.Targets[0].Observation)
	require.True(t, *assessment.Targets[0].Observation.IsEmpty)
}
```

```go
func TestAnalyzerAssess_CatEnvObservedSecretRaisesSensitivity(t *testing.T) {
	containsSecrets := true
	assessment, err := New(Config{}).Assess(context.Background(), Request{
		Command: "cat .env",
		Context: Context{
			Resources: ResourceContext{Observations: []ResourceObservation{{
				ExactPath:         ".env",
				ContainsSecrets:   &containsSecrets,
				Sensitivity:       "secret",
				ContentClass:      "config",
				Source:            "workspace_scan",
				Confidence:        "high",
			}}},
		},
	})
	require.NoError(t, err)
	require.Equal(t, "data_sensitivity", assessment.RiskDimensions[5].Name)
}
```

Prefer assertions via a local test helper that finds a risk dimension by name instead of indexing directly into `assessment.RiskDimensions`.

Assert dimension severity/reason explicitly once the implementation is stable; do **not** expect decision action changes in this iteration because the policy engine does not yet consume observation state.

**Verification**:
```bash
gofmt -w analyzer_assess_test.go
go test ./... -run 'TestAnalyzerAssess_CatEnv'
```

---

### Task 7: Add explanation/audit regression coverage

**Files modified**: `internal/explain/build_test.go`
**Files created**: none
**Estimated time**: 3 minutes

**Code to write**:

```go
// internal/explain/build_test.go
func TestBuild_PreservesTargetObservationsInEvidence(t *testing.T) {
	secret := true
	out := Build(Input{
		Targets: []model.Target{{
			Category: "path",
			Role:     "read_target",
			Value:    ".env",
			Observation: &model.TargetObservation{
				ContainsSecrets: &secret,
				Sensitivity:     "secret",
				Source:          "workspace_scan",
				Confidence:      "high",
			},
		}},
		Decision: DecisionInput{
			Action:    "require_approval",
			Rationale: "approval required because the command reads a secret-bearing target",
		},
	})
	require.Len(t, out.Targets, 1)
	require.NotNil(t, out.Targets[0].Observation)
	require.True(t, *out.Targets[0].Observation.ContainsSecrets)
}
```

**Note**: do **not** add CLI `inspect` coverage for caller-supplied resource observations in this iteration. The current CLI uses `inspectDefaultContext()` and has no input surface for external resource observations, so that would require a separate CLI/context-ingestion change. This is especially important because `cmd/cmdrisk/main_test.go` already has unrelated local changes; avoid creating unnecessary merge/conflict surface there.

**Verification**:
```bash
gofmt -w internal/explain/build_test.go
go test ./... -run 'TestBuild_'
```

---

### Task 8: Final cleanup and full verification

**Files modified**: `types.go`, `conversions.go`, `conversions_test.go`, `facts.go`, `analyzer_assess_test.go`, `internal/model/allowance.go`, `internal/model/analysis.go`, `internal/analysis/build.go`, `internal/analysis/build_test.go`, `internal/resource/enrich.go`, `internal/resource/enrich_test.go`, `internal/risk/score.go`, `internal/risk/score_test.go`, `internal/risk/integration_test.go`, `internal/explain/build_test.go`
**Files created**: none
**Estimated time**: 5 minutes

**Code to write**:

- remove duplicated observation-mapping helpers if any
- ensure zero-value behavior stays backward compatible when `Context.Resources` is empty
- ensure added structs are JSON-serializable and omit empty fields
- ensure tests use helper booleans rather than taking addresses of literals
- ensure `internal/analysis/build_test.go` covers that enriched targets appear in the final snapshot while allowance candidates remain parser/target-derived

**Verification**:
```bash
gofmt -w types.go conversions.go conversions_test.go facts.go analyzer_assess_test.go internal/model/allowance.go internal/model/analysis.go internal/analysis/build.go internal/analysis/build_test.go internal/resource/enrich.go internal/resource/enrich_test.go internal/risk/score.go internal/risk/score_test.go internal/risk/integration_test.go internal/explain/build_test.go
go test ./...
go vet ./...
```

---

## 6. Dependency Order

1. **Task 1** defines the public API surface.
2. **Task 2** carries the new data through internal models and conversions.
3. **Task 3** introduces the enrichment stage and makes the data usable by analysis.
4. **Task 4** exposes the enriched state back out through `Assessment` and explanation evidence.
5. **Task 5** makes the new evidence affect risk scoring.
6. **Task 6** locks the motivating `.env` behavior with analyzer-level regressions.
7. **Task 7** ensures audit/explanation surfaces remain transparent.
8. **Task 8** formats, verifies, and prevents regressions.

---

## 7. Total Estimated Time

**35 minutes**

---

## 8. Notes for Execution

- Keep the first matching algorithm intentionally strict: exact resolved target value only.
- Do not add filesystem probing inside `analysis.Build`, `target.Resolve`, or `risk.Evaluate`.
- Keep this change isolated from unrelated local edits in `analyzer.go`, `decision.go`, `cmd/cmdrisk/main_test.go`, and `internal/parse/roles.go` unless a direct implementation dependency is confirmed.
- In particular, do not expand this plan into parser-role extraction changes: the feature should remain a post-target-resolution enrichment layer.
- Do not let observed state override `filesystem_read`, `filesystem_write`, `remote_execution`, or preserved constraints.
- Do not let an “empty” observation suppress a stronger structural sensitivity signal for already-sensitive paths.
- If matching relative paths becomes ambiguous in tests, keep that behavior explicit and document it rather than adding hidden path normalization.
- Prefer observation-derived **facts and dimension reasoning** first; postpone allowance-selector support and policy-action changes for observed state to follow-up work.
- If a future iteration needs CLI `inspect` to show caller-supplied resource observations, add that as a separate plan with an explicit CLI context input surface rather than smuggling live state into `inspectDefaultContext()`.
