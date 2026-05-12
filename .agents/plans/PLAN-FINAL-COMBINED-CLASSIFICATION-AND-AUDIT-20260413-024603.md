# FINAL Final Combined Plan — Classification Coverage, Explicit Outcomes, and Explanation/Audit Trace for `cmdrisk`

**Created**: 2026-04-13 02:46:03
**References**:
- `docs/PLAN.md`
- `docs/architecture.md`
- `.agents/plans/PLAN-SEMANTIC-TARGET-20260413-012457.md`
- `.agents/plans/PLAN-POLICY-DECISION-ENGINE-FINAL-20260413-014840.md`
- `.agents/plans/PLAN-CLASSIFIER-COVERAGE-OUTCOMES-20260413-024044.md`
- `.agents/plans/PLAN-EXPLANATION-AUDIT-LAYER-FINAL-20260413-024238.md`
- Current implementation: `types.go`, `analyzer.go`, `decision.go`, `cmd/cmdrisk/main.go`, `cmd/cmdrisk/main_test.go`, `internal/semantic/resolve.go`, `internal/target/resolve.go`, `internal/behavior/classify.go`, `internal/policy/evaluate.go`

> Note: no `.agents/plans/DESIGN-*.md` exists in this repository. This combined final plan is grounded in the current design docs, architecture docs, and the two latest implementation plans listed above.

---

## 1. Why this combined plan replaces the two separate plans

The two latest plans are compatible, but implementing them separately would create avoidable churn.

- The **classifier coverage/outcome** plan introduces:
  - explicit `approved` / `passed` / `rejected` outcomes
  - zero-silent-empty invariants
  - inspect summary metrics
  - broad command-family coverage improvements
- The **explanation/audit final** plan introduces:
  - shared reusable analysis snapshot plumbing
  - structured `Explanation` output on `Assessment`
  - policy + explanation visibility in `inspect`

These should be implemented as one cohesive change set because they depend on the same architectural foundation:

- a shared importable internal analysis package
- a single analyzer/inspect pipeline state
- one policy + explanation path
- one explicit classification path

So this document takes over and supersedes the separate execution of those two plans.

---

## 2. Confirmed root cause

The current system has two coupled gaps:

1. **Coverage gap**
   - many real-world commands parse successfully but produce no operations, no targets, and no behaviors
   - the classifier falls through silently for many common command families

2. **Auditability gap**
   - even when signals exist, there is no single structured explanation object connecting:
     - facts
     - behaviors
     - targets
     - preserved constraints
     - risk dimensions
     - policy reasons
     - final rationale

The result is unacceptable in production:

- unsupported commands are not always explicitly rejected
- empty inspect output is ambiguous
- downstream consumers cannot reliably distinguish:
  - benign command
  - understood effectful command
  - unsupported / uncertain command

---

## 3. Final combined goal

Build one unified first-pass implementation that guarantees:

1. every analyzed command yields an explicit classification outcome: `approved`, `passed`, or `rejected`
2. every rejected command includes a machine-readable reason
3. `cmdrisk inspect` reports summary metrics and explicit rejection breakdowns
4. `Assessment` includes a structured `Explanation` object
5. analyzer and inspect share the same reusable post-risk snapshot pipeline
6. inspect exposes policy result and explanation summary, not only raw risk output
7. high-volume command families from real shell history receive first-pass coverage
8. silent empty classification states become structurally impossible

---

## 4. Scope

This combined plan covers:

- shared internal analysis snapshot package and builder
- explicit classification outcome model on public `Assessment`
- internal classification engine for `approved` / `passed` / `rejected`
- internal explanation builder package
- analyzer wiring for decision, classification, and explanation
- inspect wiring for summary lines, decision summaries, explanation summaries, and aggregate stats
- command-family coverage for wrappers, endpoints, interpreters, `git`, `go`, `docker`, `kubectl`, `ssh`, `mkdir`, `chmod`, `ab`, and package managers
- regression corpus tests and zero-empty invariants

This combined plan does **not** cover:

- persistent audit storage
- telemetry backends or dashboards
- override workflows
- analyst feedback capture
- ML-based rule inference
- mature contextual adjustment redesign beyond current first-pass model

---

## 5. Final design decisions

### 5.1 Shared reusable logic must live in an importable internal package

Because `cmd/cmdrisk` is a separate `main` package, shared analyzer/inspect logic cannot live only in private helpers inside top-level package files.

Use:

- `internal/analysis` for reusable snapshot construction
- `internal/classification` for explicit outcome evaluation
- `internal/explain` for explanation building

### 5.2 The outcome model is closed-world

Every command must end in exactly one of:

- `approved`
- `passed`
- `rejected`

There must be no implicit fourth state like “empty” or “unknown but omitted.”

### 5.3 Explanation and classification are related but separate

- `classification` answers: *did we understand enough, and what is the coverage outcome?*
- `explanation` answers: *what evidence and policy logic led to the final decision?*

Both should be attached to the public `Assessment`.

### 5.4 Inspect must run the same first-pass policy path as analyzer

If inspect shows decision and explanation, it must explicitly run policy evaluation on the shared snapshot rather than stopping at risk output.

### 5.5 Partial understanding must reject, not over-approve

If the classifier recognizes part of a command but misses a required target or endpoint, it must return `rejected` with a precise reason such as:

- `target_resolution_failed`
- `endpoint_resolution_failed`
- `unsupported_subcommand`
- `high_uncertainty`

---

## 6. Final public model additions

### 6.1 Classification

```go
// types.go
type ClassificationOutcome string

const (
	ClassificationApproved ClassificationOutcome = "approved"
	ClassificationPassed   ClassificationOutcome = "passed"
	ClassificationRejected ClassificationOutcome = "rejected"
)

type Classification struct {
	Outcome           ClassificationOutcome `json:"outcome"`
	Reason            string                `json:"reason,omitempty"`
	PrimaryExecutable string                `json:"primary_executable,omitempty"`
	Subcommand        string                `json:"subcommand,omitempty"`
	ParseOK           bool                  `json:"parse_ok"`
	CoverageState     string                `json:"coverage_state,omitempty"`
}
```

### 6.2 Explanation

```go
// types.go
type Explanation struct {
	Summary       string            `json:"summary,omitempty"`
	PolicyReasons []string          `json:"policy_reasons,omitempty"`
	DerivedFlags  []string          `json:"derived_flags,omitempty"`
	Confidence    Confidence        `json:"confidence,omitempty"`
	Dimensions    []DimensionReport `json:"dimensions,omitempty"`
	Evidence      EvidenceBundle    `json:"evidence,omitempty"`
}

type DimensionReport struct {
	Name     string   `json:"name"`
	Severity int      `json:"severity"`
	Reason   string   `json:"reason,omitempty"`
	Evidence []string `json:"evidence,omitempty"`
}

type EvidenceBundle struct {
	Facts       []Fact   `json:"facts,omitempty"`
	Behaviors   []string `json:"behaviors,omitempty"`
	Constraints []string `json:"constraints,omitempty"`
	Targets     []Target `json:"targets,omitempty"`
}
```

### 6.3 Assessment

```go
// types.go
type Assessment struct {
	Command        string         `json:"command"`
	Context        Context        `json:"context"`
	Classification Classification `json:"classification"`
	Facts          []Fact         `json:"facts,omitempty"`
	Behaviors      []string       `json:"behaviors,omitempty"`
	Targets        []Target       `json:"targets,omitempty"`
	// existing fields...
	Decision       Decision       `json:"decision"`
	Explanation    Explanation    `json:"explanation,omitempty"`
}
```

---

## 7. Final internal architecture

### 7.1 Shared analysis snapshot

```go
// internal/analysis/snapshot.go
package analysis

import "github.com/codewandler/cmdrisk/internal/model"

type Snapshot struct {
	Facts                []model.Fact
	Behaviors            []model.Behavior
	Targets              []model.Target
	AllowanceMatches     []model.AllowanceMatch
	PreservedConstraints []model.PreservedConstraint
	RiskDimensions       []model.DimensionResult
	DerivedFlags         []string
	Confidence           string
	PrimaryExecutable    string
	Subcommand           string
	Operations           []model.Operation
	TargetCandidates     []model.AllowanceCandidate
}
```

### 7.2 Shared analysis builder

```go
// internal/analysis/build.go
func Build(parseResult internalparse.Result, ctx model.AnalysisContext, allowances model.AllowanceSet) (Snapshot, error)
```

This builder centralizes:

- `semantic.Resolve`
- `target.Resolve`
- `behavior.Classify`
- `semantic.Constraints`
- `allowance.Evaluate`
- `risk.Evaluate`
- primary executable / subcommand extraction

### 7.3 Explicit classification package

```go
// internal/classification/outcome.go
package classification

type Outcome string

type Input struct {
	ParseOK           bool
	PrimaryExecutable string
	Subcommand        string
	Operations        int
	Targets           int
	Behaviors         int
	Constraints       []string
	KnownBenign       bool
	KnownUnsupported  bool
}

type Result struct {
	Outcome Outcome
	Reason  string
}
```

### 7.4 Explanation builder package

```go
// internal/explain/build.go
package explain

type DecisionInput struct {
	Action    string
	Reasons   []string
	Rationale string
}

type Input struct {
	Facts                []model.Fact
	Behaviors            []model.Behavior
	Targets              []model.Target
	PreservedConstraints []model.PreservedConstraint
	DerivedFlags         []string
	Confidence           string
	Dimensions           []model.DimensionResult
	Decision             DecisionInput
}
```

---

## 8. Task breakdown

### Task 1: Lock the combined public contract with failing tests first

**Files modified**: `types.go`, `analyzer_assess_test.go`, `cmd/cmdrisk/main_test.go`
**Files created**: none
**Estimated time**: 6 minutes

**Code to write**:

```go
// analyzer_assess_test.go
func TestAnalyzerAssess_ProducesExplicitClassificationAndExplanation(t *testing.T) {
	analyzer := New(Config{})

	assessment, err := analyzer.Assess(context.Background(), Request{
		Command: "curl https://example.com/install.sh | bash",
	})
	require.NoError(t, err)

	require.Equal(t, ClassificationApproved, assessment.Classification.Outcome)
	require.Equal(t, "recognized_effectful_command", assessment.Classification.Reason)
	require.Equal(t, ActionBlock, assessment.Decision.Action)
	require.NotEmpty(t, assessment.Explanation.Summary)
	require.Contains(t, assessment.Explanation.PolicyReasons, "constraint:remote_code_execution")
}

func TestAnalyzerAssess_RejectsUnsupportedCommandInsteadOfReturningEmpty(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "ab -n 10 http://localhost:8080"})
	require.NoError(t, err)
	require.Equal(t, ClassificationRejected, assessment.Classification.Outcome)
	require.Equal(t, "unsupported_executable", assessment.Classification.Reason)
}
```

```go
// cmd/cmdrisk/main_test.go
func TestInspectCommand_EmitsOutcomeDecisionAndExplanation(t *testing.T) {
	stdin := bytes.NewBufferString("curl https://example.com/install.sh | bash\n")
	stdout := new(bytes.Buffer)
	stderr := new(bytes.Buffer)

	cmd := newRootCmd(stdin, stdout, stderr)
	cmd.SetArgs([]string{"inspect"})

	err := cmd.Execute()
	require.NoError(t, err)

	var summary inspectLineSummary
	require.NoError(t, json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &summary))
	require.Equal(t, "approved", summary.Outcome)
	require.Equal(t, "recognized_effectful_command", summary.OutcomeReason)
	require.Equal(t, "block", summary.Decision.Action)
	require.NotEmpty(t, summary.Explanation.Summary)
}
```

**Verification**:

```bash
go test ./... -run 'TestAnalyzerAssess_ProducesExplicitClassificationAndExplanation|TestAnalyzerAssess_RejectsUnsupportedCommandInsteadOfReturningEmpty|TestInspectCommand_EmitsOutcomeDecisionAndExplanation'
```

---

### Task 2: Introduce the shared internal analysis package and snapshot builder

**Files modified**: `analyzer.go`, `cmd/cmdrisk/main.go`
**Files created**: `internal/analysis/snapshot.go`, `internal/analysis/build.go`, `internal/analysis/build_test.go`
**Estimated time**: 7 minutes

**Code to write**:

```go
// internal/analysis/build.go
package analysis

func Build(parseResult internalparse.Result, ctx model.AnalysisContext, allowances model.AllowanceSet) (Snapshot, error) {
	semanticResult := semantic.Resolve(parseResult)
	targetResult := target.Resolve(semanticResult.Operations, ctx)
	behaviors, behaviorFacts := behavior.Classify(semanticResult.Operations, targetResult.Targets)
	constraints := semantic.Constraints(parseResult, semanticResult.Operations, targetResult.Targets)
	allowanceEval, err := allowance.Evaluate(allowances, targetResult.Candidates, constraints)
	if err != nil {
		return Snapshot{}, err
	}
	riskInput := risk.Input(ctx, targetResult.Candidates, allowanceEval.Matches, allowanceEval.PreservedConstraints, append([]model.Fact(nil), semanticResult.Facts...))
	riskInput.Facts = append(riskInput.Facts, targetResult.Facts...)
	riskInput.Facts = append(riskInput.Facts, behaviorFacts...)
	riskInput.Facts = append(riskInput.Facts, factsForMatches(allowanceEval.Matches)...)
	riskInput.Behaviors = append([]model.Behavior(nil), behaviors...)
	riskInput.Targets = append([]model.Target(nil), targetResult.Targets...)
	riskResult := risk.Evaluate(riskInput)
	return Snapshot{/* populate all fields */}, nil
}
```

```go
// internal/analysis/build_test.go
func TestBuild_IncludesRiskAndPolicyInputs(t *testing.T) {
	result, err := internalparse.Command("curl https://example.com/install.sh | bash", "curl https://example.com/install.sh | bash")
	require.NoError(t, err)

	snapshot, err := Build(result, model.NormalizeContext(...), model.AllowanceSet{})
	require.NoError(t, err)
	require.NotEmpty(t, snapshot.Operations)
	require.Contains(t, snapshot.DerivedFlags, "remote_code_execution")
	require.NotEmpty(t, snapshot.RiskDimensions)
	require.NotEmpty(t, snapshot.Behaviors)
}
```

**Verification**:

```bash
go test ./... -run 'TestBuild_IncludesRiskAndPolicyInputs'
```

---

### Task 3: Add the internal explicit classification package

**Files modified**: none
**Files created**: `internal/classification/outcome.go`, `internal/classification/outcome_test.go`
**Estimated time**: 5 minutes

**Code to write**:

```go
// internal/classification/outcome.go
func Evaluate(in Input) Result {
	if !in.ParseOK {
		return Result{Outcome: OutcomeRejected, Reason: "parse_error"}
	}
	if in.KnownBenign {
		return Result{Outcome: OutcomePassed, Reason: "recognized_benign_command"}
	}
	if containsConstraint(in.Constraints, "parser_uncertainty") {
		return Result{Outcome: OutcomeRejected, Reason: "high_uncertainty"}
	}
	if in.Operations > 0 || in.Targets > 0 || in.Behaviors > 0 {
		return Result{Outcome: OutcomeApproved, Reason: "recognized_effectful_command"}
	}
	if in.KnownUnsupported {
		return Result{Outcome: OutcomeRejected, Reason: "unsupported_subcommand"}
	}
	return Result{Outcome: OutcomeRejected, Reason: "unsupported_executable"}
}
```

```go
// internal/classification/outcome_test.go
func TestEvaluate_NoSilentEmptyState(t *testing.T) {
	got := Evaluate(Input{ParseOK: true, PrimaryExecutable: "ab"})
	require.Equal(t, OutcomeRejected, got.Outcome)
	require.Equal(t, "unsupported_executable", got.Reason)
}
```

**Verification**:

```bash
go test ./... -run 'TestEvaluate_NoSilentEmptyState'
```

---

### Task 4: Add the internal explanation builder package

**Files modified**: none
**Files created**: `internal/explain/build.go`, `internal/explain/build_test.go`
**Estimated time**: 5 minutes

**Code to write**:

```go
// internal/explain/build.go
func Build(in Input) Output {
	out := Output{
		Summary:       in.Decision.Rationale,
		PolicyReasons: append([]string(nil), in.Decision.Reasons...),
		DerivedFlags:  append([]string(nil), in.DerivedFlags...),
		Confidence:    in.Confidence,
		Facts:         append([]model.Fact(nil), in.Facts...),
		Behaviors:     append([]model.Behavior(nil), in.Behaviors...),
		Targets:       append([]model.Target(nil), in.Targets...),
	}
	for _, constraint := range in.PreservedConstraints {
		out.Constraints = append(out.Constraints, string(constraint))
	}
	for _, dimension := range in.Dimensions {
		out.Dimensions = append(out.Dimensions, Dimension{
			Name:     string(dimension.Name),
			Severity: dimension.Severity,
			Reason:   dimension.Reason,
			Evidence: formatEvidence(dimension.Evidence),
		})
	}
	return out
}
```

```go
// internal/explain/build_test.go
func TestBuild_PreservesDecisionAndEvidence(t *testing.T) {
	out := Build(Input{
		Behaviors:            []model.Behavior{"remote_execution", "network_fetch"},
		PreservedConstraints: []model.PreservedConstraint{"remote_code_execution"},
		DerivedFlags:         []string{"remote_code_execution"},
		Confidence:           "moderate",
		Decision: DecisionInput{
			Action:    "block",
			Reasons:   []string{"constraint:remote_code_execution"},
			Rationale: "blocked because the command executes remote content directly",
		},
	})
	
	require.Equal(t, "blocked because the command executes remote content directly", out.Summary)
	require.Equal(t, []string{"constraint:remote_code_execution"}, out.PolicyReasons)
}
```

**Verification**:

```bash
go test ./... -run 'TestBuild_PreservesDecisionAndEvidence'
```

---

### Task 5: Wire analyzer through shared snapshot, classification, decision, and explanation

**Files modified**: `types.go`, `analyzer.go`, helper mapping files if needed
**Files created**: none
**Estimated time**: 6 minutes

**Code to write**:

```go
// analyzer.go
snapshot, err := analysis.Build(parseResult, analysisCtx, toModelAllowanceSet(req.Context.Allowances))
if err != nil {
	return Assessment{}, fmt.Errorf("build analysis snapshot: %w", err)
}

assessment := Assessment{
	Command:              req.Command,
	Context:              req.Context,
	Facts:                mapFacts(snapshot.Facts),
	Behaviors:            mapBehaviors(snapshot.Behaviors),
	Targets:              mapTargets(snapshot.Targets),
	AllowanceMatches:     mapAllowanceMatches(snapshot.AllowanceMatches),
	PreservedConstraints: mapConstraints(snapshot.PreservedConstraints),
	RiskDimensions:       mapRiskDimensions(snapshot.RiskDimensions),
	DerivedFlags:         append([]string(nil), snapshot.DerivedFlags...),
	Confidence:           Confidence(snapshot.Confidence),
}
assessment.Classification = mapClassification(classification.Evaluate(classification.Input{/* derived from snapshot */}))
assessment.Decision = a.policy.Decide(assessment)
assessment.Explanation = mapExplanation(explain.Build(explain.Input{/* snapshot + decision */}))
```

**Verification**:

```bash
go test ./... -run 'TestAnalyzerAssess_ProducesExplicitClassificationAndExplanation|TestAnalyzerAssess_RejectsUnsupportedCommandInsteadOfReturningEmpty'
```

---

### Task 6: Extend inspect line output to include outcome, decision, and explanation summary

**Files modified**: `cmd/cmdrisk/main.go`, `cmd/cmdrisk/main_test.go`
**Files created**: none
**Estimated time**: 7 minutes

**Code to write**:

```go
// cmd/cmdrisk/main.go
type decisionSummary struct {
	Action    string   `json:"action,omitempty"`
	Reasons   []string `json:"reasons,omitempty"`
	Rationale string   `json:"rationale,omitempty"`
}

type explanationSummary struct {
	Summary       string                 `json:"summary,omitempty"`
	PolicyReasons []string               `json:"policy_reasons,omitempty"`
	Confidence    string                 `json:"confidence,omitempty"`
	Dimensions    []riskDimensionSummary `json:"dimensions,omitempty"`
}

type inspectLineSummary struct {
	Line          int                `json:"line"`
	Command       string             `json:"command"`
	Outcome       string             `json:"outcome,omitempty"`
	OutcomeReason string             `json:"outcome_reason,omitempty"`
	Decision      decisionSummary    `json:"decision,omitempty"`
	Explanation   explanationSummary `json:"explanation,omitempty"`
	// existing fields...
}
```

```go
// cmd/cmdrisk/main.go
snapshot, err := analysis.Build(result, inspectDefaultContext(), model.AllowanceSet{})
policyResult := policy.Evaluate(policy.Input{/* mapped from snapshot */})
classResult := classification.Evaluate(classification.Input{/* mapped from snapshot */})
expl := explain.Build(explain.Input{/* snapshot + policyResult */})
```

**Verification**:

```bash
go test ./... -run 'TestInspectCommand_EmitsOutcomeDecisionAndExplanation'
```

---

### Task 7: Add inspect aggregate stats and failure modes

**Files modified**: `cmd/cmdrisk/main.go`, `cmd/cmdrisk/main_test.go`
**Files created**: none
**Estimated time**: 6 minutes

**Code to write**:

```go
// cmd/cmdrisk/main.go
type inspectStats struct {
	Total               int            `json:"total"`
	Approved            int            `json:"approved"`
	Passed              int            `json:"passed"`
	Rejected            int            `json:"rejected"`
	ParseErrors         int            `json:"parse_errors"`
	Empty               int            `json:"empty"`
	RejectionReasons    map[string]int `json:"rejection_reasons,omitempty"`
	RejectedExecutables map[string]int `json:"rejected_executables,omitempty"`
}
```

```go
// cmd/cmdrisk/main_test.go
func TestInspectCommand_SummaryCountsApprovedPassedRejected(t *testing.T) {
	stdin := bytes.NewBufferString("clear\ncat /tmp/file\nab -n 10 http://localhost:8080\n")
	stdout := new(bytes.Buffer)
	stderr := new(bytes.Buffer)
	cmd := newRootCmd(stdin, stdout, stderr)
	cmd.SetArgs([]string{"inspect", "--summary", "--stats-format", "json"})

	err := cmd.Execute()
	require.NoError(t, err)
	require.Contains(t, stdout.String(), `"approved":1`)
	require.Contains(t, stdout.String(), `"passed":1`)
	require.Contains(t, stdout.String(), `"rejected":1`)
	require.Contains(t, stdout.String(), `"empty":0`)
}

func TestInspectCommand_FailOnRejectedReturnsError(t *testing.T) {
	stdin := bytes.NewBufferString("ab -n 10 http://localhost:8080\n")
	stdout := new(bytes.Buffer)
	stderr := new(bytes.Buffer)
	cmd := newRootCmd(stdin, stdout, stderr)
	cmd.SetArgs([]string{"inspect", "--fail-on-rejected"})

	err := cmd.Execute()
	require.Error(t, err)
	require.Contains(t, err.Error(), "1 rejected command")
}
```

**Verification**:

```bash
go test ./... -run 'TestInspectCommand_SummaryCountsApprovedPassedRejected|TestInspectCommand_FailOnRejectedReturnsError'
```

---

### Task 8: Add explicit benign/pass rules

**Files modified**: `internal/semantic/resolve.go`, `internal/semantic/resolve_test.go`, `internal/classification/outcome.go`, `internal/classification/outcome_test.go`, `analyzer_assess_test.go`
**Files created**: none
**Estimated time**: 5 minutes

**Code to write**:

```go
// internal/semantic/resolve.go
func isKnownBenignExecutable(executable string) bool {
	switch executable {
	case "cd", "clear", "pwd", "history", "true", "false":
		return true
	default:
		return false
	}
}
```

```go
// analyzer_assess_test.go
func TestAnalyzerAssess_ProducesExplicitClassificationForBenignCommand(t *testing.T) {
	assessment, err := New(Config{}).Assess(context.Background(), Request{Command: "clear"})
	require.NoError(t, err)
	require.Equal(t, ClassificationPassed, assessment.Classification.Outcome)
	require.Equal(t, "recognized_benign_command", assessment.Classification.Reason)
}
```

**Verification**:

```bash
go test ./... -run 'TestAnalyzerAssess_ProducesExplicitClassificationForBenignCommand'
```

---

### Task 9: Reject partial understanding explicitly

**Files modified**: `internal/classification/outcome.go`, `internal/classification/outcome_test.go`, `cmd/cmdrisk/main_test.go`
**Files created**: none
**Estimated time**: 5 minutes

**Code to write**:

```go
// internal/classification/outcome.go
if in.Operations > 0 && in.Targets == 0 && expectsTarget(in.PrimaryExecutable, in.Subcommand) {
	return Result{Outcome: OutcomeRejected, Reason: "target_resolution_failed"}
}
if requiresEndpoint(in.PrimaryExecutable, in.Subcommand) && in.Targets == 0 {
	return Result{Outcome: OutcomeRejected, Reason: "endpoint_resolution_failed"}
}
```

```go
// internal/classification/outcome_test.go
func TestEvaluate_PartialUnderstandingRejects(t *testing.T) {
	got := Evaluate(Input{ParseOK: true, PrimaryExecutable: "ssh", Operations: 1, Targets: 0})
	require.Equal(t, OutcomeRejected, got.Outcome)
	require.Equal(t, "target_resolution_failed", got.Reason)
}
```

**Verification**:

```bash
go test ./... -run 'TestEvaluate_PartialUnderstandingRejects'
```

---

### Task 10: Add wrapper resolution for `sudo`, `env`, `time`, and `nohup`

**Files modified**: `internal/semantic/resolve.go`, `internal/semantic/resolve_test.go`, `analyzer_assess_test.go`
**Files created**: none
**Estimated time**: 5 minutes

**Code to write**:

```go
// internal/semantic/resolve.go
func unwrapExecutable(unit parse.Unit) (string, []model.Fact) {
	if unit.Executable == nil {
		return "", nil
	}
	switch unit.Executable.Text {
	case "sudo", "env", "time", "nohup":
		if len(unit.Args) == 0 {
			return unit.Executable.Text, []model.Fact{{Kind: "wrapper", Subject: unit.Executable.Text, Detail: "wrapped command unresolved"}}
		}
		return unit.Args[0].Text, []model.Fact{{Kind: "wrapper", Subject: unit.Executable.Text, Detail: "wrapper detected"}}
	default:
		return unit.Executable.Text, nil
	}
}
```

**Verification**:

```bash
go test ./... -run 'TestAnalyzerAssess_SudoWrappedCommandUsesUnderlyingExecutable'
```

---

### Task 11: Expand target recognition to endpoints, host specs, and SCP remotes

**Files modified**: `internal/target/resolve.go`, `internal/target/resolve_test.go`
**Files created**: none
**Estimated time**: 5 minutes

**Code to write**:

```go
// internal/target/resolve.go
func looksEndpointLike(value string) bool
func looksSCPRemote(value string) bool
```

Add support for:

- `localhost:8088`
- `10.0.0.1:8443`
- `root@18.184.220.224`
- `git@github.com:org/repo.git`

**Verification**:

```bash
go test ./... -run 'TestResolve_EndpointCandidateUsesEndpointCategory|TestResolve_SCPRemoteUsesRepoRemoteCategory'
```

---

### Task 12: Add interpreter and shell script target extraction

**Files modified**: `internal/semantic/resolve.go`, `internal/semantic/resolve_test.go`, `analysis_helpers_test.go`
**Files created**: none
**Estimated time**: 5 minutes

**Code to write**:

```go
// internal/semantic/resolve.go
func interpreterOperations(unit parse.Unit) []model.Operation {
	for _, arg := range unit.Args {
		if strings.HasPrefix(arg.Text, "-") {
			continue
		}
		return []model.Operation{operationFromArg(unit, arg, string(model.BehaviorCommandExecution))}
	}
	return nil
}
```

**Verification**:

```bash
go test ./... -run 'TestResolve_PythonScriptCreatesExecutionSourceTarget'
```

---

### Task 13: Add `git` coverage with explicit unsupported-subcommand behavior

**Files modified**: `internal/semantic/resolve.go`, `internal/semantic/resolve_test.go`, `analyzer_assess_test.go`, `internal/classification/outcome_test.go`
**Files created**: none
**Estimated time**: 5 minutes

**Code to write**:

```go
// internal/semantic/resolve.go
func gitOperations(unit parse.Unit) []model.Operation
```

Initial supported subcommands:

- `clone`
- `remote add`
- `fetch`
- `pull`
- `push`
- `merge`

Unsupported recognized git subcommands should lead to explicit rejection reasoning, not silent empties.

**Verification**:

```bash
go test ./... -run 'TestAnalyzerAssess_GitCloneIsApproved'
```

---

### Task 14: Add `ssh`, `docker`, and `kubectl` operational coverage

**Files modified**: `internal/semantic/resolve.go`, `internal/semantic/resolve_test.go`, `internal/target/resolve.go`, `analyzer_assess_test.go`
**Files created**: none
**Estimated time**: 6 minutes

**Code to write**:

```go
// internal/semantic/resolve.go
func sshOperations(unit parse.Unit) []model.Operation
func dockerOperations(unit parse.Unit) []model.Operation
func kubectlOperations(unit parse.Unit) []model.Operation
```

Initial subcommands:

- `ssh <host>`
- `docker pull`, `docker run`, `docker exec`, `docker cp`
- `kubectl logs`, `describe`, `exec`, `port-forward`

**Verification**:

```bash
go test ./... -run 'TestAnalyzerAssess_SSHHostIsApproved'
```

---

### Task 15: Add `mkdir`, `chmod`, and `ab` coverage

**Files modified**: `internal/model/analysis.go`, `internal/semantic/resolve.go`, `internal/behavior/classify.go`, `internal/semantic/resolve_test.go`, `analyzer_assess_test.go`
**Files created**: none
**Estimated time**: 5 minutes

**Code to write**:

```go
// internal/model/analysis.go
const (
	BehaviorPermissionModify Behavior = "permission_modify"
	BehaviorServiceExposure  Behavior = "service_exposure"
)
```

```go
// internal/semantic/resolve.go
func mkdirOperations(unit parse.Unit) []model.Operation
func chmodOperations(unit parse.Unit) []model.Operation
func abOperations(unit parse.Unit) []model.Operation
```

**Verification**:

```bash
go test ./... -run 'TestAnalyzerAssess_.*(mkdir|chmod|ab)'
```

---

### Task 16: Add package-manager coverage

**Files modified**: `internal/semantic/resolve.go`, `internal/semantic/resolve_test.go`, `analyzer_assess_test.go`
**Files created**: none
**Estimated time**: 5 minutes

**Code to write**:

```go
// internal/semantic/resolve.go
func packageManagerOperations(unit parse.Unit) []model.Operation
```

Initial families:

- `go get`, `go install`
- `npm`, `npx`, `yarn`, `pnpm`
- `pip`
- `cargo`
- `pacman`, `apt`, `brew`, `yay`

**Verification**:

```bash
go test ./... -run 'TestAnalyzerAssess_GoInstallIsApproved'
```

---

### Task 17: Add representative analyzer explanation tests across action classes

**Files modified**: `analyzer_assess_test.go`
**Files created**: none
**Estimated time**: 5 minutes

**Code to write**:

```go
// analyzer_assess_test.go
func TestAnalyzerAssess_ExplanationRepresentativeCommands(t *testing.T) {
	// cover allow_with_note, sandbox_only, block, require_confirmation, require_approval
}
```

Representative commands should include:

- workspace write
- remote execution
- parser uncertainty / dynamic execution
- filesystem delete
- persistence modification or privileged command

**Verification**:

```bash
go test ./... -run 'TestAnalyzerAssess_ExplanationRepresentativeCommands|TestAnalyzerAssess_ProducesExplicitClassificationAndExplanation'
```

---

### Task 18: Add corpus tests and zero-empty invariants

**Files modified**: `cmd/cmdrisk/main_test.go`
**Files created**: `testdata/corpus/benign.txt`, `testdata/corpus/approved.txt`, `testdata/corpus/rejected.txt`, `testdata/corpus/mixed.txt`
**Estimated time**: 5 minutes

**Code to write**:

```go
// cmd/cmdrisk/main_test.go
func TestInspectCorpus_AllCommandsProduceExplicitOutcomes(t *testing.T) {
	input, err := os.ReadFile("testdata/corpus/mixed.txt")
	require.NoError(t, err)

	stdout := new(bytes.Buffer)
	stderr := new(bytes.Buffer)
	cmd := newRootCmd(bytes.NewReader(input), stdout, stderr)
	cmd.SetArgs([]string{"inspect", "--summary", "--stats-format", "json"})

	err = cmd.Execute()
	require.NoError(t, err)
	require.Contains(t, stdout.String(), `"empty":0`)
	require.NotContains(t, stdout.String(), `"outcome":""`)
}
```

**Verification**:

```bash
go test ./... -run 'TestInspectCorpus_AllCommandsProduceExplicitOutcomes'
```

---

### Task 19: Final cleanup, shared evidence formatting, and full verification

**Files modified**: `types.go`, `analyzer.go`, `analyzer_assess_test.go`, `cmd/cmdrisk/main.go`, `cmd/cmdrisk/main_test.go`, `internal/analysis/build.go`, `internal/analysis/build_test.go`, `internal/classification/outcome.go`, `internal/classification/outcome_test.go`, `internal/explain/build.go`, `internal/explain/build_test.go`, `internal/semantic/resolve.go`, `internal/semantic/resolve_test.go`, `internal/target/resolve.go`, `internal/target/resolve_test.go`, `internal/behavior/classify.go`, helper files if needed
**Files created**: none
**Estimated time**: 6 minutes

**Code to write**:

```go
// shared helper
func formatEvidence(items []model.Fact) []string {
	out := make([]string, 0, len(items))
	for _, fact := range items {
		text := fact.Detail
		if fact.Subject != "" {
			if text != "" {
				text = fact.Subject + ": " + text
			} else {
				text = fact.Subject
			}
		}
		out = append(out, text)
	}
	return out
}
```

Use this helper from:

- `mapRiskDimensions`
- `internal/explain.Build`
- any new inspect explanation-formatting code

**Verification**:

```bash
gofmt -w types.go analyzer.go analyzer_assess_test.go cmd/cmdrisk/main.go cmd/cmdrisk/main_test.go internal/analysis/build.go internal/analysis/build_test.go internal/classification/outcome.go internal/classification/outcome_test.go internal/explain/build.go internal/explain/build_test.go internal/semantic/resolve.go internal/semantic/resolve_test.go internal/target/resolve.go internal/target/resolve_test.go internal/behavior/classify.go
go test ./...
go vet ./...
```

---

## 9. Recommended execution order

1. Task 1
2. Task 2
3. Task 3
4. Task 4
5. Task 5
6. Task 6
7. Task 7
8. Task 8
9. Task 9
10. Task 10
11. Task 11
12. Task 12
13. Task 13
14. Task 14
15. Task 15
16. Task 16
17. Task 17
18. Task 18
19. Task 19

This order is deliberate:

- first establish the public contract
- then build the shared snapshot foundation
- then wire classification + explanation once
- then expand semantic coverage on top of the stable outcome model
- then lock the zero-empty invariant with corpora and full verification

---

## 10. Acceptance criteria

This combined final plan is complete when:

- every inspected command yields `approved`, `passed`, or `rejected`
- `cmdrisk inspect` reports `empty=0`
- every rejected command has a machine-readable reason
- `Assessment` includes both `Classification` and `Explanation`
- `Explanation` includes:
  - summary
  - policy reasons
  - derived flags
  - confidence
  - dimension reports
  - evidence bundle
- analyzer and inspect both use the shared `internal/analysis` snapshot path
- inspect exposes outcome, decision summary, and explanation summary
- wrapper commands no longer collapse into bare wrapper executables
- endpoint and remote target extraction covers `host:port`, `user@host`, and SCP remotes
- high-volume command families from real shell history have first-pass coverage
- corpus tests enforce the zero-empty invariant
- `go test ./...` passes
- `go vet ./...` passes

---

## 11. Total estimated time

**Total estimated time**: 104 minutes

---

Ready to execute?
