package classification

import (
	"strings"

	"github.com/codewandler/cmdrisk/internal/cmdinfo"
)

type Outcome string

const (
	OutcomeApproved Outcome = "approved"
	OutcomePassed   Outcome = "passed"
	OutcomeRejected Outcome = "rejected"
)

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
	Expanded          bool
}

type Result struct {
	Outcome Outcome
	Reason  string
}

func Evaluate(in Input) Result {
	if !in.ParseOK {
		return Result{Outcome: OutcomeRejected, Reason: "parse_error"}
	}
	if containsConstraint(in.Constraints, "parser_uncertainty") {
		return Result{Outcome: OutcomeRejected, Reason: "high_uncertainty"}
	}
	if in.KnownUnsupported {
		return Result{Outcome: OutcomeRejected, Reason: "unsupported_subcommand"}
	}
	if cmdinfo.ExpectsTarget(in.PrimaryExecutable, in.Subcommand) && in.Operations > 0 && in.Targets == 0 {
		return Result{Outcome: OutcomeRejected, Reason: "target_resolution_failed"}
	}
	if cmdinfo.NeedsEndpoint(in.PrimaryExecutable, in.Subcommand) && in.Targets == 0 {
		return Result{Outcome: OutcomeRejected, Reason: "endpoint_resolution_failed"}
	}
	if in.Expanded {
		return Result{Outcome: OutcomeApproved, Reason: "expanded_task_runner"}
	}
	if in.Operations > 0 || in.Targets > 0 || in.Behaviors > 0 {
		return Result{Outcome: OutcomeApproved, Reason: "recognized_effectful_command"}
	}
	if in.KnownBenign {
		return Result{Outcome: OutcomePassed, Reason: "recognized_benign_command"}
	}
	if strings.TrimSpace(in.PrimaryExecutable) != "" {
		return Result{Outcome: OutcomeRejected, Reason: "unsupported_executable"}
	}
	return Result{Outcome: OutcomeRejected, Reason: "parse_error"}
}

func containsConstraint(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
