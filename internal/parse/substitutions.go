package parse

import "mvdan.cc/sh/v3/syntax"

func extractSubstitutions(file *syntax.File, bindings *unitBindings) ([]Substitution, []Uncertainty) {
	substitutions := make([]Substitution, 0)
	uncertainties := make([]Uncertainty, 0)

	_ = bindings
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.CmdSubst:
			substitutions = append(substitutions, Substitution{
				Kind:   SubstitutionKindCommand,
				Text:   nodeText(n),
				Span:   spanOf(n.Pos(), n.End()),
				UnitID: bindings.ownerOf(n),
			})
			uncertainties = append(uncertainties, Uncertainty{
				Code:    UncertaintyCommandSubstitution,
				Message: "command substitution requires runtime evaluation",
				Span:    spanOf(n.Pos(), n.End()),
			})
		case *syntax.ParamExp:
			substitutions = append(substitutions, Substitution{
				Kind:   SubstitutionKindVariable,
				Text:   paramText(n),
				Span:   spanOf(n.Pos(), n.End()),
				UnitID: bindings.ownerOf(n),
			})
			uncertainties = append(uncertainties, Uncertainty{
				Code:    UncertaintyUnresolvedVariable,
				Message: "variable expansion cannot be fully resolved at parse time",
				Span:    spanOf(n.Pos(), n.End()),
			})
		case *syntax.ProcSubst:
			substitutions = append(substitutions, Substitution{
				Kind:   SubstitutionKindProcess,
				Text:   nodeText(n),
				Span:   spanOf(n.Pos(), n.End()),
				UnitID: bindings.ownerOf(n),
			})
			uncertainties = append(uncertainties, Uncertainty{
				Code:    UncertaintyProcessSubstitution,
				Message: "process substitution depends on shell/runtime behavior",
				Span:    spanOf(n.Pos(), n.End()),
			})
		}
		return true
	})

	return substitutions, uncertainties
}
