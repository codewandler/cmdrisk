package parse

import "mvdan.cc/sh/v3/syntax"

func extractRedirections(file *syntax.File, bindings *unitBindings) []Redirection {
	redirections := make([]Redirection, 0)

	syntax.Walk(file, func(node syntax.Node) bool {
		stmt, ok := node.(*syntax.Stmt)
		if !ok {
			return true
		}

		unitID := bindings.unitIDForStmt(stmt)
		for _, redirect := range stmt.Redirs {
			redirections = append(redirections, Redirection{
				UnitID:     unitID,
				Operator:   redirect.Op.String(),
				FD:         redirectFD(redirect),
				TargetText: wordText(redirect.Word),
				Span:       spanOf(redirect.Pos(), redirect.End()),
				Certain:    wordCertainForRole(redirect.Word),
			})
		}
		return true
	})

	return redirections
}

func redirectFD(redirect *syntax.Redirect) string {
	if redirect == nil || redirect.N == nil {
		return ""
	}
	return redirect.N.Value
}
