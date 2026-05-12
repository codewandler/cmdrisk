package parse

import (
	"fmt"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

func Command(raw string, normalized string) (Result, error) {
	result := Result{
		Raw:        raw,
		Normalized: normalized,
		Dialect:    DialectBash,
	}

	parser := syntax.NewParser(
		syntax.KeepComments(true),
		syntax.RecoverErrors(8),
		syntax.Variant(syntax.LangBash),
	)

	file, err := parser.Parse(strings.NewReader(normalized), "")
	result.File = file
	if file != nil {
		units, edges, bindings := extractUnits(file)
		result.Units = units
		result.Edges = edges
		result.Tokens, result.Assignments = extractTokenRoles(file, bindings)
		result.Redirections = extractRedirections(file, bindings)
		result.Substitutions, result.Uncertainties = extractSubstitutions(file, bindings)
		result.Diagnostics = append(result.Diagnostics, diagnosticsFromRecovered(result.File)...)
		result.Uncertainties = append(result.Uncertainties, uncertaintiesFromRecovered(result.File)...)
		result.Uncertainties = append(result.Uncertainties, uncertaintiesFromShellShapes(result.File, bindings)...)
		result.Diagnostics = append(result.Diagnostics, validateParserCompleteness(result)...)
	}
	if err != nil {
		result.Diagnostics = append(result.Diagnostics, diagnosticFromError(err))
		result.Uncertainties = append(result.Uncertainties, Uncertainty{
			Code:    UncertaintyUnsupported,
			Message: err.Error(),
			Span:    diagnosticSpan(err),
		})
		return result, fmt.Errorf("parse shell command: %w", err)
	}
	if hasRecoveredNodes(result.File) {
		parseErr := syntax.ParseError{Pos: result.File.End(), Text: "input was only partially parsed and contains recovered syntax"}
		result.Diagnostics = append(result.Diagnostics, diagnosticFromError(parseErr))
		result.Uncertainties = append(result.Uncertainties, Uncertainty{
			Code:    UncertaintyUnsupported,
			Message: parseErr.Error(),
			Span:    diagnosticSpan(parseErr),
		})
		return result, fmt.Errorf("parse shell command: %w", parseErr)
	}

	return result, nil
}

func diagnosticFromError(err error) Diagnostic {
	return Diagnostic{
		Code:    DiagnosticSyntaxError,
		Message: err.Error(),
		Span:    diagnosticSpan(err),
		Level:   DiagnosticLevelError,
	}
}

func diagnosticSpan(err error) Span {
	if parseErr, ok := err.(syntax.ParseError); ok {
		return spanOf(parseErr.Pos, parseErr.Pos)
	}
	if langErr, ok := err.(syntax.LangError); ok {
		return spanOf(langErr.Pos, langErr.Pos)
	}
	return Span{}
}

func hasRecoveredNodes(node syntax.Node) bool {
	if node == nil {
		return false
	}

	recovered := false
	syntax.Walk(node, func(n syntax.Node) bool {
		if n == nil {
			return true
		}
		if n.Pos().IsRecovered() || n.End().IsRecovered() {
			recovered = true
			return false
		}
		return true
	})
	return recovered
}

func diagnosticsFromRecovered(node syntax.Node) []Diagnostic {
	if node == nil {
		return nil
	}

	diagnostics := make([]Diagnostic, 0)
	syntax.Walk(node, func(n syntax.Node) bool {
		if n == nil {
			return true
		}
		if n.Pos().IsRecovered() || n.End().IsRecovered() {
			diagnostics = append(diagnostics, Diagnostic{
				Code:    DiagnosticSyntaxError,
				Message: "parser recovered missing or incomplete syntax",
				Span:    spanOf(n.Pos(), n.End()),
				Level:   DiagnosticLevelWarn,
			})
		}
		return true
	})
	return diagnostics
}

func uncertaintiesFromRecovered(node syntax.Node) []Uncertainty {
	if node == nil {
		return nil
	}

	uncertainties := make([]Uncertainty, 0)
	syntax.Walk(node, func(n syntax.Node) bool {
		if n == nil {
			return true
		}
		if n.Pos().IsRecovered() || n.End().IsRecovered() {
			uncertainties = append(uncertainties, Uncertainty{
				Code:    UncertaintyUnsupported,
				Message: "parser recovered an incomplete construct; downstream reasoning must remain conservative",
				Span:    spanOf(n.Pos(), n.End()),
			})
		}
		return true
	})
	return uncertainties
}

func uncertaintiesFromShellShapes(file *syntax.File, _ *unitBindings) []Uncertainty {
	uncertainties := make([]Uncertainty, 0)
	if file == nil {
		return uncertainties
	}

	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.FuncDecl:
			uncertainties = append(uncertainties, Uncertainty{
				Code:    UncertaintyUnsupported,
				Message: "function behavior may depend on definition and later invocation context",
				Span:    spanOf(n.Pos(), n.End()),
			})
		case *syntax.CallExpr:
			if len(n.Args) > 0 && wordText(n.Args[0]) == "." {
				uncertainties = append(uncertainties, Uncertainty{
					Code:    UncertaintyUnsupported,
					Message: "sourced file content is not inspected at parse time",
					Span:    spanOf(n.Pos(), n.End()),
				})
			}
		case *syntax.Redirect:
			if n.Hdoc != nil {
				uncertainties = append(uncertainties, Uncertainty{
					Code:    UncertaintyUnsupported,
					Message: "heredoc body may contain executable-looking text that is not executed at parse time",
					Span:    spanOf(n.Hdoc.Pos(), n.Hdoc.End()),
				})
			}
		}
		return true
	})

	return uncertainties
}
