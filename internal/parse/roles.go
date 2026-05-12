package parse

import (
	"mvdan.cc/sh/v3/syntax"
)

func extractTokenRoles(file *syntax.File, bindings *unitBindings) ([]TokenRole, []Assignment) {
	tokens := make([]TokenRole, 0)
	assignments := make([]Assignment, 0)

	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Stmt:
			unitID := bindings.unitIDForStmt(n)
			if n.Background && n.Semicolon.IsValid() {
				tokens = append(tokens, TokenRole{
					Value:     "&",
					Role:      TokenRoleChainOperator,
					Span:      spanOf(n.Semicolon, n.Semicolon),
					UnitID:    unitID,
					Expansion: ExpansionKindNone,
					Certain:   true,
				})
			}
			for _, redir := range n.Redirs {
				tokens = append(tokens, TokenRole{
					Value:     redir.Op.String(),
					Role:      TokenRoleRedirectOperator,
					Span:      spanOf(redir.OpPos, redir.OpPos),
					UnitID:    unitID,
					Expansion: ExpansionKindNone,
					Certain:   true,
				})
				if redir.Word != nil {
					tokens = append(tokens, TokenRole{
						Value:     wordText(redir.Word),
						Role:      TokenRoleRedirectTarget,
						Span:      spanOf(redir.Word.Pos(), redir.Word.End()),
						UnitID:    unitID,
						Quoted:    wordQuoted(redir.Word),
						Expansion: tokenExpansion(redir.Word),
						Certain:   wordCertainForRole(redir.Word),
					})
					if redir.Op == syntax.Hdoc || redir.Op == syntax.DashHdoc {
						tokens = append(tokens, TokenRole{
							Value:     wordText(redir.Word),
							Role:      TokenRoleHeredocDelimiter,
							Span:      spanOf(redir.Word.Pos(), redir.Word.End()),
							UnitID:    unitID,
							Quoted:    wordQuoted(redir.Word),
							Expansion: tokenExpansion(redir.Word),
							Certain:   wordCertainForRole(redir.Word),
						})
					}
				}
				if redir.Hdoc != nil {
					tokens = append(tokens, TokenRole{
						Value:     wordText(redir.Hdoc),
						Role:      TokenRoleHeredocBody,
						Span:      spanOf(redir.Hdoc.Pos(), redir.Hdoc.End()),
						UnitID:    unitID,
						Quoted:    wordQuoted(redir.Hdoc),
						Expansion: tokenExpansion(redir.Hdoc),
						Certain:   wordCertainForRole(redir.Hdoc),
					})
				}
			}
		case *syntax.BinaryCmd:
			tokens = append(tokens, TokenRole{
				Value:     n.Op.String(),
				Role:      TokenRoleChainOperator,
				Span:      spanOf(n.OpPos, n.OpPos),
				UnitID:    bindings.ownerOf(n),
				Expansion: ExpansionKindNone,
				Certain:   true,
			})
		case *syntax.Subshell:
			tokens = append(tokens,
				TokenRole{Value: "(", Role: TokenRoleCompoundBoundary, Span: spanOf(n.Lparen, n.Lparen), UnitID: bindings.ownerOf(n), Expansion: ExpansionKindNone, Certain: true},
				TokenRole{Value: nodeTextStatements(n.Stmts), Role: TokenRoleSubshellBody, Span: spanOf(n.Stmts[0].Pos(), n.Stmts[len(n.Stmts)-1].End()), UnitID: bindings.ownerOf(n), Expansion: ExpansionKindNone, Certain: false},
				TokenRole{Value: ")", Role: TokenRoleCompoundBoundary, Span: spanOf(n.Rparen, n.Rparen), UnitID: bindings.ownerOf(n), Expansion: ExpansionKindNone, Certain: true},
			)
		case *syntax.Block:
			tokens = append(tokens,
				TokenRole{Value: "{", Role: TokenRoleCompoundBoundary, Span: spanOf(n.Lbrace, n.Lbrace), UnitID: bindings.ownerOf(n), Expansion: ExpansionKindNone, Certain: true},
				TokenRole{Value: nodeTextStatements(n.Stmts), Role: TokenRoleSubshellBody, Span: spanOf(n.Stmts[0].Pos(), n.Stmts[len(n.Stmts)-1].End()), UnitID: bindings.ownerOf(n), Expansion: ExpansionKindNone, Certain: false},
				TokenRole{Value: "}", Role: TokenRoleCompoundBoundary, Span: spanOf(n.Rbrace, n.Rbrace), UnitID: bindings.ownerOf(n), Expansion: ExpansionKindNone, Certain: true},
			)
		case *syntax.CallExpr:
			unitID := bindings.ownerOf(n)
			for i, arg := range n.Args {
				role := TokenRoleArgument
				if i == 0 {
					role = TokenRoleExecutable
				} else if arg.Lit() != "" && len(arg.Lit()) > 0 && arg.Lit()[0] == '-' {
					role = TokenRoleFlag
				} else if i > 0 && isSubcommandWord(n.Args[0], arg) {
					role = TokenRoleSubcommand
				}
				tokens = append(tokens, TokenRole{
					Value:     wordText(arg),
					Role:      role,
					Span:      spanOf(arg.Pos(), arg.End()),
					UnitID:    unitID,
					Quoted:    wordQuoted(arg),
					Expansion: tokenExpansion(arg),
					Certain:   wordCertainForRole(arg),
				})
				if i == 0 {
					tokens = append(tokens, TokenRole{
						Value:     wordText(arg),
						Role:      TokenRolePipelineSegment,
						Span:      spanOf(arg.Pos(), arg.End()),
						UnitID:    unitID,
						Expansion: tokenExpansion(arg),
						Certain:   wordCertainForRole(arg),
					})
				}
			}
			for _, assign := range n.Assigns {
				if assign.Name != nil {
					tokens = append(tokens, TokenRole{
						Value:     assign.Name.Value,
						Role:      TokenRoleAssignmentName,
						Span:      spanOf(assign.Name.Pos(), assign.Name.End()),
						UnitID:    unitID,
						Expansion: ExpansionKindNone,
						Certain:   true,
					})
				}
				valueText := ""
				if assign.Value != nil {
					valueText = wordText(assign.Value)
					certain := wordCertainForRole(assign.Value)
					tokens = append(tokens, TokenRole{
						Value:     valueText,
						Role:      TokenRoleAssignmentValue,
						Span:      spanOf(assign.Value.Pos(), assign.Value.End()),
						UnitID:    unitID,
						Quoted:    wordQuoted(assign.Value),
						Expansion: tokenExpansion(assign.Value),
						Certain:   certain,
					})
				}
				assignments = append(assignments, Assignment{
					UnitID:    unitID,
					Name:      litValue(assign.Name),
					ValueText: valueText,
					Span:      spanOf(assign.Pos(), assign.End()),
				})
			}
		case *syntax.ParamExp:
			tokens = append(tokens, TokenRole{
				Value:     paramText(n),
				Role:      TokenRoleVariableRef,
				Span:      spanOf(n.Pos(), n.End()),
				UnitID:    bindings.ownerOf(n),
				Expansion: ExpansionKindVariable,
				Certain:   false,
			})
		case *syntax.CmdSubst:
			if len(n.Stmts) > 0 {
				tokens = append(tokens, TokenRole{
					Value:     nodeTextStatements(n.Stmts),
					Role:      TokenRoleCommandSubstitutionBody,
					Span:      spanOf(n.Stmts[0].Pos(), n.Stmts[len(n.Stmts)-1].End()),
					UnitID:    bindings.ownerOf(n),
					Expansion: ExpansionKindCommand,
					Certain:   false,
				})
			}
		case *syntax.ProcSubst:
			if len(n.Stmts) > 0 {
				tokens = append(tokens, TokenRole{
					Value:     nodeTextStatements(n.Stmts),
					Role:      TokenRoleProcessSubstitutionBody,
					Span:      spanOf(n.Stmts[0].Pos(), n.Stmts[len(n.Stmts)-1].End()),
					UnitID:    bindings.ownerOf(n),
					Expansion: ExpansionKindProcess,
					Certain:   false,
				})
			}
		case *syntax.SglQuoted:
			tokens = append(tokens, TokenRole{
				Value:     n.Value,
				Role:      TokenRoleQuotedLiteral,
				Span:      spanOf(n.Pos(), n.End()),
				UnitID:    bindings.ownerOf(n),
				Quoted:    true,
				Expansion: ExpansionKindNone,
				Certain:   true,
			})
		case *syntax.DblQuoted:
			tokens = append(tokens, TokenRole{
				Value:     wordPartText(n),
				Role:      TokenRoleQuotedLiteral,
				Span:      spanOf(n.Pos(), n.End()),
				UnitID:    bindings.ownerOf(n),
				Quoted:    true,
				Expansion: tokenExpansion(&syntax.Word{Parts: []syntax.WordPart{n}}),
				Certain:   false,
			})
		case *syntax.FuncDecl:
			if n.Name != nil {
				tokens = append(tokens, TokenRole{
					Value:     n.Name.Value,
					Role:      TokenRoleFunctionName,
					Span:      spanOf(n.Name.Pos(), n.Name.End()),
					UnitID:    bindings.ownerOf(n),
					Expansion: ExpansionKindNone,
					Certain:   true,
				})
			}
			if n.Body != nil {
				tokens = append(tokens, TokenRole{
					Value:     nodeText(n.Body),
					Role:      TokenRoleSubshellBody,
					Span:      spanOf(n.Body.Pos(), n.Body.End()),
					UnitID:    bindings.ownerOf(n),
					Expansion: ExpansionKindNone,
					Certain:   false,
				})
			}
		}
		return true
	})

	return tokens, assignments
}

func litValue(lit *syntax.Lit) string {
	if lit == nil {
		return ""
	}
	return lit.Value
}

func wordText(word *syntax.Word) string {
	if word == nil {
		return ""
	}
	if lit := word.Lit(); lit != "" {
		return lit
	}
	return nodeText(word)
}

func wordPartText(part syntax.WordPart) string {
	switch p := part.(type) {
	case *syntax.Lit:
		return p.Value
	case *syntax.SglQuoted:
		return p.Value
	case *syntax.DblQuoted:
		return nodeText(p)
	case *syntax.ParamExp:
		return paramText(p)
	case *syntax.CmdSubst:
		return nodeText(p)
	case *syntax.ProcSubst:
		return nodeText(p)
	default:
		return nodeText(p)
	}
}

func wordQuoted(word *syntax.Word) bool {
	if word == nil {
		return false
	}
	for _, part := range word.Parts {
		switch part.(type) {
		case *syntax.SglQuoted, *syntax.DblQuoted:
			return true
		}
	}
	return false
}

func paramText(p *syntax.ParamExp) string {
	if p == nil {
		return ""
	}
	return nodeText(p)
}

func wordCertainForRole(word *syntax.Word) bool {
	if word == nil {
		return false
	}
	if word.Lit() != "" {
		return true
	}
	for _, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.Lit, *syntax.SglQuoted:
			continue
		case *syntax.DblQuoted:
			for _, subPart := range p.Parts {
				switch subPart.(type) {
				case *syntax.Lit, *syntax.SglQuoted:
					continue
				default:
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

func tokenExpansion(word *syntax.Word) ExpansionKind {
	if word == nil {
		return ExpansionKindNone
	}
	for _, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.ParamExp:
			if p.Exp != nil {
				return ExpansionKindParameterExpand
			}
			return ExpansionKindVariable
		case *syntax.CmdSubst:
			return ExpansionKindCommand
		case *syntax.ProcSubst:
			return ExpansionKindProcess
		case *syntax.ArithmExp:
			return ExpansionKindArithmetic
		case *syntax.ExtGlob:
			return ExpansionKindExtendedGlob
		case *syntax.DblQuoted:
			for _, subPart := range p.Parts {
				subWord := &syntax.Word{Parts: []syntax.WordPart{subPart}}
				expansion := tokenExpansion(subWord)
				if expansion != ExpansionKindNone {
					return expansion
				}
			}
		}
	}
	return ExpansionKindNone
}

func isSubcommandWord(executable *syntax.Word, arg *syntax.Word) bool {
	if executable == nil || arg == nil {
		return false
	}
	execText := wordText(executable)
	switch execText {
	case "bash", "sh", "zsh", "fish", "python", "python3", "perl", "ruby", "node", "ssh":
		return true
	default:
		return false
	}
}

func nodeTextStatements(stmts []*syntax.Stmt) string {
	if len(stmts) == 0 {
		return ""
	}
	return nodeText(stmts[0].Cmd)
}

func validateParserCompleteness(result Result) []Diagnostic {
	diagnostics := make([]Diagnostic, 0)
	if len(result.Units) == 0 && len(result.Tokens) == 0 {
		diagnostics = append(diagnostics, Diagnostic{
			Code:    DiagnosticSyntaxError,
			Message: "parser produced no structural output",
			Level:   DiagnosticLevelWarn,
		})
	}
	return diagnostics
}
