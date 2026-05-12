package parse

import (
	"bytes"
	"fmt"

	"mvdan.cc/sh/v3/syntax"
)

func nodeText(node syntax.Node) string {
	if node == nil {
		return ""
	}

	var buf bytes.Buffer
	printer := syntax.NewPrinter()
	if err := printer.Print(&buf, node); err != nil {
		return ""
	}
	return buf.String()
}

func extractUnits(file *syntax.File) ([]Unit, []Edge, *unitBindings) {
	units := make([]Unit, 0)
	edges := make([]Edge, 0)
	bindings := newUnitBindings()
	var nextID int
	var previousTopLevelStmt *syntax.Stmt

	var visitStmt func(stmt *syntax.Stmt, parentID string)
	var visitCommand func(cmd syntax.Command, parentID string)

	newUnitID := func() string {
		nextID++
		return fmt.Sprintf("u%d", nextID)
	}

	visitStmt = func(stmt *syntax.Stmt, parentID string) {
		if stmt == nil || stmt.Cmd == nil {
			return
		}
		visitCommand(stmt.Cmd, parentID)
		bindings.bindStmt(stmt, bindings.ownerOf(stmt.Cmd))
	}

	visitCommand = func(cmd syntax.Command, parentID string) {
		if cmd == nil {
			return
		}

		switch c := cmd.(type) {
		case *syntax.CallExpr:
			unit := Unit{
				ID:       newUnitID(),
				Kind:     UnitKindSimpleCommand,
				Text:     nodeText(c),
				Span:     spanOf(c.Pos(), c.End()),
				ParentID: parentID,
			}
			if len(c.Args) > 0 {
				unit.Executable = &CommandRef{Text: wordText(c.Args[0]), Span: spanOf(c.Args[0].Pos(), c.Args[0].End())}
				for _, arg := range c.Args[1:] {
					unit.Args = append(unit.Args, ArgRef{Text: wordText(arg), Span: spanOf(arg.Pos(), arg.End())})
				}
			}
			units = append(units, unit)
			bindings.bind(c, unit.ID)
			if parentID != "" {
				edges = append(edges, Edge{Kind: EdgeKindContains, FromID: parentID, ToID: unit.ID})
			}
		case *syntax.BinaryCmd:
			unit := Unit{
				ID:       newUnitID(),
				Kind:     binaryUnitKind(c.Op),
				Text:     nodeText(c),
				Span:     spanOf(c.Pos(), c.End()),
				ParentID: parentID,
			}
			units = append(units, unit)
			bindings.bind(c, unit.ID)
			if parentID != "" {
				edges = append(edges, Edge{Kind: EdgeKindContains, FromID: parentID, ToID: unit.ID})
			}

			visitStmt(c.X, unit.ID)
			visitStmt(c.Y, unit.ID)

			leftID := bindings.unitIDForStmt(c.X)
			rightID := bindings.unitIDForStmt(c.Y)
			if leftID != "" && rightID != "" {
				edges = append(edges, Edge{Kind: edgeKindForBinary(c.Op), FromID: leftID, ToID: rightID, Label: c.Op.String()})
			}
		case *syntax.Subshell:
			unit := Unit{ID: newUnitID(), Kind: UnitKindSubshell, Text: nodeText(c), Span: spanOf(c.Pos(), c.End()), ParentID: parentID}
			units = append(units, unit)
			bindings.bind(c, unit.ID)
			if parentID != "" {
				edges = append(edges, Edge{Kind: EdgeKindContains, FromID: parentID, ToID: unit.ID})
			}
			for _, stmt := range c.Stmts {
				visitStmt(stmt, unit.ID)
			}
		case *syntax.Block:
			unit := Unit{ID: newUnitID(), Kind: UnitKindBlock, Text: nodeText(c), Span: spanOf(c.Pos(), c.End()), ParentID: parentID}
			units = append(units, unit)
			bindings.bind(c, unit.ID)
			if parentID != "" {
				edges = append(edges, Edge{Kind: EdgeKindContains, FromID: parentID, ToID: unit.ID})
			}
			for _, stmt := range c.Stmts {
				visitStmt(stmt, unit.ID)
			}
		case *syntax.DeclClause:
			// export VAR=value, local VAR=value, declare -x VAR=value
			// Produce a unit with the variant (export/local/declare) as executable
			// and the assignments as args.
			unit := Unit{
				ID:       newUnitID(),
				Kind:     UnitKindSimpleCommand,
				Text:     nodeText(c),
				Span:     spanOf(c.Pos(), c.End()),
				ParentID: parentID,
			}
			if c.Variant != nil {
				unit.Executable = &CommandRef{Text: c.Variant.Value, Span: spanOf(c.Variant.Pos(), c.Variant.End())}
			}
			for _, assign := range c.Args {
				if assign.Name == nil {
					// Flag like -x in "declare -x FOO"
					unit.Args = append(unit.Args, ArgRef{Text: nodeText(assign.Value), Span: spanOf(assign.Pos(), assign.End())})
					continue
				}
				text := assign.Name.Value
				if assign.Value != nil {
					text += "=" + nodeText(assign.Value)
				} else if !assign.Naked {
					text += "="
				}
				unit.Args = append(unit.Args, ArgRef{Text: text, Span: spanOf(assign.Pos(), assign.End())})
			}
			units = append(units, unit)
			bindings.bind(c, unit.ID)
			if parentID != "" {
				edges = append(edges, Edge{Kind: EdgeKindContains, FromID: parentID, ToID: unit.ID})
			}
		case *syntax.TimeClause:
			// time <command> — recurse into the inner statement
			if c.Stmt != nil {
				visitStmt(c.Stmt, parentID)
			} else {
				// bare "time" with no inner command
				unit := Unit{
					ID:       newUnitID(),
					Kind:     UnitKindSimpleCommand,
					Text:     nodeText(c),
					Span:     spanOf(c.Pos(), c.End()),
					ParentID: parentID,
					Executable: &CommandRef{Text: "time", Span: spanOf(c.Pos(), c.End())},
				}
				units = append(units, unit)
				bindings.bind(c, unit.ID)
				if parentID != "" {
					edges = append(edges, Edge{Kind: EdgeKindContains, FromID: parentID, ToID: unit.ID})
				}
			}
		case *syntax.FuncDecl:
			name := ""
			if c.Name != nil {
				name = c.Name.Value
			}
			unit := Unit{ID: newUnitID(), Kind: UnitKindFunctionDefinition, Name: name, Text: nodeText(c), Span: spanOf(c.Pos(), c.End()), ParentID: parentID}
			units = append(units, unit)
			bindings.bind(c, unit.ID)
			if parentID != "" {
				edges = append(edges, Edge{Kind: EdgeKindContains, FromID: parentID, ToID: unit.ID})
			}
			if c.Body != nil {
				visitStmt(c.Body, unit.ID)
			}
		default:
			unit := Unit{ID: newUnitID(), Kind: UnitKindBlock, Text: nodeText(c), Span: spanOf(c.Pos(), c.End()), ParentID: parentID}
			units = append(units, unit)
			bindings.bind(c, unit.ID)
			if parentID != "" {
				edges = append(edges, Edge{Kind: EdgeKindContains, FromID: parentID, ToID: unit.ID})
			}
		}
	}

	for _, stmt := range file.Stmts {
		visitStmt(stmt, "")
		if previousTopLevelStmt != nil {
			prevID := bindings.unitIDForStmt(previousTopLevelStmt)
			currID := bindings.unitIDForStmt(stmt)
			if prevID != "" && currID != "" {
				edges = append(edges, Edge{Kind: EdgeKindControlFlow, FromID: prevID, ToID: currID, Label: stmtSeparator(previousTopLevelStmt)})
			}
		}
		previousTopLevelStmt = stmt
	}

	attachEdgeReferences(units, edges)
	return units, edges, bindings
}

func binaryUnitKind(op syntax.BinCmdOperator) UnitKind {
	switch op {
	case syntax.Pipe, syntax.PipeAll:
		return UnitKindPipeline
	default:
		return UnitKindBinaryCommand
	}
}

func edgeKindForBinary(op syntax.BinCmdOperator) EdgeKind {
	switch op {
	case syntax.Pipe, syntax.PipeAll:
		return EdgeKindDataFlow
	default:
		return EdgeKindControlFlow
	}
}

func stmtSeparator(stmt *syntax.Stmt) string {
	if stmt == nil {
		return ""
	}
	if stmt.Background {
		return "&"
	}
	if stmt.Semicolon.IsValid() {
		return ";"
	}
	return ""
}

func attachEdgeReferences(units []Unit, edges []Edge) {
	index := make(map[string]*Unit, len(units))
	for i := range units {
		index[units[i].ID] = &units[i]
	}
	for _, edge := range edges {
		from := index[edge.FromID]
		to := index[edge.ToID]
		if from == nil || to == nil {
			continue
		}
		switch edge.Kind {
		case EdgeKindControlFlow:
			from.ControlOut = append(from.ControlOut, edge.ToID)
			to.ControlIn = append(to.ControlIn, edge.FromID)
		case EdgeKindDataFlow:
			from.DataOut = append(from.DataOut, edge.ToID)
			to.DataIn = append(to.DataIn, edge.FromID)
		}
	}
}
