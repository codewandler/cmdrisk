package parse

import "mvdan.cc/sh/v3/syntax"

type unitBindings struct {
	nodeToID        map[syntax.Node]string
	spanOwners      []spanOwner
	stmtCommandToID map[*syntax.Stmt]string
}

type spanOwner struct {
	start  int
	end    int
	unitID string
	depth  int
}

func newUnitBindings() *unitBindings {
	return &unitBindings{
		nodeToID:        make(map[syntax.Node]string),
		spanOwners:      make([]spanOwner, 0),
		stmtCommandToID: make(map[*syntax.Stmt]string),
	}
}

func (b *unitBindings) bind(node syntax.Node, unitID string) {
	if b == nil || node == nil || unitID == "" {
		return
	}
	b.nodeToID[node] = unitID
	b.spanOwners = append(b.spanOwners, spanOwner{
		start:  int(node.Pos().Offset()),
		end:    int(node.End().Offset()),
		unitID: unitID,
		depth:  spanDepth(node.Pos(), node.End()),
	})
}

func (b *unitBindings) bindStmt(stmt *syntax.Stmt, unitID string) {
	if b == nil || stmt == nil || stmt.Cmd == nil || unitID == "" {
		return
	}
	b.stmtCommandToID[stmt] = unitID
}

func (b *unitBindings) ownerOf(node syntax.Node) string {
	if b == nil || node == nil {
		return ""
	}
	if id, ok := b.nodeToID[node]; ok {
		return id
	}

	nodeStart := int(node.Pos().Offset())
	nodeEnd := int(node.End().Offset())
	bestDepth := -1
	bestID := ""
	for _, owner := range b.spanOwners {
		if owner.start <= nodeStart && owner.end >= nodeEnd {
			if owner.depth > bestDepth {
				bestDepth = owner.depth
				bestID = owner.unitID
			}
		}
	}
	return bestID
}

func (b *unitBindings) unitIDForStmt(stmt *syntax.Stmt) string {
	if b == nil || stmt == nil {
		return ""
	}
	if id, ok := b.stmtCommandToID[stmt]; ok {
		return id
	}
	return b.ownerOf(stmt)
}

func spanDepth(pos, end syntax.Pos) int {
	return int(end.Offset()) - int(pos.Offset())
}
