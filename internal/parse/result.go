package parse

import "mvdan.cc/sh/v3/syntax"

const (
	DialectBash = "bash"
)

const (
	DiagnosticSyntaxError = "syntax_error"
)

const (
	UncertaintyCommandSubstitution = "command_substitution"
	UncertaintyUnresolvedVariable  = "unresolved_variable"
	UncertaintyProcessSubstitution = "process_substitution"
	UncertaintyUnsupported         = "unsupported_construct"
)

type Result struct {
	Raw           string
	Normalized    string
	Dialect       string
	File          *syntax.File
	Units         []Unit
	Edges         []Edge
	Tokens        []TokenRole
	Redirections  []Redirection
	Assignments   []Assignment
	Substitutions []Substitution
	Diagnostics   []Diagnostic
	Uncertainties []Uncertainty
}

type Span struct {
	StartOffset int `json:"start_offset"`
	EndOffset   int `json:"end_offset"`
	StartLine   int `json:"start_line"`
	StartCol    int `json:"start_col"`
	EndLine     int `json:"end_line"`
	EndCol      int `json:"end_col"`
}

type UnitKind string

const (
	UnitKindSimpleCommand      UnitKind = "simple_command"
	UnitKindPipeline           UnitKind = "pipeline"
	UnitKindBinaryCommand      UnitKind = "binary_command"
	UnitKindSubshell           UnitKind = "subshell"
	UnitKindBlock              UnitKind = "block"
	UnitKindFunctionDefinition UnitKind = "function_definition"
)

type EdgeKind string

const (
	EdgeKindDataFlow    EdgeKind = "data_flow"
	EdgeKindControlFlow EdgeKind = "control_flow"
	EdgeKindContains    EdgeKind = "contains"
)

type ExpansionKind string

const (
	ExpansionKindNone            ExpansionKind = "none"
	ExpansionKindVariable        ExpansionKind = "variable"
	ExpansionKindCommand         ExpansionKind = "command"
	ExpansionKindProcess         ExpansionKind = "process"
	ExpansionKindArithmetic      ExpansionKind = "arithmetic"
	ExpansionKindExtendedGlob    ExpansionKind = "extended_glob"
	ExpansionKindParameterExpand ExpansionKind = "parameter_expansion"
)

type TokenRoleKind string

const (
	TokenRoleExecutable              TokenRoleKind = "executable"
	TokenRoleSubcommand              TokenRoleKind = "subcommand"
	TokenRoleArgument                TokenRoleKind = "argument"
	TokenRoleFlag                    TokenRoleKind = "flag"
	TokenRoleAssignmentName          TokenRoleKind = "assignment_name"
	TokenRoleAssignmentValue         TokenRoleKind = "assignment_value"
	TokenRoleRedirectOperator        TokenRoleKind = "redirect_operator"
	TokenRoleRedirectTarget          TokenRoleKind = "redirect_target"
	TokenRolePipelineSegment         TokenRoleKind = "pipeline_segment"
	TokenRoleChainOperator           TokenRoleKind = "chain_operator"
	TokenRoleSubshellBody            TokenRoleKind = "subshell_body"
	TokenRoleCommandSubstitutionBody TokenRoleKind = "command_substitution_body"
	TokenRoleProcessSubstitutionBody TokenRoleKind = "process_substitution_body"
	TokenRoleVariableRef             TokenRoleKind = "variable_ref"
	TokenRoleQuotedLiteral           TokenRoleKind = "quoted_literal"
	TokenRoleHeredocDelimiter        TokenRoleKind = "heredoc_delimiter"
	TokenRoleHeredocBody             TokenRoleKind = "heredoc_body"
	TokenRoleFunctionName            TokenRoleKind = "function_name"
	TokenRoleCompoundBoundary        TokenRoleKind = "compound_boundary"
)

type SubstitutionKind string

const (
	SubstitutionKindCommand  SubstitutionKind = "command"
	SubstitutionKindVariable SubstitutionKind = "variable"
	SubstitutionKindProcess  SubstitutionKind = "process"
)

type Unit struct {
	ID         string      `json:"id"`
	Kind       UnitKind    `json:"kind"`
	Name       string      `json:"name,omitempty"`
	Text       string      `json:"text,omitempty"`
	Span       Span        `json:"span"`
	ParentID   string      `json:"parent_id,omitempty"`
	Executable *CommandRef `json:"executable,omitempty"`
	Args       []ArgRef    `json:"args,omitempty"`
	ControlIn  []string    `json:"control_in,omitempty"`
	ControlOut []string    `json:"control_out,omitempty"`
	DataIn     []string    `json:"data_in,omitempty"`
	DataOut    []string    `json:"data_out,omitempty"`
}

type CommandRef struct {
	Text string `json:"text"`
	Span Span   `json:"span"`
}

type ArgRef struct {
	Text string `json:"text"`
	Span Span   `json:"span"`
}

type Edge struct {
	Kind   EdgeKind `json:"kind"`
	FromID string   `json:"from_id"`
	ToID   string   `json:"to_id"`
	Label  string   `json:"label,omitempty"`
}

type TokenRole struct {
	Value     string        `json:"value"`
	Role      TokenRoleKind `json:"role"`
	Span      Span          `json:"span"`
	UnitID    string        `json:"unit_id,omitempty"`
	Quoted    bool          `json:"quoted"`
	Expansion ExpansionKind `json:"expansion"`
	Certain   bool          `json:"certain"`
}

type Redirection struct {
	UnitID     string `json:"unit_id,omitempty"`
	Operator   string `json:"operator"`
	FD         string `json:"fd,omitempty"`
	TargetText string `json:"target_text,omitempty"`
	Span       Span   `json:"span"`
	Certain    bool   `json:"certain"`
}

type Assignment struct {
	UnitID    string `json:"unit_id,omitempty"`
	Name      string `json:"name"`
	ValueText string `json:"value_text,omitempty"`
	Span      Span   `json:"span"`
}

type Substitution struct {
	Kind   SubstitutionKind `json:"kind"`
	Text   string           `json:"text"`
	Span   Span             `json:"span"`
	UnitID string           `json:"unit_id,omitempty"`
}

type DiagnosticLevel string

const (
	DiagnosticLevelError DiagnosticLevel = "error"
	DiagnosticLevelWarn  DiagnosticLevel = "warn"
)

type Diagnostic struct {
	Code    string          `json:"code"`
	Message string          `json:"message"`
	Span    Span            `json:"span"`
	Level   DiagnosticLevel `json:"level"`
}

type Uncertainty struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Span    Span   `json:"span"`
}
