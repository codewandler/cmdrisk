package parse

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCommand_ExtractsPipelineAndRedirection(t *testing.T) {
	result, err := Command(`curl https://example.com/install.sh | bash > /tmp/out`, `curl https://example.com/install.sh | bash > /tmp/out`)
	require.NoError(t, err)

	require.Equal(t, "bash", result.Dialect)
	require.NotNil(t, result.File)
	require.NotEmpty(t, result.Units)
	require.NotEmpty(t, result.Edges)
	require.NotEmpty(t, result.Tokens)
	require.NotEmpty(t, result.Redirections)

	curlUnit := findUnitByExecutable(t, result.Units, "curl")
	bashUnit := findUnitByExecutable(t, result.Units, "bash")
	require.NotEmpty(t, curlUnit.ID)
	require.NotEmpty(t, bashUnit.ID)

	pipe := findEdge(t, result.Edges, EdgeKindDataFlow, curlUnit.ID, bashUnit.ID)
	require.Equal(t, "|", pipe.Label)

	redir := findRedirection(t, result.Redirections, bashUnit.ID, ">", "/tmp/out")
	require.Equal(t, "/tmp/out", redir.TargetText)
	require.NotZero(t, redir.Span.StartLine)

	execToken := findTokenByRoleAndValue(t, result.Tokens, TokenRoleExecutable, "curl")
	require.Equal(t, curlUnit.ID, execToken.UnitID)

	redirectToken := findTokenByRoleAndValue(t, result.Tokens, TokenRoleRedirectTarget, "/tmp/out")
	require.Equal(t, bashUnit.ID, redirectToken.UnitID)
}

func TestCommand_TracksStructuredUncertainty(t *testing.T) {
	result, err := Command(`echo $(whoami) "$HOME"`, `echo $(whoami) "$HOME"`)
	require.NoError(t, err)

	require.NotEmpty(t, result.Substitutions)
	require.NotEmpty(t, result.Uncertainties)

	cmdSubst := findSubstitution(t, result.Substitutions, SubstitutionKindCommand)
	require.Contains(t, cmdSubst.Text, "whoami")
	require.NotZero(t, cmdSubst.Span.StartLine)

	varSubst := findSubstitution(t, result.Substitutions, SubstitutionKindVariable)
	require.Contains(t, varSubst.Text, "HOME")

	require.Contains(t, uncertaintyCodes(result.Uncertainties), UncertaintyCommandSubstitution)
	require.Contains(t, uncertaintyCodes(result.Uncertainties), UncertaintyUnresolvedVariable)
}

func TestCommand_TracksHeredocBodySpan(t *testing.T) {
	input := "cat <<EOF >/tmp/out\n/tmp/a\nEOF"

	result, err := Command(input, input)
	require.NoError(t, err)

	heredoc := findTokenByRole(t, result.Tokens, TokenRoleHeredocBody)
	require.Contains(t, heredoc.Value, "/tmp/a")
	require.NotZero(t, heredoc.Span.StartLine)
	require.GreaterOrEqual(t, heredoc.Span.EndLine, heredoc.Span.StartLine)
}

func TestCommand_FunctionDefinitionIsFirstClassUnit(t *testing.T) {
	input := `f(){ echo hi; }; f`

	result, err := Command(input, input)
	require.NoError(t, err)

	fn := findUnitByKind(t, result.Units, UnitKindFunctionDefinition)
	require.NotEmpty(t, fn.ID)
	require.Equal(t, "f", fn.Name)
}

func TestCommand_ReportsSyntaxProblemsWithDiagnostics(t *testing.T) {
	result, err := Command(`echo $(`, `echo $(`)
	require.Error(t, err)
	require.NotEmpty(t, result.Diagnostics)
	require.Contains(t, diagnosticCodes(result.Diagnostics), DiagnosticSyntaxError)
	require.Equal(t, "bash", result.Dialect)
}

func TestCommand_TracksProcessSubstitution(t *testing.T) {
	result, err := Command(`diff <(sort a) <(sort b)`, `diff <(sort a) <(sort b)`)
	require.NoError(t, err)

	require.Contains(t, uncertaintyCodes(result.Uncertainties), UncertaintyProcessSubstitution)
	procSubst := findSubstitution(t, result.Substitutions, SubstitutionKindProcess)
	require.Contains(t, procSubst.Text, "sort a")
}

func TestCommand_TracksSourcedContentAsSimpleCommand(t *testing.T) {
	result, err := Command(`. ./script.sh`, `. ./script.sh`)
	require.NoError(t, err)

	sourceUnit := findUnitByExecutable(t, result.Units, ".")
	require.NotEmpty(t, sourceUnit.ID)
	require.Len(t, sourceUnit.Args, 1)
	require.Equal(t, "./script.sh", sourceUnit.Args[0].Text)
}

func TestCommand_TracksSequentialAndBackgroundStatements(t *testing.T) {
	result, err := Command(`echo a; echo b & echo c`, `echo a; echo b & echo c`)
	require.NoError(t, err)

	echoA := findNthUnitByExecutable(t, result.Units, "echo", 1)
	echoB := findNthUnitByExecutable(t, result.Units, "echo", 2)
	echoC := findNthUnitByExecutable(t, result.Units, "echo", 3)

	require.Contains(t, result.Edges, Edge{Kind: EdgeKindControlFlow, FromID: echoA.ID, ToID: echoB.ID, Label: ";"})
	require.Contains(t, result.Edges, Edge{Kind: EdgeKindControlFlow, FromID: echoB.ID, ToID: echoC.ID, Label: "&"})
}

func findUnitByExecutable(t *testing.T, units []Unit, executable string) Unit {
	t.Helper()

	for _, unit := range units {
		if unit.Executable != nil && unit.Executable.Text == executable {
			return unit
		}
	}

	t.Fatalf("unit with executable %q not found", executable)
	return Unit{}
}

func findUnitByKind(t *testing.T, units []Unit, kind UnitKind) Unit {
	t.Helper()

	for _, unit := range units {
		if unit.Kind == kind {
			return unit
		}
	}

	t.Fatalf("unit with kind %q not found", kind)
	return Unit{}
}

func findEdge(t *testing.T, edges []Edge, kind EdgeKind, fromID, toID string) Edge {
	t.Helper()

	for _, edge := range edges {
		if edge.Kind == kind && edge.FromID == fromID && edge.ToID == toID {
			return edge
		}
	}

	t.Fatalf("edge %q from %q to %q not found", kind, fromID, toID)
	return Edge{}
}

func findRedirection(t *testing.T, redirections []Redirection, unitID, operator, target string) Redirection {
	t.Helper()

	for _, redirection := range redirections {
		if redirection.UnitID == unitID && redirection.Operator == operator && redirection.TargetText == target {
			return redirection
		}
	}

	t.Fatalf("redirection %q %q for unit %q not found", operator, target, unitID)
	return Redirection{}
}

func findTokenByRoleAndValue(t *testing.T, tokens []TokenRole, role TokenRoleKind, value string) TokenRole {
	t.Helper()

	for _, token := range tokens {
		if token.Role == role && token.Value == value {
			return token
		}
	}

	t.Fatalf("token role=%q value=%q not found", role, value)
	return TokenRole{}
}

func findTokenByRole(t *testing.T, tokens []TokenRole, role TokenRoleKind) TokenRole {
	t.Helper()

	for _, token := range tokens {
		if token.Role == role {
			return token
		}
	}

	t.Fatalf("token role=%q not found", role)
	return TokenRole{}
}

func findSubstitution(t *testing.T, substitutions []Substitution, kind SubstitutionKind) Substitution {
	t.Helper()

	for _, substitution := range substitutions {
		if substitution.Kind == kind {
			return substitution
		}
	}

	t.Fatalf("substitution kind=%q not found", kind)
	return Substitution{}
}

func uncertaintyCodes(items []Uncertainty) []string {
	codes := make([]string, 0, len(items))
	for _, item := range items {
		codes = append(codes, item.Code)
	}
	return codes
}

func diagnosticCodes(items []Diagnostic) []string {
	codes := make([]string, 0, len(items))
	for _, item := range items {
		codes = append(codes, item.Code)
	}
	return codes
}

func TestCommand_TracksSourceAndFunctionUncertainty(t *testing.T) {
	result, err := Command(`f(){ . ./script.sh; }; f`, `f(){ . ./script.sh; }; f`)
	require.NoError(t, err)

	codes := uncertaintyCodes(result.Uncertainties)
	require.Contains(t, codes, UncertaintyUnsupported)
}

func TestCommand_RedirectionFDAndExpansionKinds(t *testing.T) {
	result, err := Command(`bash -lc "$HOME" 2>err.log`, `bash -lc "$HOME" 2>err.log`)
	require.NoError(t, err)

	redir := findRedirection(t, result.Redirections, findUnitByExecutable(t, result.Units, "bash").ID, ">", "err.log")
	require.Equal(t, "2", redir.FD)

	varRef := findTokenByRoleAndValue(t, result.Tokens, TokenRoleVariableRef, "$HOME")
	require.Equal(t, ExpansionKindVariable, varRef.Expansion)
}

func TestCommand_TracksQuotedABAndKubectlArgs(t *testing.T) {
	cases := []struct {
		name         string
		command      string
		exec         string
		wantedArg    string
		wantedArgTwo string
	}{
		{
			name:      "quoted ab url",
			command:   `ab -T "application/json" -p wiki/tasks/examples/email.json -n 100 -c 120 "http://localhost:8080/api/v3/internal/tasks?customer_id=fda206cb-935b-43a9-b500-73caa50d50ca"`,
			exec:      "ab",
			wantedArg: `"http://localhost:8080/api/v3/internal/tasks?customer_id=fda206cb-935b-43a9-b500-73caa50d50ca"`,
		},
		{
			name:         "kubectl port-forward",
			command:      `kubectl port-forward -n monitoring svc/monitoring-grafana 5000:80 --address 0.0.0.0`,
			exec:         "kubectl",
			wantedArg:    "5000:80",
			wantedArgTwo: "0.0.0.0",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result, err := Command(tc.command, tc.command)
			require.NoError(t, err)
			unit := findUnitByExecutable(t, result.Units, tc.exec)
			args := make([]string, 0, len(unit.Args))
			for _, arg := range unit.Args {
				args = append(args, arg.Text)
			}
			require.Contains(t, args, tc.wantedArg)
			if tc.wantedArgTwo != "" {
				require.Contains(t, args, tc.wantedArgTwo)
			}
		})
	}
}
