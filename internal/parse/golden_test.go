package parse

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

type goldenSnapshot struct {
	Raw           string         `json:"raw"`
	Normalized    string         `json:"normalized"`
	Dialect       string         `json:"dialect"`
	Units         []Unit         `json:"units"`
	Edges         []Edge         `json:"edges"`
	Tokens        []TokenRole    `json:"tokens"`
	Redirections  []Redirection  `json:"redirections"`
	Assignments   []Assignment   `json:"assignments"`
	Substitutions []Substitution `json:"substitutions"`
	Diagnostics   []Diagnostic   `json:"diagnostics"`
	Uncertainties []Uncertainty  `json:"uncertainties"`
}

func TestParser_GoldenCases(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		input string
	}{
		{name: "rm_target_arg", input: `rm /tmp/a`},
		{name: "echo_literal_path", input: `echo /tmp/a`},
		{name: "redirect_write", input: `echo hi > /tmp/a`},
		{name: "curl_pipe_bash", input: `curl https://x | bash`},
		{name: "heredoc_literal_body", input: "cat <<EOF\n/tmp/a\nEOF"},
		{name: "and_or_chain", input: `echo a && echo b || echo c`},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			result, err := Command(tc.input, tc.input)
			require.NoError(t, err)

			got, err := json.MarshalIndent(snapshotOf(result), "", "  ")
			require.NoError(t, err)

			expected, err := os.ReadFile(filepath.Join("testdata", tc.name+".golden.json"))
			require.NoError(t, err)
			require.JSONEq(t, string(expected), string(got))
		})
	}
}

func snapshotOf(result Result) goldenSnapshot {
	return goldenSnapshot{
		Raw:           result.Raw,
		Normalized:    result.Normalized,
		Dialect:       result.Dialect,
		Units:         result.Units,
		Edges:         result.Edges,
		Tokens:        result.Tokens,
		Redirections:  result.Redirections,
		Assignments:   result.Assignments,
		Substitutions: result.Substitutions,
		Diagnostics:   result.Diagnostics,
		Uncertainties: result.Uncertainties,
	}
}
