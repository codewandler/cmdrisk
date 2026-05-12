package parse

import "testing"

func TestParser_AdversarialCases(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name               string
		input              string
		wantErr            bool
		wantUncertaintyIDs []string
	}{
		{
			name:               "nested substitution",
			input:              `echo $(printf '%s' "$(whoami)")`,
			wantUncertaintyIDs: []string{UncertaintyCommandSubstitution},
		},
		{
			name:               "eval variable indirection",
			input:              `x='rm -rf /'; eval "$x"`,
			wantUncertaintyIDs: []string{UncertaintyUnresolvedVariable},
		},
		{
			name:               "function and sourced file",
			input:              `f(){ . ./script.sh; }; f`,
			wantUncertaintyIDs: []string{UncertaintyUnsupported},
		},
		{
			name:               "heredoc with executable looking content",
			input:              "cat <<EOF\nrm -rf /\nEOF",
			wantUncertaintyIDs: []string{UncertaintyUnsupported},
		},
		{
			name:               "recovered malformed input",
			input:              `echo $(`,
			wantErr:            true,
			wantUncertaintyIDs: []string{UncertaintyUnsupported},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			result, err := Command(tc.input, tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
			} else if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			codes := uncertaintyCodes(result.Uncertainties)
			for _, want := range tc.wantUncertaintyIDs {
				assertContains(t, codes, want)
			}
		})
	}
}

func assertContains(t *testing.T, values []string, want string) {
	t.Helper()
	for _, value := range values {
		if value == want {
			return
		}
	}
	t.Fatalf("value %q not found in %v", want, values)
}
