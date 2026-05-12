package allowance

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/stretchr/testify/require"
)

func TestMatchSelector(t *testing.T) {
	tests := []struct {
		name      string
		selector  model.Selector
		candidate model.AllowanceCandidate
		want      bool
	}{
		{
			name: "matches delete under tmp path prefix",
			selector: model.Selector{
				Executable:        "rm",
				TargetRole:        "delete_target",
				PathPrefix:        "/tmp/",
				RequiresCertainty: true,
			},
			candidate: model.AllowanceCandidate{
				Executable: "rm",
				TargetRole: "delete_target",
				Value:      "/tmp/x",
				Certain:    true,
			},
			want: true,
		},
		{
			name:      "rejects uncertain candidate when certainty required",
			selector:  model.Selector{PathPrefix: "/tmp/", RequiresCertainty: true},
			candidate: model.AllowanceCandidate{Value: "/tmp/$X", Certain: false},
			want:      false,
		},
		{
			name:      "matches exact domain or subdomain boundary",
			selector:  model.Selector{Domain: "example.com"},
			candidate: model.AllowanceCandidate{Value: "install.example.com"},
			want:      true,
		},
		{
			name:      "matches url hostname with path",
			selector:  model.Selector{Domain: "example.com"},
			candidate: model.AllowanceCandidate{TargetCategory: "url", Value: "https://install.example.com/setup.sh"},
			want:      true,
		},
		{
			name:      "rejects suffix-only domain impostor",
			selector:  model.Selector{Domain: "example.com"},
			candidate: model.AllowanceCandidate{Value: "badexample.com"},
			want:      false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, matchSelector(tt.selector, tt.candidate))
		})
	}
}
