package allowance

import (
	"testing"

	"github.com/codewandler/cmdrisk/internal/model"
	"github.com/stretchr/testify/require"
)

func TestValidate(t *testing.T) {
	tests := []struct {
		name string
		set  model.AllowanceSet
		want string
	}{
		{
			name: "duplicate id",
			set: model.AllowanceSet{Rules: []model.AllowanceRule{
				{ID: "dup", Selectors: []model.Selector{{Executable: "rm"}}, Adjustment: model.AllowanceAdjustment{Reason: "x"}},
				{ID: "dup", Selectors: []model.Selector{{Executable: "cp"}}, Adjustment: model.AllowanceAdjustment{Reason: "y"}},
			}},
			want: "duplicate allowance rule id",
		},
		{
			name: "missing selector",
			set:  model.AllowanceSet{Rules: []model.AllowanceRule{{ID: "no-selector", Adjustment: model.AllowanceAdjustment{Reason: "x"}}}},
			want: "must have at least one selector",
		},
		{
			name: "empty selector criteria",
			set:  model.AllowanceSet{Rules: []model.AllowanceRule{{ID: "empty-selector", Selectors: []model.Selector{{}}, Adjustment: model.AllowanceAdjustment{Reason: "x"}}}},
			want: "selector must include at least one matching criterion",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Validate(tt.set)
			require.ErrorContains(t, err, tt.want)
		})
	}
}
