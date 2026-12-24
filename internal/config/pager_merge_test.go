package config

import (
	"testing"

	"github.com/ryanfowler/fetch/internal/core"
)

func TestMergePagerPrecedence(t *testing.T) {
	tests := []struct {
		name        string
		scopes      []*Config // From the highest precedence to the lowest.
		wantPager   core.PagerMode
		wantNoPager bool
	}{
		{
			name:        "host no-pager overrides global pager",
			scopes:      []*Config{{}, {NoPager: new(true)}, {Pager: core.PagerOn}},
			wantNoPager: true,
		},
		{
			name:      "higher pager overrides lower no-pager",
			scopes:    []*Config{{Pager: core.PagerOn}, {NoPager: new(true)}},
			wantPager: core.PagerOn,
		},
		{
			name:        "one scope keeps both options",
			scopes:      []*Config{{}, {Pager: core.PagerOn, NoPager: new(true)}},
			wantPager:   core.PagerOn,
			wantNoPager: true,
		},
		{
			name:      "higher no-pager = false overrides lower no-pager",
			scopes:    []*Config{{NoPager: new(false)}, {NoPager: new(true), Pager: core.PagerOn}},
			wantPager: core.PagerOn,
		},
		{
			name:        "no-pager applies without pager",
			scopes:      []*Config{{}, {NoPager: new(true)}},
			wantNoPager: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.scopes[0]
			for _, scope := range tt.scopes[1:] {
				got.Merge(scope)
			}
			noPager := got.NoPager != nil && *got.NoPager
			if got.Pager != tt.wantPager || noPager != tt.wantNoPager {
				t.Fatalf("pager = %v, no-pager = %t; want %v, %t", got.Pager, noPager, tt.wantPager, tt.wantNoPager)
			}
		})
	}
}

func TestMergeDoesNotReportOverriddenPager(t *testing.T) {
	tests := []struct{ higher, lower *Config }{
		{&Config{Pager: core.PagerOn}, &Config{NoPager: new(true)}},
		{&Config{NoPager: new(true)}, &Config{Pager: core.PagerOn}},
	}
	for _, tt := range tests {
		if got := tt.higher.Merge(tt.lower); len(got) != 0 {
			t.Errorf("merged options = %v, want none", got)
		}
	}
}
