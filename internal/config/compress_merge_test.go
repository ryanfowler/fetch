package config

import (
	"testing"

	"github.com/ryanfowler/fetch/internal/core"
)

func TestMergeCompressionPrecedence(t *testing.T) {
	tests := []struct {
		name         string
		scopes       []*Config // From the highest precedence to the lowest.
		wantCompress core.CompressionMode
		wantNoEncode bool
	}{
		{
			name:         "higher compress overrides lower no-encode",
			scopes:       []*Config{{Compress: core.CompressionGzip}, {NoEncode: new(true)}},
			wantCompress: core.CompressionGzip,
		},
		{
			name:         "host compress overrides global no-encode",
			scopes:       []*Config{{}, {Compress: core.CompressionBrotli}, {NoEncode: new(true)}},
			wantCompress: core.CompressionBrotli,
		},
		{
			name:         "higher no-encode overrides lower compress",
			scopes:       []*Config{{NoEncode: new(true)}, {Compress: core.CompressionGzip}},
			wantCompress: core.CompressionGzip,
			wantNoEncode: true,
		},
		{
			name:         "one scope keeps both options",
			scopes:       []*Config{{}, {Compress: core.CompressionGzip, NoEncode: new(true)}},
			wantCompress: core.CompressionGzip,
			wantNoEncode: true,
		},
		{
			name:         "no-encode applies without compress",
			scopes:       []*Config{{}, {NoEncode: new(true)}},
			wantNoEncode: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.scopes[0]
			for _, scope := range tt.scopes[1:] {
				got.Merge(scope)
			}
			noEncode := got.NoEncode != nil && *got.NoEncode
			if got.Compress != tt.wantCompress || noEncode != tt.wantNoEncode {
				t.Fatalf("compress = %v, no-encode = %t; want %v, %t", got.Compress, noEncode, tt.wantCompress, tt.wantNoEncode)
			}
		})
	}
}

func TestMergeDoesNotReportOverriddenNoEncode(t *testing.T) {
	cli := &Config{Compress: core.CompressionGzip}
	if got := cli.Merge(&Config{NoEncode: new(true)}); len(got) != 0 {
		t.Fatalf("merged options = %v, want none", got)
	}
}
