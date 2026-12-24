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
			wantNoEncode: true,
		},
		{
			name:         "one scope keeps both options",
			scopes:       []*Config{{}, {Compress: core.CompressionGzip, NoEncode: new(true)}},
			wantCompress: core.CompressionGzip,
			wantNoEncode: true,
		},
		{
			name:         "higher no-encode = false overrides lower no-encode",
			scopes:       []*Config{{NoEncode: new(false)}, {NoEncode: new(true), Compress: core.CompressionGzip}},
			wantCompress: core.CompressionGzip,
		},
		{
			name:         "higher compress ignores lower no-encode = false",
			scopes:       []*Config{{Compress: core.CompressionOff}, {NoEncode: new(false)}},
			wantCompress: core.CompressionOff,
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

func TestMergeDoesNotReportOverriddenCompression(t *testing.T) {
	tests := []struct{ higher, lower *Config }{
		{&Config{Compress: core.CompressionGzip}, &Config{NoEncode: new(true)}},
		{&Config{NoEncode: new(true)}, &Config{Compress: core.CompressionGzip}},
	}
	for _, tt := range tests {
		if got := tt.higher.Merge(tt.lower); len(got) != 0 {
			t.Errorf("merged options = %v, want none", got)
		}
	}
}
