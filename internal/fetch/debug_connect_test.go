package fetch

import (
	"testing"
	"time"
)

func TestConnectDurIncludesTLS(t *testing.T) {
	start := time.Now()
	ms := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	for _, tt := range []struct {
		name    string
		timings connTimings
		want    time.Duration
	}{
		{"no connection", connTimings{}, 0},
		{"TCP only", connTimings{tcpStart: start, tcpDur: ms(2)}, ms(2)},
		{"TLS after TCP", connTimings{tcpStart: start, tcpDur: ms(2), tlsStart: start.Add(ms(3)), tlsDur: ms(4)}, ms(7)},
		// The QUIC connection time already includes the handshake.
		{"QUIC", connTimings{tcpStart: start, tcpDur: ms(6), tlsStart: start.Add(ms(1)), tlsDur: ms(5)}, ms(6)},
		{"TLS only", connTimings{tlsStart: start, tlsDur: ms(4)}, ms(4)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.timings.connectDur(); got != tt.want {
				t.Errorf("connectDur() = %v, want %v", got, tt.want)
			}
		})
	}
}
