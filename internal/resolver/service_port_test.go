package resolver

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

// startZoneServer starts a DNS-over-TCP server for records. Each query is
// reported as "TYPE name", in order.
func startZoneServer(t *testing.T, records []Record) (*Resolver, func() []string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	queries := make(chan string, 64)
	serve := func(conn net.Conn) {
		defer conn.Close()
		for {
			var length [2]byte
			if _, err := io.ReadFull(conn, length[:]); err != nil {
				return
			}
			query := make([]byte, binary.BigEndian.Uint16(length[:]))
			if _, err := io.ReadFull(conn, query); err != nil {
				return
			}
			message, err := DecodeMessage(query)
			if err != nil {
				return
			}
			question := message.Questions[0]
			var answers []Record
			for _, record := range records {
				if record.Type == question.Type && record.Owner.Equal(question.Name) {
					answers = append(answers, record)
				}
			}
			switch question.Type {
			case dnsTypeA:
				queries <- "A " + question.Name.String()
			case dnsTypeHTTPS:
				queries <- "HTTPS " + question.Name.String()
			}
			response := responsePacket(query, message.Header.ID, question, answers)
			binary.BigEndian.PutUint16(length[:], uint16(len(response)))
			_, _ = conn.Write(append(length[:], response...))
		}
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serve(conn)
		}
	}()
	endpoint, err := ParseEndpoint("tcp://" + listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return New(Config{Endpoint: endpoint}), func() []string {
		var seen []string
		for {
			select {
			case query := <-queries:
				seen = append(seen, query)
			default:
				return seen
			}
		}
	}
}

func TestDiscoverHTTPSQueriesTheNameOfThePort(t *testing.T) {
	address := []byte{192, 0, 2, 1}
	https := func(owner string, rdata []byte) Record { return makeRecord(mustName(t, owner), dnsTypeHTTPS, rdata) }
	a := func(owner string) Record { return makeRecord(mustName(t, owner), dnsTypeA, address) }
	// The bare name describes another service, on port 443.
	bare := https("host.example", svcbRData(1, []string{"wrong", "example"}))
	prefixed := "_8443._https.host.example."

	for _, tt := range []struct {
		name          string
		port          uint16
		records       []Record
		queries       []string
		target        string // of the only candidate; empty for none
		candidatePort uint16
		effective     string
		kind          DiscoveryFailureKind
	}{
		{
			name: "default port", port: 443,
			records:   []Record{https("host.example", svcbRData(1, nil)), a("host.example")},
			queries:   []string{"HTTPS host.example.", "A host.example."},
			target:    "host.example.",
			effective: "host.example.", candidatePort: 443,
		},
		{
			name: "other port", port: 8443,
			records:   []Record{bare, https(prefixed, svcbRData(1, []string{"host", "example"})), a("host.example")},
			queries:   []string{"HTTPS " + prefixed, "A host.example."},
			target:    "host.example.",
			effective: "host.example.", candidatePort: 8443,
		},
		{
			name: "owner target", port: 8443,
			records:   []Record{bare, https(prefixed, svcbRData(1, nil)), a(prefixed)},
			queries:   []string{"HTTPS " + prefixed, "A " + prefixed},
			target:    prefixed,
			effective: "host.example.", candidatePort: 8443,
		},
		{
			name: "owner target without addresses", port: 8443,
			records:   []Record{bare, https(prefixed, svcbRData(1, nil))},
			queries:   []string{"HTTPS " + prefixed, "A " + prefixed},
			effective: "host.example.", kind: DiscoveryFailureNODATA,
		},
		{
			name: "alias", port: 8443,
			records:   []Record{bare, https(prefixed, svcbRData(0, []string{"svc", "example"})), https("svc.example", svcbRData(1, nil)), a("svc.example")},
			queries:   []string{"HTTPS " + prefixed, "HTTPS svc.example.", "A svc.example."},
			target:    "svc.example.",
			effective: "svc.example.", candidatePort: 8443,
		},
		{
			name: "alias to the host", port: 8443,
			records:   []Record{https(prefixed, svcbRData(0, []string{"host", "example"})), https("host.example", svcbRData(1, nil)), a("host.example")},
			queries:   []string{"HTTPS " + prefixed, "HTTPS host.example.", "A host.example."},
			target:    "host.example.",
			effective: "host.example.", candidatePort: 8443,
		},
		{
			name: "alias loop", port: 8443,
			records:   []Record{https(prefixed, svcbRData(0, []string{"_8443", "_https", "host", "example"}))},
			queries:   []string{"HTTPS " + prefixed},
			effective: "host.example.",
		},
		{
			name: "no record", port: 8443,
			records:   []Record{bare},
			queries:   []string{"HTTPS " + prefixed},
			effective: "host.example.", kind: DiscoveryFailureNODATA,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			res, queries := startZoneServer(t, tt.records)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			got, err := res.DiscoverHTTPS(ctx, "host.example", tt.port, nil)
			if DiscoveryFailure(err) != tt.kind || (err != nil) != (tt.kind != DiscoveryFailureUnknown) {
				t.Fatalf("error = %v, want kind %d", err, tt.kind)
			}
			if seen := queries(); !slices.Equal(seen, tt.queries) {
				t.Errorf("queries = %q, want %q", seen, tt.queries)
			}
			if got.Origin.String() != "host.example." || got.EffectiveTarget.String() != tt.effective {
				t.Errorf("origin, effective target = %s, %s, want host.example., %s", got.Origin, got.EffectiveTarget, tt.effective)
			}
			if tt.target == "" {
				if len(got.Candidates) != 0 {
					t.Errorf("candidates = %+v, want none", got.Candidates)
				}
				return
			}
			if len(got.Candidates) != 1 {
				t.Fatalf("candidates = %+v, want one", got.Candidates)
			}
			candidate := got.Candidates[0]
			if candidate.OriginName.String() != "host.example." || candidate.TargetName.String() != tt.target || candidate.Port != tt.candidatePort {
				t.Errorf("candidate = %s, %s:%d, want host.example., %s:%d", candidate.OriginName, candidate.TargetName, candidate.Port, tt.target, tt.candidatePort)
			}
			if len(candidate.Addresses) != 1 || !candidate.Addresses[0].IP.Equal(net.IP(address)) {
				t.Errorf("addresses = %v, want %v", candidate.Addresses, net.IP(address))
			}
		})
	}
}

func TestDiscoverHTTPSSkipsNameTooLongForPortPrefix(t *testing.T) {
	// The host is valid, but it has no space for a prefix.
	host := strings.Repeat(strings.Repeat("a", 49)+".", 4) + strings.Repeat("b", 50)
	res, queries := startZoneServer(t, nil)
	_, err := res.DiscoverHTTPS(t.Context(), host, 8443, nil)
	if DiscoveryFailure(err) != DiscoveryFailureNODATA {
		t.Errorf("error = %v, want NODATA", err)
	}
	if seen := queries(); len(seen) != 0 {
		t.Errorf("queries = %q, want none", seen)
	}
}
