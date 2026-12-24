package resolver

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestLoadSystemResolverPolicy(t *testing.T) {
	path := t.TempDir() + "/resolv.conf"
	if err := os.WriteFile(path, []byte("nameserver 192.0.2.53\noptions attempts:3 timeout:1"), 0600); err != nil {
		t.Fatal(err)
	}
	policy, err := LoadSystemResolverPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	if policy.ResolvConfPath != path || len(policy.Nameservers) != 1 || policy.Attempts != 3 || policy.Timeout != time.Second {
		t.Fatalf("policy = %+v", policy)
	}
}

func TestQuerySystemTypeRetriesAcrossNameservers(t *testing.T) {
	// A silent UDP socket as the first nameserver forces a retry to the
	// working second nameserver.
	blackHole, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blackHole.Close()

	server := newUDPTestServer(t)
	defer server.close()

	done := make(chan error, 1)
	go func() {
		query, client, err := server.readQuery()
		if err != nil {
			done <- err
			return
		}
		message, err := DecodeMessage(query)
		if err != nil {
			done <- err
			return
		}
		question := message.Questions[0]
		answer := makeRecord(question.Name, dnsTypeA, net.IPv4(192, 0, 2, 55).To4())
		_, err = server.udp.WriteToUDP(responsePacket(query, message.Header.ID, question, []Record{answer}), client)
		done <- err
	}()

	policy := SystemResolverPolicy{
		Nameservers: []string{blackHole.LocalAddr().String(), server.addr()},
		Attempts:    1,
		Timeout:     100 * time.Millisecond,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	records, metadata, err := QuerySystemTypeDetailed(ctx, policy, "example.com", dnsTypeA)
	if err != nil {
		t.Fatal(err)
	}
	if metadata.Server != server.addr() {
		t.Fatalf("responder = %q, want %q", metadata.Server, server.addr())
	}
	if metadata.Transport != TransportUDP || metadata.TCPFallback || metadata.Attempts != 2 {
		t.Fatalf("query metadata = %+v, want second UDP responder after two attempts", metadata)
	}
	if metadata.Duration < 0 {
		t.Fatalf("query metadata duration = %s, want positive duration", metadata.Duration)
	}
	if len(records) != 1 || records[0].Type != dnsTypeA {
		t.Fatalf("records = %#v, want one A record", records)
	}
	if got, want := net.IP(records[0].RData).String(), "192.0.2.55"; got != want {
		t.Fatalf("A address = %s, want %s", got, want)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestQuerySystemTypePropagatesFailedTCPFallback(t *testing.T) {
	server, tcp := newUDPAndTCPTestServer(t)
	defer server.close()
	defer tcp.Close()

	done := make(chan error, 1)
	go func() {
		query, client, err := server.readQuery()
		if err != nil {
			done <- err
			return
		}
		message, err := DecodeMessage(query)
		if err != nil {
			done <- err
			return
		}
		truncated := responsePacket(query, message.Header.ID, message.Questions[0], nil)
		_, err = server.udp.WriteToUDP(withTruncatedFlag(truncated), client)
		if err != nil {
			done <- err
			return
		}
		connection, err := tcp.AcceptTCP()
		if err != nil {
			done <- err
			return
		}
		_ = connection.Close()
		done <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, metadata, err := QuerySystemTypeDetailed(ctx, SystemResolverPolicy{
		Nameservers: []string{server.addr()},
		Attempts:    1,
		Timeout:     time.Second,
	}, "example.com", dnsTypeA)
	if err == nil || !strings.Contains(err.Error(), "DNS TCP fallback") {
		t.Fatalf("error = %v, want failed TCP fallback", err)
	}
	if !metadata.TCPFallback {
		t.Fatal("fallback = false, want attempted TCP fallback")
	}
	if metadata.Server != server.addr() {
		t.Fatalf("responder = %q, want %q after failed fallback", metadata.Server, server.addr())
	}
	if metadata.Attempts != 1 || metadata.Duration < 0 {
		t.Fatalf("query metadata = %+v, want one attempted responder and duration", metadata)
	}

	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func withTruncatedFlag(packet []byte) []byte {
	packet = append([]byte(nil), packet...)
	flags := uint16(packet[2])<<8 | uint16(packet[3])
	flags |= 0x0200
	packet[2] = byte(flags >> 8)
	packet[3] = byte(flags)
	return packet
}

func TestQuerySystemTypeDetailedStopsAfterContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, metadata, err := QuerySystemTypeDetailed(ctx, SystemResolverPolicy{
		Nameservers: []string{"192.0.2.1:53", "192.0.2.2:53"},
		Attempts:    1,
		Timeout:     time.Second,
	}, "example.com", dnsTypeA)
	if err == nil {
		t.Fatal("error = nil, want canceled context")
	}
	if metadata.Attempts != 0 || metadata.Server != "" {
		t.Fatalf("query metadata = %+v, want no attempted or responding nameserver", metadata)
	}
}

func TestParseResolvConfSkipsMalformedNameserversAndReadsPolicy(t *testing.T) {
	policy := ParseResolvConf(strings.TrimSpace(`
# comments and malformed entries are ignored
nameserver not-an-ip
nameserver 2001:db8::1
nameserver 192.0.2.1
options rotate attempts:4 timeout:2
options attempts:0 timeout:nope
`))
	if got, want := policy.Nameservers, []string{"[2001:db8::1]:53", "192.0.2.1:53"}; len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("nameservers = %v, want %v", got, want)
	}
	if !policy.Rotate || policy.Attempts != 4 || policy.Timeout != 2*time.Second {
		t.Fatalf("policy = %+v, want rotate, attempts 4, timeout 2s", policy)
	}
}

func TestResolverDialContextUsesConfiguredLookupAndHappyEyeballs(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()

	resolver := New(Config{
		SystemLookupIPAddr: func(_ context.Context, host string) ([]net.IPAddr, error) {
			if host != "service.test" {
				return nil, net.UnknownNetworkError("unexpected system lookup")
			}
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
		},
	})
	conn, err := resolver.DialContext(context.Background(), "tcp", "service.test:"+strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	select {
	case peer := <-accepted:
		peer.Close()
	case <-time.After(time.Second):
		t.Fatal("dial did not reach the configured address")
	}
}

// writeFakeResolvectl puts a resolvectl script on PATH. The script writes
// one argument per line to the file in $FAKE_RESOLVECTL_ARGS and then prints
// output.
func writeFakeResolvectl(t *testing.T, output string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake resolvectl is a shell script")
	}
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	script := "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > \"$FAKE_RESOLVECTL_ARGS\"\n" +
		"printf '%s\\n' \"$FAKE_RESOLVECTL_OUTPUT\"\n"
	if err := os.WriteFile(filepath.Join(dir, "resolvectl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("FAKE_RESOLVECTL_ARGS", argsFile)
	t.Setenv("FAKE_RESOLVECTL_OUTPUT", output)
	return argsFile
}

func TestQuerySystemdResolvedEndsOptions(t *testing.T) {
	for _, host := range []string{"example.com", "--type=A", "-h"} {
		argsFile := writeFakeResolvectl(t, host+" IN HTTPS 1 . alpn=h2")

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		records, err := querySystemdResolved(ctx, host, dnsTypeHTTPS)
		cancel()
		if err != nil {
			t.Fatalf("querySystemdResolved(%q): %v", host, err)
		}
		if len(records) != 1 || records[0].Priority != 1 {
			t.Fatalf("records = %+v, want one record with priority 1", records)
		}
		args, err := os.ReadFile(argsFile)
		if err != nil {
			t.Fatal(err)
		}
		want := "--no-pager\n--legend=no\nquery\n--type=HTTPS\n--\n" + host + "\n"
		if string(args) != want {
			t.Fatalf("resolvectl args = %q, want %q", args, want)
		}
	}
}

func TestQuerySystemdResolvedRejectsInvalidName(t *testing.T) {
	argsFile := writeFakeResolvectl(t, "")
	if _, err := querySystemdResolved(context.Background(), "a..b", dnsTypeHTTPS); err == nil {
		t.Fatal("querySystemdResolved accepted an invalid name")
	}
	if _, err := os.Stat(argsFile); !os.IsNotExist(err) {
		t.Fatal("resolvectl ran for an invalid name")
	}
}

// startUDPResponder answers each query with an A record after delay. A
// non-zero rcode replaces the record. It returns the server address.
func startUDPResponder(t *testing.T, delay time.Duration, rcode byte) string {
	t.Helper()
	server := newUDPTestServer(t)
	t.Cleanup(server.close)
	go func() {
		for {
			query, client, err := server.readQuery()
			if err != nil {
				return
			}
			message, err := DecodeMessage(query)
			if err != nil {
				return
			}
			question := message.Questions[0]
			var answers []Record
			if rcode == 0 {
				answers = []Record{makeRecord(question.Name, dnsTypeA, []byte{192, 0, 2, 55})}
			}
			response := responsePacket(query, message.Header.ID, question, answers)
			response[3] = response[3]&0xf0 | rcode
			time.Sleep(delay)
			_, _ = server.udp.WriteToUDP(response, client)
		}
	}()
	return server.addr()
}

func TestSlowUDPServerUsesTheAvailableBudget(t *testing.T) {
	t.Parallel()
	// The server needs longer than all the retransmission intervals.
	const delay = dnsTransactionAttempts*dnsRetransmissionInterval + 500*time.Millisecond
	t.Run("caller deadline", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := lookupWireType(ctx, startUDPResponder(t, delay, 0), "example.com", dnsTypeA); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("resolver timeout", func(t *testing.T) {
		t.Parallel()
		policy := SystemResolverPolicy{
			Nameservers: []string{startUDPResponder(t, delay, 0)},
			Attempts:    dnsTransactionAttempts,
			Timeout:     30 * time.Second,
		}
		if _, _, err := QuerySystemTypeDetailed(context.Background(), policy, "example.com", dnsTypeA); err != nil {
			t.Fatal(err)
		}
	})
}

func TestQuerySystemTypeKeepsTimeForLaterNameservers(t *testing.T) {
	blackHole, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blackHole.Close()
	server := startUDPResponder(t, 0, 0)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, metadata, err := QuerySystemTypeDetailed(ctx, SystemResolverPolicy{
		Nameservers: []string{blackHole.LocalAddr().String(), server},
		Attempts:    1,
		Timeout:     30 * time.Second,
	}, "example.com", dnsTypeA)
	if err != nil || metadata.Server != server {
		t.Fatalf("responder = %q, error = %v; want %q", metadata.Server, err, server)
	}
}

func TestQuerySystemTypeReportsTransportOfResponder(t *testing.T) {
	truncating, tcp := newUDPAndTCPTestServer(t)
	defer truncating.close()
	_ = tcp.Close() // The TCP fallback fails.
	go func() {
		query, client, err := truncating.readQuery()
		if err != nil {
			return
		}
		message, err := DecodeMessage(query)
		if err != nil {
			return
		}
		response := responsePacket(query, message.Header.ID, message.Questions[0], nil)
		_, _ = truncating.udp.WriteToUDP(withTruncatedFlag(response), client)
	}()
	server := startUDPResponder(t, 0, 0)

	_, metadata, err := QuerySystemTypeDetailed(t.Context(), SystemResolverPolicy{
		Nameservers: []string{truncating.addr(), server},
		Attempts:    1,
		Timeout:     5 * time.Second,
	}, "example.com", dnsTypeA)
	if err != nil || metadata.Server != server {
		t.Fatalf("responder = %q, error = %v; want %q", metadata.Server, err, server)
	}
	if metadata.Transport != TransportUDP || !metadata.TCPFallback {
		t.Fatalf("metadata = %+v, want UDP after a TCP fallback of the first nameserver", metadata)
	}
}

func TestQuerySystemTypeFailsOverAfterServerFailure(t *testing.T) {
	for _, rcode := range []byte{rcodeServFail, rcodeNotImp, rcodeRefused} {
		t.Run(RCodeName(uint16(rcode)), func(t *testing.T) {
			broken := startUDPResponder(t, 0, rcode)
			working := startUDPResponder(t, 0, 0)
			policy := SystemResolverPolicy{Nameservers: []string{broken, working}}
			records, metadata, err := QuerySystemTypeDetailed(context.Background(), policy, "example.com", dnsTypeA)
			if err != nil || len(records) != 1 {
				t.Fatalf("records = %v, error = %v; want one record", records, err)
			}
			if metadata.Server != working || metadata.Attempts != 2 {
				t.Fatalf("metadata = %+v, want responder %q after two attempts", metadata, working)
			}

			// Without a working nameserver, the last failure is the result.
			policy.Nameservers = []string{startUDPResponder(t, 0, rcodeServFail), broken}
			_, _, err = QuerySystemTypeDetailed(context.Background(), policy, "example.com", dnsTypeA)
			var response *RCodeError
			if !errors.As(err, &response) || response.Code != uint16(rcode) {
				t.Fatalf("error = %v, want %s", err, RCodeName(uint16(rcode)))
			}
		})
	}
}

func TestQuerySystemTypeDoesNotFailOverAfterNXDOMAIN(t *testing.T) {
	policy := SystemResolverPolicy{Nameservers: []string{
		startUDPResponder(t, 0, rcodeNXDomain), startUDPResponder(t, 0, 0),
	}}
	_, metadata, err := QuerySystemTypeDetailed(context.Background(), policy, "example.com", dnsTypeA)
	var response *RCodeError
	if !errors.As(err, &response) || response.Code != rcodeNXDomain || metadata.Attempts != 1 {
		t.Fatalf("metadata = %+v, error = %v; want NXDOMAIN from the first nameserver", metadata, err)
	}
}

func TestParseResolvConfKeepsNameserverZone(t *testing.T) {
	policy := ParseResolvConf("nameserver fe80::1%eth0\nnameserver ::ffff:192.0.2.1\n")
	if want := []string{"[fe80::1%eth0]:53", "192.0.2.1:53"}; !slices.Equal(policy.Nameservers, want) {
		t.Fatalf("nameservers = %q, want %q", policy.Nameservers, want)
	}
}
