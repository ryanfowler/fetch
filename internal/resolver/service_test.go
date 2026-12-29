package resolver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestResolveHTTPSFollowsAliasesAndUsesServiceTarget(t *testing.T) {
	queries := make([]string, 0, 4)
	owner := func(value string) Name {
		name, err := ParseName(value)
		if err != nil {
			t.Fatal(err)
		}
		return name
	}
	aliasOwner := owner("example.com")
	aliasTarget := owner("alias.example.com")
	answers := map[string][]Record{
		"example.com.":       {{Owner: aliasOwner, Type: dnsTypeHTTPS, Class: 1, TTL: 30, TTLPresent: true, RData: svcbRData(0, []string{"alias", "example", "com"})}},
		"alias.example.com.": {{Owner: aliasTarget, Type: dnsTypeHTTPS, Class: 1, TTL: 20, TTLPresent: true, RData: svcbRData(1, []string{"edge", "example", "net"}, svcbParam(svcParamPort, []byte{0x1f, 0x90}), svcbParam(svcParamIPv4Hint, []byte{192, 0, 2, 1}))}},
	}
	addressCalls := make([]string, 0, 2)
	result, err := ResolveHTTPS(context.Background(), "example.com", func(_ context.Context, name string) ([]Record, error) {
		queries = append(queries, name)
		return answers[name], nil
	}, func(_ context.Context, name string) ([]net.IPAddr, error) {
		addressCalls = append(addressCalls, name)
		return []net.IPAddr{{IP: net.ParseIP("198.51.100.7")}}, nil
	}, ServiceDiscoveryOptions{RandomInt: func(int) int { return 0 }})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(queries, ","), "example.com.,alias.example.com."; got != want {
		t.Fatalf("HTTPS queries = %q, want %q", got, want)
	}
	if len(addressCalls) != 1 || addressCalls[0] != "edge.example.net." {
		t.Fatalf("address queries = %v, want only service target", addressCalls)
	}
	if result.EffectiveTarget.String() != "alias.example.com." || len(result.Candidates) != 1 {
		t.Fatalf("discovery = %#v", result)
	}
	candidate := result.Candidates[0]
	if candidate.TargetName.String() != "edge.example.net." || candidate.Port != 8080 {
		t.Fatalf("candidate target/port = %s/%d", candidate.TargetName, candidate.Port)
	}
	if len(candidate.Addresses) != 2 || candidate.Addresses[0].IP.String() != "192.0.2.1" || candidate.Addresses[1].IP.String() != "198.51.100.7" {
		t.Fatalf("candidate addresses = %v", candidate.Addresses)
	}
	if result.TTL != 20 || !result.TTLPresent || candidate.TTL != 20 {
		t.Fatalf("TTL = result %d/%v candidate %d", result.TTL, result.TTLPresent, candidate.TTL)
	}
}

func TestResolveHTTPSAliasLoopFallsBackToOrigin(t *testing.T) {
	one, _ := ParseName("one.example")
	two, _ := ParseName("two.example")
	answers := map[string][]Record{
		"one.example.": {{Owner: one, Type: dnsTypeHTTPS, Class: 1, RData: svcbRData(0, []string{"two", "example"})}},
		"two.example.": {{Owner: two, Type: dnsTypeHTTPS, Class: 1, RData: svcbRData(0, []string{"one", "example"})}},
	}
	result, err := ResolveHTTPS(context.Background(), "one.example", func(_ context.Context, name string) ([]Record, error) {
		return answers[name], nil
	}, nil, ServiceDiscoveryOptions{})
	if err != nil || len(result.Candidates) != 0 || result.EffectiveTarget.String() != "one.example." {
		t.Fatalf("result = %#v, err = %v", result, err)
	}
}

func TestResolveHTTPSRootTargets(t *testing.T) {
	origin, _ := ParseName("origin.example")
	serviceOwner, _ := ParseName("service.example")
	answers := map[string][]Record{
		"origin.example.":  {{Owner: origin, Type: dnsTypeHTTPS, Class: 1, RData: svcbRData(0, []string{"service", "example"})}},
		"service.example.": {{Owner: serviceOwner, Type: dnsTypeHTTPS, Class: 1, RData: svcbRData(1, nil)}},
	}
	var lookedUp string
	result, err := ResolveHTTPS(context.Background(), "origin.example", func(_ context.Context, name string) ([]Record, error) {
		return answers[name], nil
	}, func(_ context.Context, name string) ([]net.IPAddr, error) {
		lookedUp = name
		return []net.IPAddr{{IP: net.ParseIP("203.0.113.4")}}, nil
	}, ServiceDiscoveryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if lookedUp != "service.example." || result.Candidates[0].TargetName.String() != lookedUp {
		t.Fatalf("lookup target = %q, candidate = %s", lookedUp, result.Candidates[0].TargetName)
	}

	unavailable := []Record{{Owner: origin, Type: dnsTypeHTTPS, Class: 1, RData: svcbRData(0, nil)}}
	result, err = ResolveHTTPS(context.Background(), "origin.example", func(context.Context, string) ([]Record, error) {
		return unavailable, nil
	}, nil, ServiceDiscoveryOptions{})
	if err != nil || len(result.Candidates) != 0 {
		t.Fatalf("root AliasMode result = %#v, err = %v", result, err)
	}
}

func TestResolveHTTPSDelayedTargetSupplementsHints(t *testing.T) {
	origin, _ := ParseName("origin.example")
	answers := []Record{{Owner: origin, Type: dnsTypeHTTPS, Class: 1, RData: svcbRData(1, []string{"service", "example"}, svcbParam(svcParamIPv4Hint, []byte{192, 0, 2, 1}))}}
	result, err := ResolveHTTPS(context.Background(), "origin.example", func(context.Context, string) ([]Record, error) {
		return answers, nil
	}, func(ctx context.Context, _ string) ([]net.IPAddr, error) {
		select {
		case <-time.After(20 * time.Millisecond):
			return []net.IPAddr{{IP: net.ParseIP("198.51.100.2")}}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}, ServiceDiscoveryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := result.Candidates[0].Addresses; len(got) != 2 {
		t.Fatalf("addresses = %v, want hint and delayed target address", got)
	}
}

func TestDiscoverServiceLimitsTimeOfStreamQueries(t *testing.T) {
	plaintext := &Endpoint{Transport: TransportTCP, ConnectHost: "192.0.2.1", Port: 53}
	verified := &Endpoint{Transport: TransportTLS, ConnectHost: "192.0.2.1", Port: 853, TLSServerName: "192.0.2.1", VerifyTLS: true, Security: SecurityVerifiedEncrypted}
	for _, test := range []struct {
		name      string
		endpoint  *Endpoint
		timeout   time.Duration // of the caller; zero for none
		cancel    time.Duration // time until the caller cancels; zero for never
		want      error
		elapsed   time.Duration
		kind      DiscoveryFailureKind
		downgrade bool
	}{
		// The internal limit is a transport failure of the resolver.
		{name: "limit", endpoint: plaintext, want: context.DeadlineExceeded, elapsed: dnsTransactionTimeout, kind: DiscoveryFailureUnauthenticated, downgrade: true},
		{name: "limit of verified resolver", endpoint: verified, want: context.DeadlineExceeded, elapsed: dnsTransactionTimeout, kind: DiscoveryFailureAuthenticated},
		{name: "limit before caller deadline", endpoint: plaintext, timeout: time.Minute, want: context.DeadlineExceeded, elapsed: dnsTransactionTimeout, kind: DiscoveryFailureUnauthenticated, downgrade: true},
		// The end of the caller's context is not.
		{name: "caller deadline", endpoint: plaintext, timeout: time.Second, want: context.DeadlineExceeded, elapsed: time.Second},
		{name: "caller deadline with verified resolver", endpoint: verified, timeout: time.Second, want: context.DeadlineExceeded, elapsed: time.Second},
		{name: "caller cancellation", endpoint: plaintext, cancel: time.Second, want: context.Canceled, elapsed: time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// The server accepts the connection and never answers.
				res := New(Config{
					Endpoint: test.endpoint,
					DialContext: func(context.Context, string, string) (net.Conn, error) {
						client, server := net.Pipe()
						go func() { _, _ = io.Copy(io.Discard, server) }()
						t.Cleanup(func() { _ = server.Close() })
						return client, nil
					},
				})
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if test.timeout > 0 {
					ctx, cancel = context.WithTimeout(ctx, test.timeout)
					defer cancel()
				}
				if test.cancel > 0 {
					time.AfterFunc(test.cancel, cancel)
				}
				started := time.Now()
				_, err := res.DiscoverHTTPS(ctx, "example.com", 443, nil)
				if !errors.Is(err, test.want) {
					t.Errorf("error = %v, want %v", err, test.want)
				}
				if DiscoveryFailure(err) != test.kind || MayDowngrade(err) != test.downgrade {
					t.Errorf("kind = %d, may downgrade = %t, want %d, %t", DiscoveryFailure(err), MayDowngrade(err), test.kind, test.downgrade)
				}
				if elapsed := time.Since(started); elapsed != test.elapsed {
					t.Errorf("discovery took %s, want %s", elapsed, test.elapsed)
				}
			})
		})
	}
}

// Address hints stay usable when the address lookup reaches its own limit.
func TestResolveHTTPSKeepsHintsAfterAddressLookupLimit(t *testing.T) {
	answers := []Record{{Owner: mustName(t, "origin.example"), Type: dnsTypeHTTPS, Class: 1, RData: svcbRData(1, nil, svcbParam(svcParamIPv4Hint, []byte{192, 0, 2, 1}))}}
	records := func(context.Context, string) ([]Record, error) { return answers, nil }
	addresses := func(context.Context, string) ([]net.IPAddr, error) { return nil, context.DeadlineExceeded }
	result, err := ResolveHTTPS(t.Context(), "origin.example", records, addresses, ServiceDiscoveryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Candidates) != 1 || len(result.Candidates[0].Addresses) != 1 {
		t.Fatalf("candidates = %+v, want one with the hint address", result.Candidates)
	}
}

func TestDiscoveryDowngradePolicy(t *testing.T) {
	for _, test := range []struct {
		name          string
		err           error
		authenticated bool
		kind          DiscoveryFailureKind
		want          bool
	}{
		{"nodata", errDNSNoData, false, DiscoveryFailureNODATA, true},
		{"nxdomain", &RCodeError{Prefix: "DNS response", Code: rcodeNXDomain}, false, DiscoveryFailureNXDOMAIN, true},
		{"authenticated nxdomain", fmt.Errorf("query: %w", &RCodeError{Prefix: "DoH response", Code: rcodeNXDomain}), true, DiscoveryFailureNXDOMAIN, true},
		{"servfail", &RCodeError{Prefix: "DNS response", Code: 2}, false, DiscoveryFailureUnauthenticated, true},
		{"no addresses", errNoAddresses, false, DiscoveryFailureNODATA, true},
		{"system not found", &net.DNSError{Err: "no such host", Name: "x.example", IsNotFound: true}, false, DiscoveryFailureNXDOMAIN, true},
		{"unauthenticated", errors.New("resolver timed out"), false, DiscoveryFailureUnauthenticated, true},
		{"authenticated", &DiscoveryError{Kind: DiscoveryFailureAuthenticated, Err: errors.New("malformed HTTPS RRset")}, true, DiscoveryFailureAuthenticated, false},
		// A message that only mentions NXDOMAIN or NODATA, for example
		// through a queried name, is not a DNS answer.
		{"text only", errors.New(`Post "https://dns.example/dns-query?name=nxdomain.nodata.example": EOF`), true, DiscoveryFailureAuthenticated, false},
		// A forged NXDOMAIN for the resolver's own name must not allow a
		// downgrade of an authenticated resolver.
		{"bootstrap nxdomain", &url.Error{Op: "Post", URL: "https://dns.example/dns-query", Err: &bootstrapError{server: `DoH endpoint "dns.example"`, err: &net.DNSError{Err: "no such host", Name: "dns.example", IsNotFound: true}}}, true, DiscoveryFailureAuthenticated, false},
		{"bootstrap rcode", &bootstrapError{server: `DoH endpoint "dns.example"`, err: &RCodeError{Prefix: "DNS response", Code: rcodeNXDomain}}, true, DiscoveryFailureAuthenticated, false},
		{"authenticated system not found", &net.DNSError{Err: "no such host", Name: "x.example", IsNotFound: true}, true, DiscoveryFailureAuthenticated, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			wrapped := classifyDiscoveryError(t.Context(), test.err, test.authenticated)
			if DiscoveryFailure(wrapped) != test.kind || MayDowngrade(wrapped) != test.want {
				t.Fatalf("classified = %v/%v, want %v/%v", DiscoveryFailure(wrapped), MayDowngrade(wrapped), test.kind, test.want)
			}
		})
	}
}

func TestResolveHTTPSAuthenticatedAddressFailureDoesNotDowngradeWithHints(t *testing.T) {
	origin, _ := ParseName("origin.example")
	answers := []Record{{Owner: origin, Type: dnsTypeHTTPS, Class: 1, RData: svcbRData(1, []string{"service", "example"}, svcbParam(svcParamIPv4Hint, []byte{192, 0, 2, 1}))}}
	result, err := ResolveHTTPS(context.Background(), "origin.example", func(context.Context, string) ([]Record, error) {
		return answers, nil
	}, func(context.Context, string) ([]net.IPAddr, error) {
		return nil, errors.New("address lookup failed")
	}, ServiceDiscoveryOptions{Authenticated: true})
	if err == nil || DiscoveryFailure(err) != DiscoveryFailureAuthenticated || MayDowngrade(err) {
		t.Fatalf("err = %v, kind = %v, may downgrade = %v", err, DiscoveryFailure(err), MayDowngrade(err))
	}
	if len(result.Candidates) != 0 {
		t.Fatalf("candidates = %v, want no fallback candidate", result.Candidates)
	}
}

func TestResolveHTTPSDoesNotResolveOriginForDifferentServiceTarget(t *testing.T) {
	origin, _ := ParseName("origin.example")
	answers := []Record{{Owner: origin, Type: dnsTypeHTTPS, Class: 1, RData: svcbRData(1, []string{"service", "example"})}}
	var lookedUp string
	result, err := ResolveHTTPS(context.Background(), "origin.example", func(_ context.Context, _ string) ([]Record, error) {
		return answers, nil
	}, func(_ context.Context, name string) ([]net.IPAddr, error) {
		lookedUp = name
		return []net.IPAddr{{IP: net.ParseIP("203.0.113.4")}}, nil
	}, ServiceDiscoveryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if lookedUp != "service.example." || result.Candidates[0].TargetName.String() != lookedUp {
		t.Fatalf("lookup target = %q, candidate = %s", lookedUp, result.Candidates[0].TargetName)
	}
}

func TestResolveHTTPSSkipsServicesWithoutAddresses(t *testing.T) {
	origin, _ := ParseName("origin.example")
	record := func(priority uint16, target string) Record {
		return Record{Owner: origin, Type: dnsTypeHTTPS, Class: 1, RData: svcbRData(priority, []string{target, "example"})}
	}
	notFound := &RCodeError{Prefix: "DNS response", Code: rcodeNXDomain}
	serverFailure := &RCodeError{Prefix: "DNS response", Code: 2}
	for _, test := range []struct {
		name          string
		failures      map[string]error
		authenticated bool
		want          []string
		wantErr       error
	}{
		{name: "first", failures: map[string]error{"a.example.": notFound}, want: []string{"b.example."}},
		{name: "last", failures: map[string]error{"b.example.": notFound}, want: []string{"a.example."}},
		{name: "last, unverified server failure", failures: map[string]error{"b.example.": serverFailure}, want: []string{"a.example."}},
		{name: "last, verified not found", failures: map[string]error{"b.example.": notFound}, authenticated: true, want: []string{"a.example."}},
		{name: "last, verified server failure", failures: map[string]error{"b.example.": serverFailure}, authenticated: true, want: []string{"a.example."}, wantErr: serverFailure},
		{name: "last, canceled", failures: map[string]error{"b.example.": context.Canceled}, want: []string{"a.example."}, wantErr: context.Canceled},
		{name: "all", failures: map[string]error{"a.example.": notFound, "b.example.": serverFailure}, wantErr: notFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			result, err := ResolveHTTPS(ctx, "origin.example", func(context.Context, string) ([]Record, error) {
				return []Record{record(1, "a"), record(2, "b")}, nil
			}, func(_ context.Context, name string) ([]net.IPAddr, error) {
				if err := test.failures[name]; err != nil {
					if err == context.Canceled {
						cancel()
					}
					return nil, err
				}
				return []net.IPAddr{{IP: net.ParseIP("203.0.113.4")}}, nil
			}, ServiceDiscoveryOptions{Authenticated: test.authenticated})
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("err = %v, want %v", err, test.wantErr)
			}
			var got []string
			for _, candidate := range result.Candidates {
				got = append(got, candidate.TargetName.String())
			}
			if !slices.Equal(got, test.want) {
				t.Fatalf("candidates = %v, want %v", got, test.want)
			}
		})
	}
}
