package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/ryanfowler/fetch/internal/core"
	"github.com/ryanfowler/fetch/internal/resolver"
)

const (
	// automaticH3CacheLimit bounds the in-process cache. Persistent storage is
	// deliberately left to the resolver-scoped cache implementation.
	automaticH3CacheLimit         = 4
	automaticH3OriginLimit        = 1024
	automaticTransportOriginLimit = 64
	cachedH3Grace                 = 20 * time.Millisecond
	// altSvcCloseWait bounds how long Close waits for Alt-Svc updates that
	// still resolve an address.
	altSvcCloseWait = 50 * time.Millisecond
)

// automaticHTTP3Transport starts TCP setup and HTTPS-record discovery
// together. It only sends the request after one complete TCP/TLS or QUIC/H3
// setup has won, so a raced request is never sent twice.
type automaticHTTP3Transport struct {
	fallback              *http.Transport
	resolver              *resolver.Resolver
	dialer                *ResolverDialer
	tlsConfig             *tls.Config
	ech                   core.ECHMode
	connectLimit          time.Duration
	cache                 *automaticH3Cache
	persistent            *persistentH3Cache
	mu                    sync.Mutex
	tcpTransports         map[string]*http.Transport
	h3Transports          map[string]automaticH3RoundTripper
	h3TransportCandidates map[string]automaticH3Candidate
	h3Packets             map[string]net.PacketConn
	tcpOriginAddrs        map[string][]net.IPAddr // resolved for the latest connection of each TCP transport
	h3TransportStates     map[automaticH3RoundTripper]*automaticH3TransportState
	transportLastUsed     map[string]time.Time
	altSvcSlots           chan struct{}
	altSvcClose           sync.Once
}

type automaticH3RoundTripper interface {
	h3RoundTripper
	Close() error
	CloseIdleConnections()
}

type automaticH3TransportState struct {
	active   int
	evicted  bool
	closed   bool
	packet   net.PacketConn
	lastUsed time.Time
}

type automaticH3Close struct {
	transport automaticH3RoundTripper
	packet    net.PacketConn
}

func newAutomaticHTTP3Transport(fallback *http.Transport, res *resolver.Resolver, connectTimeout time.Duration, tlsConfig *tls.Config, echMode core.ECHMode) http.RoundTripper {
	persistent := newPersistentH3Cache()
	return &automaticHTTP3Transport{
		fallback:              fallback,
		resolver:              res,
		dialer:                NewResolverDialer(res, connectTimeout),
		tlsConfig:             tlsConfig,
		ech:                   echMode,
		connectLimit:          connectTimeout,
		cache:                 newAutomaticH3CacheWithPersistent(persistent),
		persistent:            persistent,
		tcpTransports:         make(map[string]*http.Transport),
		h3Transports:          make(map[string]automaticH3RoundTripper),
		h3TransportCandidates: make(map[string]automaticH3Candidate),
		h3Packets:             make(map[string]net.PacketConn),
		tcpOriginAddrs:        make(map[string][]net.IPAddr),
		h3TransportStates:     make(map[automaticH3RoundTripper]*automaticH3TransportState),
		transportLastUsed:     make(map[string]time.Time),
		altSvcSlots:           make(chan struct{}, 8),
	}
}

func (t *automaticHTTP3Transport) CloseIdleConnections() {
	if t == nil {
		return
	}
	t.mu.Lock()
	tcp := make([]*http.Transport, 0, len(t.tcpTransports))
	h3 := make([]automaticH3RoundTripper, 0, len(t.h3Transports))
	for _, transport := range t.tcpTransports {
		tcp = append(tcp, transport)
	}
	for _, transport := range t.h3Transports {
		h3 = append(h3, transport)
	}
	t.mu.Unlock()
	if t.fallback != nil {
		t.fallback.CloseIdleConnections()
	}
	for _, transport := range tcp {
		transport.CloseIdleConnections()
	}
	for _, transport := range h3 {
		transport.CloseIdleConnections()
	}
}

func (t *automaticHTTP3Transport) Close() error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	if t.h3TransportStates == nil {
		t.h3TransportStates = make(map[automaticH3RoundTripper]*automaticH3TransportState)
	}
	for key, transport := range t.h3Transports {
		state := t.h3TransportStates[transport]
		if state == nil {
			state = &automaticH3TransportState{}
			t.h3TransportStates[transport] = state
		}
		if state.packet == nil {
			state.packet = t.h3Packets[key]
		}
	}
	var closeH3 []automaticH3Close
	for transport, state := range t.h3TransportStates {
		state.evicted = true
		if state.active == 0 && !state.closed {
			state.closed = true
			closeH3 = append(closeH3, automaticH3Close{transport: transport, packet: state.packet})
			delete(t.h3TransportStates, transport)
		}
	}
	for key := range t.h3Transports {
		delete(t.h3Transports, key)
		delete(t.h3TransportCandidates, key)
		delete(t.h3Packets, key)
		delete(t.transportLastUsed, key)
	}
	t.h3Packets = make(map[string]net.PacketConn)
	tcp := make([]*http.Transport, 0, len(t.tcpTransports))
	for _, transport := range t.tcpTransports {
		tcp = append(tcp, transport)
	}
	t.tcpTransports = make(map[string]*http.Transport)
	t.tcpOriginAddrs = make(map[string][]net.IPAddr)
	t.transportLastUsed = make(map[string]time.Time)
	t.mu.Unlock()
	if t.fallback != nil {
		t.fallback.CloseIdleConnections()
	}
	for _, transport := range tcp {
		transport.CloseIdleConnections()
	}
	var firstErr error
	for _, closeH3 := range closeH3 {
		if err := closeH3Transport(closeH3); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	t.altSvcClose.Do(t.waitAltSvc)
	if t.persistent != nil {
		t.persistent.close()
	}
	return firstErr
}

type automaticH3Cache struct {
	mu         sync.Mutex
	entries    map[string][]automaticH3Candidate
	loaded     map[string]bool
	versions   map[string]uint64
	dirty      map[string]bool
	persistent *persistentH3Cache
}

type automaticH3Candidate struct {
	host      string
	port      uint16
	ech       []byte
	addresses []net.IPAddr
	expires   time.Time
	source    h3CandidateSource
	priority  uint16
	learned   time.Time
	lastUsed  time.Time
}

type h3CandidateSource uint8

const (
	h3SourceDNS h3CandidateSource = iota + 1
	h3SourceAltSvc
)

func newAutomaticH3Cache() *automaticH3Cache {
	return newAutomaticH3CacheWithPersistent(nil)
}

func newAutomaticH3CacheWithPersistent(persistent *persistentH3Cache) *automaticH3Cache {
	return &automaticH3Cache{
		entries:    make(map[string][]automaticH3Candidate),
		loaded:     make(map[string]bool),
		versions:   make(map[string]uint64),
		dirty:      make(map[string]bool),
		persistent: persistent,
	}
}

func (c *automaticH3Cache) get(key string, now time.Time) []automaticH3Candidate {
	if c == nil {
		return nil
	}
	var loaded []automaticH3Candidate
	var loadVersion uint64
	localDirty := false
	shouldLoad := false
	c.mu.Lock()
	if c.persistent != nil && !c.loaded[key] {
		shouldLoad = true
		loadVersion = c.versions[key]
		localDirty = c.dirty[key]
	}
	c.mu.Unlock()
	if shouldLoad {
		loaded = c.persistent.load(key, now)
	}

	c.mu.Lock()
	if shouldLoad && !c.loaded[key] {
		// A local discovery or Alt-Svc update wins over a disk snapshot that
		// was started earlier. Do not overwrite newer in-memory state.
		if !localDirty && c.versions[key] == loadVersion && !c.dirty[key] {
			c.entries[key] = loaded
		}
		c.loaded[key] = true
	}
	values := c.entries[key]
	out := make([]automaticH3Candidate, 0, len(values))
	kept := values[:0]
	touch := false
	for _, value := range values {
		if !value.expires.IsZero() && !now.Before(value.expires) {
			continue
		}
		if !value.learned.IsZero() && !now.Before(value.learned.Add(h3CacheMaxAge)) {
			continue
		}
		value.addresses = append([]net.IPAddr(nil), value.addresses...)
		if value.lastUsed.IsZero() || now.Sub(value.lastUsed) >= h3CacheTouchInterval {
			value.lastUsed = now
			touch = true
		}
		out = append(out, value)
		kept = append(kept, value)
	}
	if touch && c.persistent != nil {
		c.persistent.touch(key, out)
	}
	if len(kept) == 0 {
		delete(c.entries, key)
	} else {
		c.entries[key] = kept
	}
	c.mu.Unlock()
	return out
}

func (c *automaticH3Cache) replaceDNS(key string, values []automaticH3Candidate) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.versions[key]++
	c.dirty[key] = true
	old := c.entries[key]
	alts := make([]automaticH3Candidate, 0, len(old))
	for _, value := range old {
		if value.source == h3SourceAltSvc {
			alts = append(alts, value)
		}
	}
	for i := range values {
		if values[i].learned.IsZero() {
			values[i].learned = time.Now()
		}
	}
	c.entries[key] = append(alts, cloneH3Candidates(values)...)
	if c.persistent != nil {
		c.persistent.replaceDNS(key, c.entries[key])
	}
	if len(c.entries[key]) == 0 {
		delete(c.entries, key)
		return
	}
	c.trimLocked(key)
}

func (c *automaticH3Cache) addAltSvc(key string, value automaticH3Candidate) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entries := c.entries[key]
	if value.port == 0 {
		return
	}
	c.versions[key]++
	c.dirty[key] = true
	if !value.expires.IsZero() && !value.expires.After(time.Now()) {
		values := entries[:0]
		for _, existing := range entries {
			if existing.source == h3SourceAltSvc && existing.host == value.host && existing.port == value.port {
				continue
			}
			values = append(values, existing)
		}
		if len(values) == 0 {
			delete(c.entries, key)
		} else {
			c.entries[key] = values
		}
		if c.persistent != nil {
			c.persistent.remove(key, value, false)
		}
		return
	}
	for i := range entries {
		if entries[i].source == h3SourceAltSvc && entries[i].host == value.host && entries[i].port == value.port {
			if value.learned.IsZero() {
				value.learned = time.Now()
			}
			entries[i] = value
			c.entries[key] = entries
			if c.persistent != nil {
				c.persistent.addAltSvc(key, value)
			}
			return
		}
	}
	if value.learned.IsZero() {
		value.learned = time.Now()
	}
	insertAt := len(entries)
	for i, existing := range entries {
		if existing.source == h3SourceDNS {
			insertAt = i
			break
		}
	}
	entries = append(entries, automaticH3Candidate{})
	copy(entries[insertAt+1:], entries[insertAt:])
	entries[insertAt] = value
	c.entries[key] = entries
	c.trimLocked(key)
	if c.persistent != nil {
		c.persistent.addAltSvc(key, value)
	}
}

func (c *automaticH3Cache) clearAltSvc(key string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.versions[key]++
	c.dirty[key] = true
	values := c.entries[key][:0]
	for _, value := range c.entries[key] {
		if value.source != h3SourceAltSvc {
			values = append(values, value)
		}
	}
	if len(values) == 0 {
		delete(c.entries, key)
	} else {
		c.entries[key] = values
	}
	if c.persistent != nil {
		c.persistent.clearAltSvc(key)
	}
}

func (c *automaticH3Cache) remove(value automaticH3Candidate, key string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.versions[key]++
	c.dirty[key] = true
	values := c.entries[key][:0]
	for _, existing := range c.entries[key] {
		if h3CandidateMatches(existing, value, true) {
			continue
		}
		values = append(values, existing)
	}
	if len(values) == 0 {
		delete(c.entries, key)
	} else {
		c.entries[key] = values
	}
	if c.persistent != nil {
		c.persistent.remove(key, value, true)
	}
}

func h3CandidateMatches(existing, value automaticH3Candidate, generation bool) bool {
	if existing.source != value.source || existing.host != value.host || existing.port != value.port {
		return false
	}
	if generation && !value.learned.IsZero() && !existing.learned.IsZero() && !existing.learned.Equal(value.learned) {
		return false
	}
	return true
}

func (c *automaticH3Cache) trimLocked(key string) {
	c.entries[key] = selectH3Candidates(c.entries[key])
	if len(c.entries) > automaticH3OriginLimit {
		for existing := range c.entries {
			if existing != key {
				delete(c.entries, existing)
				delete(c.loaded, existing)
				delete(c.versions, existing)
				delete(c.dirty, existing)
				break
			}
		}
	}
}

func selectH3Candidates(values []automaticH3Candidate) []automaticH3Candidate {
	out := cloneH3Candidates(values)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].source != out[j].source {
			return out[i].source == h3SourceAltSvc
		}
		if out[i].source == h3SourceDNS && out[i].priority != out[j].priority {
			return out[i].priority < out[j].priority
		}
		return out[i].learned.After(out[j].learned)
	})
	if len(out) > automaticH3CacheLimit {
		out = out[:automaticH3CacheLimit]
	}
	return out
}

func cloneH3Candidates(values []automaticH3Candidate) []automaticH3Candidate {
	out := make([]automaticH3Candidate, len(values))
	copy(out, values)
	for i := range out {
		out[i].addresses = append([]net.IPAddr(nil), out[i].addresses...)
	}
	return out
}

func (t *automaticHTTP3Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil {
		return t.fallback.RoundTrip(req)
	}
	if req.URL != nil {
		// DNS, TLS, static addresses, and cache keys must all use the ASCII
		// host name. The response keeps the request of the caller.
		if host := core.ASCIIHost(req.URL.Hostname()); host != req.URL.Hostname() {
			asciiURL := *req.URL
			asciiURL.Host = host
			if port := req.URL.Port(); port != "" {
				asciiURL.Host = net.JoinHostPort(host, port)
			}
			asciiReq := req.WithContext(req.Context())
			asciiReq.URL = &asciiURL
			resp, err := t.RoundTrip(asciiReq)
			if resp != nil {
				resp.Request = req
			}
			return resp, err
		}
	}
	proxy, err := ProxyForURL(nil, req.URL)
	if err != nil {
		return nil, err
	}
	// The fallback transport is the same HTTP transport used by the ordinary
	// environment-proxy path. Annotate its request before any fallback so its
	// dialer uses this request's proxy selection.
	ctx := context.WithValue(req.Context(), selectedProxyContextKey{}, proxy)
	req = req.WithContext(ctx)
	if req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https") {
		return t.fallback.RoundTrip(req)
	}
	if proxy != nil {
		return t.fallback.RoundTrip(req)
	}
	if net.ParseIP(req.URL.Hostname()) != nil {
		return t.fallback.RoundTrip(req)
	}

	key := automaticH3CacheKey(req.URL, t.resolver)
	t.mu.Lock()
	h3Transport := t.h3Transports[key]
	tcpTransport := t.tcpTransports[key]
	if h3Transport != nil {
		t.acquireH3TransportLocked(key, h3Transport)
	} else if tcpTransport != nil {
		t.transportLastUsed[key] = time.Now()
	}
	t.mu.Unlock()
	if h3Transport != nil {
		resp, err := roundTripHTTP3WithDone(h3Transport, req, func() { t.releaseH3Transport(h3Transport) })
		if err == nil {
			t.scheduleAltSvc(req.URL, nil, resp.Header.Get("Alt-Svc"))
			return resp, nil
		}
		t.mu.Lock()
		candidate := t.h3TransportCandidates[key]
		t.mu.Unlock()
		var bodyErr *HTTP3RequestBodyError
		if errors.As(err, &bodyErr) || (req != nil && req.Context().Err() != nil) {
			return nil, err
		}
		t.removeH3Transport(key, h3Transport)
		if candidate.port != 0 && !suppressH3Candidate(req, err) {
			t.cache.remove(candidate, key)
		}
		if !automaticRequestCanFallback(req) {
			return nil, err
		}
		retryReq, replayErr := replayAutomaticRequest(req)
		if replayErr != nil {
			return nil, replayErr
		}
		return t.RoundTrip(retryReq)
	}
	if tcpTransport != nil && (t.ech == core.ECHUnknown || t.ech == core.ECHOff) {
		resp, err := tcpTransport.RoundTrip(req)
		if resp != nil {
			// The request can replace the connection and its addresses.
			t.mu.Lock()
			tcpAddrs := t.tcpOriginAddrs[key]
			t.mu.Unlock()
			t.scheduleAltSvc(req.URL, tcpAddrs, resp.Header.Get("Alt-Svc"))
		}
		return resp, err
	}
	if tcpTransport != nil {
		// ECH configurations are DNS-scoped and may change between
		// connections. Do not let a long-lived automatic TCP transport reuse
		// a stale decision for a later request.
		t.mu.Lock()
		if t.tcpTransports[key] == tcpTransport {
			delete(t.tcpTransports, key)
			delete(t.tcpOriginAddrs, key)
			delete(t.transportLastUsed, key)
		}
		t.mu.Unlock()
		tcpTransport.CloseIdleConnections()
	}
	prepared, err := t.prepare(req.Context(), req.URL, key)
	if err != nil {
		return nil, err
	}
	if prepared.h3 != nil {
		return t.roundTripH3(req, prepared, key)
	}
	return t.roundTripTCP(req, prepared, key)
}

type preparedAutomaticConnection struct {
	tcp           net.Conn
	tcpAddrs      []net.IPAddr // resolved addresses of the origin
	h3            *quic.Conn
	packet        net.PacketConn
	candidate     automaticH3Candidate
	echCandidates []resolver.ServiceCandidate
}

type automaticPrepareResult struct {
	id            int64
	kind          string
	tcp           net.Conn
	h3            *quic.Conn
	packet        net.PacketConn
	candidate     automaticH3Candidate
	candidates    []automaticH3Candidate
	tcpAddrs      []net.IPAddr
	tcpPort       string
	echCandidates []resolver.ServiceCandidate
	// echAdvertised reports whether discovery found an ECH configuration
	// for any service of the origin, for TCP or HTTP/3.
	echAdvertised bool
	timing        DialTiming
	err           error
	cleanup       *automaticPrepareCleanup
}

type automaticPrepareCleanup struct {
	once sync.Once
	fn   func()
}

func (c *automaticPrepareCleanup) close() {
	if c != nil {
		c.once.Do(c.fn)
	}
}

type automaticPrepareRace struct {
	ctx     context.Context
	cancel  context.CancelFunc
	results chan automaticPrepareResult
	nextID  atomic.Int64
	winner  atomic.Int64
}

func newAutomaticPrepareRace(parent context.Context) *automaticPrepareRace {
	ctx, cancel := context.WithCancel(parent)
	r := &automaticPrepareRace{
		ctx:     ctx,
		cancel:  cancel,
		results: make(chan automaticPrepareResult, automaticH3CacheLimit+4),
	}
	r.winner.Store(-1)
	return r
}

func (r *automaticPrepareRace) result(kind string) automaticPrepareResult {
	return automaticPrepareResult{id: r.nextID.Add(1), kind: kind}
}

func (r *automaticPrepareRace) send(got automaticPrepareResult) {
	select {
	case r.results <- got:
		// Cancellation and a buffered send can both be ready. Check the race
		// outcome after the send so a late successful loser closes itself.
		if winner := r.winner.Load(); winner != -1 && winner != got.id {
			got.cleanup.close()
		}
	case <-r.ctx.Done():
		got.cleanup.close()
	}
}

func (r *automaticPrepareRace) selectResult(got automaticPrepareResult) {
	r.winner.Store(got.id)
}

func (r *automaticPrepareRace) finish() {
	r.winner.CompareAndSwap(-1, -2)
	r.cancel()
	winner := r.winner.Load()
	for {
		select {
		case got := <-r.results:
			if got.id != winner {
				got.cleanup.close()
			}
		default:
			return
		}
	}
}

func closeAutomaticH3Result(conn *quic.Conn, packet net.PacketConn) *automaticPrepareCleanup {
	if conn == nil && packet == nil {
		return nil
	}
	return &automaticPrepareCleanup{fn: func() {
		if conn != nil {
			_ = conn.CloseWithError(0, "HTTP/3 race cancelled")
		}
		if packet != nil {
			_ = packet.Close()
		}
	}}
}

func (t *automaticHTTP3Transport) prepare(ctx context.Context, origin *url.URL, key string) (preparedAutomaticConnection, error) {
	if t == nil || t.resolver == nil || t.dialer == nil {
		return preparedAutomaticConnection{}, errors.New("automatic HTTP/3 transport is not initialized")
	}
	connectCtx, cancel := connectContext(ctx, t.connectLimit, "automatic HTTP/3 connection")
	defer cancel()

	race := newAutomaticPrepareRace(connectCtx)
	defer race.finish()
	raceCtx := race.ctx
	innerCtx := WithoutDialTimingSelector(raceCtx)
	originPortText := originPort(origin)
	_, hasResolve, resolveErr := t.resolver.ResolveAddressOverride("tcp", origin.Hostname(), originPortText)
	if resolveErr != nil {
		return preparedAutomaticConnection{}, resolveErr
	}
	selectTiming := func(timing DialTiming) {
		if selector := dialTimingSelector(ctx); selector != nil {
			selector.ConnectionSelected(timing)
		}
	}

	go func() {
		result := race.result("tcp")
		endpoint, err := t.resolver.ResolveAddress(raceCtx, "tcp", net.JoinHostPort(origin.Hostname(), originPort(origin)))
		if err != nil {
			result.err = err
			race.send(result)
			return
		}
		cfg := t.tlsConfig.Clone()
		cfg.NextProtos = []string{"h2", "http/1.1"}
		got, err := t.dialer.Dial(innerCtx, DialRequest{
			Network:    "tcp",
			Host:       origin.Hostname(),
			Port:       originPort(origin),
			OriginHost: origin.Hostname(),
			Resolver:   t.resolver,
			Candidates: endpoint.Addrs,
			TLSConfig:  cfg,
			ALPN:       cfg.NextProtos,
			Timeout:    t.connectLimit,
		})
		if err != nil {
			result.err = err
			race.send(result)
			return
		}
		result.tcp = got.Conn
		result.tcpAddrs = endpoint.Addrs
		result.tcpPort = originPort(origin)
		result.timing = got.Timing
		result.cleanup = &automaticPrepareCleanup{fn: func() { _ = got.Conn.Close() }}
		race.send(result)
	}()

	// Loading persistent candidates is deliberately outside the request
	// goroutine. It races normal TCP and fresh discovery instead of making
	// cache I/O part of the connection hot path.
	go func() {
		result := race.result("cached")
		result.candidates = t.cache.get(key, time.Now())
		race.send(result)
	}()

	if !hasResolve {
		go func() {
			result := race.result("discovery")
			discovery, err := t.resolver.DiscoverHTTPS(raceCtx, origin.Hostname(), uint16(parsePort(originPortText)), nil)
			if err != nil {
				kind := resolver.DiscoveryFailure(err)
				if kind == resolver.DiscoveryFailureNODATA || kind == resolver.DiscoveryFailureNXDOMAIN {
					// Authenticated NODATA/NXDOMAIN is a successful fresh
					// replacement of the DNS RRset, not a transient failure.
					t.cache.replaceDNS(key, nil)
				}
				result.err = err
				race.send(result)
				return
			}
			values := make([]automaticH3Candidate, 0, len(discovery.Candidates))
			echCandidates := make([]resolver.ServiceCandidate, 0, len(discovery.Candidates))
			for _, service := range discovery.Candidates {
				if len(service.ECH) > 0 && serviceSupportsECHProtocol(service, core.HTTPDefault) {
					echCandidates = append(echCandidates, service)
				}
				if !serviceAdvertisesH3(service) || len(service.Addresses) == 0 {
					continue
				}
				values = append(values, automaticH3Candidate{
					host:      service.TargetName.String(),
					port:      service.Port,
					ech:       append([]byte(nil), service.ECH...),
					addresses: append([]net.IPAddr(nil), service.Addresses...),
					expires:   ttlExpiry(service.TTL, service.TTLPresent),
					source:    h3SourceDNS,
					priority:  service.Priority,
					learned:   time.Now(),
				})
			}
			// A successful fresh RRset replaces old DNS candidates, including an
			// authenticated NODATA result represented by an empty list.
			t.cache.replaceDNS(key, values)
			result.candidates = values
			result.echCandidates = echCandidates
			result.echAdvertised = discoveryAdvertisesECH(discovery.Candidates)
			race.send(result)
		}()
	}

	pending := 2 // TCP and persistent-cache load.
	if !hasResolve {
		pending++ // HTTPS/SVCB discovery.
	}
	var lastErr error
	var tcpErr error
	var tcpPending automaticPrepareResult
	var haveTCP bool
	// The race no longer owns a TCP result that this loop has taken from
	// it and holds while discovery runs. Close it on every return, unless
	// it is the selected result. Close runs at most once.
	defer func() {
		if haveTCP && race.winner.Load() != tcpPending.id {
			tcpPending.cleanup.close()
		}
	}()
	discoveryDone := hasResolve
	var discoveredECH []resolver.ServiceCandidate
	echEnabled := t.ech != core.ECHUnknown && t.ech != core.ECHOff
	cachedGate := cachedH3Gate{hold: echEnabled && !discoveryDone}
	dialCached := func(candidates []automaticH3Candidate) {
		for _, candidate := range candidates {
			candidate := candidate
			pending++
			go func() {
				result := race.result("h3")
				got, packet, timing, err := t.dialH3(innerCtx, origin, candidate)
				result.h3 = got
				result.packet = packet
				result.candidate = candidate
				result.timing = timing
				result.err = err
				result.cleanup = closeAutomaticH3Result(got, packet)
				race.send(result)
			}()
		}
	}
	for pending > 0 {
		select {
		case got := <-race.results:
			pending--
			switch got.kind {
			case "cached":
				// ECH=on must use a fresh, validated configuration. Cached
				// HTTP/3 alternatives are not sufficient policy evidence.
				if t.ech == core.ECHOn {
					continue
				}
				dialCached(cachedGate.offer(got.candidates))
			case "tcp":
				if got.err == nil && got.tcp != nil && echEnabled && discoveryDone {
					if len(discoveredECH) > 0 {
						got.cleanup.close()
						conn, dialErr := t.dialAutomaticECHTCP(raceCtx, origin, got.tcpAddrs, got.tcpPort, discoveredECH)
						if dialErr != nil {
							return preparedAutomaticConnection{}, dialErr
						}
						return preparedAutomaticConnection{tcp: conn, tcpAddrs: got.tcpAddrs, echCandidates: cloneServiceCandidates(discoveredECH)}, nil
					}
					if t.ech == core.ECHOn {
						got.cleanup.close()
						return preparedAutomaticConnection{}, ErrECHConfigUnavailable
					}
					selectTiming(got.timing)
					race.selectResult(got)
					return preparedAutomaticConnection{tcp: got.tcp, tcpAddrs: got.tcpAddrs}, nil
				}
				if got.err == nil && got.tcp != nil && echEnabled && !discoveryDone {
					// Keep the speculative connection until HTTPS discovery
					// completes. If a real config is found, redial with ECH;
					// otherwise auto mode may use this connection.
					if haveTCP {
						// Only one TCP dial runs, so this does not happen.
						// Do not overwrite, and so leak, the held result.
						got.cleanup.close()
						continue
					}
					tcpPending = got
					haveTCP = true
					continue
				}
				if got.err == nil && got.tcp != nil {
					selectTiming(got.timing)
					race.selectResult(got)
					return preparedAutomaticConnection{tcp: got.tcp, tcpAddrs: got.tcpAddrs}, nil
				}
				tcpErr = got.err
			case "h3":
				if t.ech == core.ECHOn {
					got.cleanup.close()
					continue
				}
				if got.err == nil && got.h3 != nil {
					selectTiming(got.timing)
					race.selectResult(got)
					return preparedAutomaticConnection{h3: got.h3, packet: got.packet, candidate: got.candidate}, nil
				}
				lastErr = got.err
				if got.err != nil {
					t.cache.remove(got.candidate, key)
				}
			case "discovery":
				discoveryDone = true
				discoveredECH = append([]resolver.ServiceCandidate(nil), got.echCandidates...)
				// Release the held cached candidates on the paths below that
				// keep racing. A path that returns the held TCP connection
				// drops them: with --ech auto, cached HTTP/3 does not race a
				// TCP connection that is already established.
				releaseCached := func() {
					dialCached(cachedGate.release(got.echAdvertised))
				}
				if got.err != nil {
					if !resolver.MayDowngrade(got.err) {
						if haveTCP {
							tcpPending.cleanup.close()
						}
						return preparedAutomaticConnection{}, got.err
					}
					lastErr = got.err
					if echEnabled && haveTCP {
						if t.ech == core.ECHOn {
							tcpPending.cleanup.close()
							return preparedAutomaticConnection{}, ErrECHConfigUnavailable
						}
						selectTiming(tcpPending.timing)
						race.selectResult(tcpPending)
						return preparedAutomaticConnection{tcp: tcpPending.tcp, tcpAddrs: tcpPending.tcpAddrs}, nil
					}
					releaseCached()
					continue
				}
				if echEnabled && haveTCP {
					if len(got.echCandidates) > 0 {
						tcpPending.cleanup.close()
						conn, dialErr := t.dialAutomaticECHTCP(raceCtx, origin, tcpPending.tcpAddrs, tcpPending.tcpPort, got.echCandidates)
						if dialErr != nil {
							return preparedAutomaticConnection{}, dialErr
						}
						return preparedAutomaticConnection{tcp: conn, tcpAddrs: tcpPending.tcpAddrs, echCandidates: cloneServiceCandidates(got.echCandidates)}, nil
					}
					if t.ech == core.ECHOn {
						tcpPending.cleanup.close()
						return preparedAutomaticConnection{}, ErrECHConfigUnavailable
					}
					selectTiming(tcpPending.timing)
					race.selectResult(tcpPending)
					return preparedAutomaticConnection{tcp: tcpPending.tcp, tcpAddrs: tcpPending.tcpAddrs}, nil
				}
				if t.ech == core.ECHOn {
					continue
				}
				releaseCached()
				for _, candidate := range got.candidates {
					candidate := candidate
					pending++
					go func() {
						result := race.result("h3")
						// Fresh DNS candidates get a small opportunity to win over
						// an older Alt-Svc candidate without waiting for discovery.
						timer := time.NewTimer(cachedH3Grace)
						select {
						case <-timer.C:
						case <-raceCtx.Done():
							if !timer.Stop() {
								select {
								case <-timer.C:
								default:
								}
							}
							return
						}
						got, packet, timing, dialErr := t.dialH3(innerCtx, origin, candidate)
						result.h3 = got
						result.packet = packet
						result.candidate = candidate
						result.timing = timing
						result.err = dialErr
						result.cleanup = closeAutomaticH3Result(got, packet)
						race.send(result)
					}()
				}
			}
		case <-raceCtx.Done():
			if tcpErr != nil && ctx.Err() == nil {
				// The connect limit ended the wait for an alternative.
				return preparedAutomaticConnection{}, tcpErr
			}
			if err := context.Cause(raceCtx); err != nil {
				return preparedAutomaticConnection{}, err
			}
		}
	}
	// Discovery and HTTP/3 are optional. The TCP failure is the reason that
	// the origin cannot be reached, so report it whatever finished last.
	if tcpErr != nil {
		return preparedAutomaticConnection{}, tcpErr
	}
	if lastErr == nil {
		lastErr = errors.New("automatic HTTP/3 and TCP connection failed")
	}
	return preparedAutomaticConnection{}, lastErr
}

// discoveryAdvertisesECH reports whether any service has an ECH
// configuration, whatever protocols it advertises.
func discoveryAdvertisesECH(services []resolver.ServiceCandidate) bool {
	for _, service := range services {
		if len(service.ECH) > 0 {
			return true
		}
	}
	return false
}

// cachedH3Gate decides when cached HTTP/3 candidates may be dialed. Cached
// candidates have no ECH configuration. With ECH enabled, dialing one before
// discovery has finished would send the real server name in cleartext,
// although the origin may advertise ECH. The gate holds them until discovery
// finishes, and then drops them if the origin advertises ECH.
type cachedH3Gate struct {
	hold bool // discovery is still running
	drop bool // discovery found an ECH configuration
	held []automaticH3Candidate
}

// offer returns the candidates that may be dialed now.
func (g *cachedH3Gate) offer(candidates []automaticH3Candidate) []automaticH3Candidate {
	switch {
	case g.drop:
		return nil
	case g.hold:
		g.held = append(g.held, candidates...)
		return nil
	default:
		return candidates
	}
}

// release ends the hold when discovery finishes and returns the held
// candidates that may be dialed. echAvailable reports whether discovery
// found a usable ECH configuration.
func (g *cachedH3Gate) release(echAvailable bool) []automaticH3Candidate {
	held := g.held
	g.hold, g.held = false, nil
	if echAvailable {
		g.drop = true
		return nil
	}
	return held
}

func (t *automaticHTTP3Transport) dialH3(ctx context.Context, origin *url.URL, candidate automaticH3Candidate) (*quic.Conn, net.PacketConn, DialTiming, error) {
	if override, ok, err := t.resolver.ResolveAddressOverride("udp", origin.Hostname(), originPort(origin)); ok {
		if err != nil {
			return nil, nil, DialTiming{}, err
		}
		candidate.host = origin.Hostname()
		candidate.port = uint16(parsePort(originPort(origin)))
		candidate.addresses = override.Addrs
	}
	if candidate.port == 0 || len(candidate.addresses) == 0 {
		return nil, nil, DialTiming{}, errors.New("HTTP/3 candidate has no address")
	}
	if t.ech == core.ECHOn && len(candidate.ech) == 0 {
		return nil, nil, DialTiming{}, errors.New("ECH is required but the HTTP/3 candidate has no ECH configuration")
	}
	baseTLSConfig := t.tlsConfig.Clone()
	if len(candidate.ech) > 0 && (t.ech == core.ECHAuto || t.ech == core.ECHOn) {
		baseTLSConfig.MinVersion = tls.VersionTLS13
		baseTLSConfig.EncryptedClientHelloConfigList = append([]byte(nil), candidate.ech...)
	}
	baseTLSConfig.NextProtos = []string{http3.NextProtoH3}
	if baseTLSConfig.ServerName == "" {
		baseTLSConfig.ServerName = core.TLSVerificationName(origin.Hostname())
	}
	qcfg := (&quic.Config{}).Clone()
	type result struct {
		conn   *quic.Conn
		packet net.PacketConn
		timing DialTiming
	}
	trace := httptrace.ContextClientTrace(ctx)
	winner, err := resolver.RaceCandidates(ctx, candidate.addresses, func(attemptCtx context.Context, ip net.IPAddr) (result, error) {
		address := core.JoinIPHostPort(ip, strconv.Itoa(int(candidate.port)))
		connectStart := time.Now()
		if trace != nil && trace.ConnectStart != nil {
			trace.ConnectStart("udp", address)
		}
		var listen net.ListenConfig
		packet, err := listen.ListenPacket(attemptCtx, "udp", ":0")
		if err != nil {
			if trace != nil && trace.ConnectDone != nil {
				trace.ConnectDone("udp", address, err)
			}
			return result{}, err
		}
		tlsStart := time.Now()
		if trace != nil && trace.TLSHandshakeStart != nil {
			trace.TLSHandshakeStart()
		}
		// Each raced QUIC handshake must receive independent TLS state.
		attemptTLS := baseTLSConfig.Clone()
		attemptQUIC := qcfg.Clone()
		conn, err := quic.DialEarly(attemptCtx, packet, &net.UDPAddr{IP: ip.IP, Port: int(candidate.port), Zone: ip.Zone}, attemptTLS, attemptQUIC)
		if err == nil {
			select {
			case <-conn.HandshakeComplete():
			case <-attemptCtx.Done():
				err = context.Cause(attemptCtx)
			}
		}
		tlsDone := time.Now()
		if trace != nil && trace.TLSHandshakeDone != nil {
			var state tls.ConnectionState
			if conn != nil && err == nil {
				state = conn.ConnectionState().TLS
			}
			trace.TLSHandshakeDone(state, err)
		}
		if err != nil {
			if conn != nil {
				_ = conn.CloseWithError(0, "HTTP/3 handshake failed")
			}
			_ = packet.Close()
			if trace != nil && trace.ConnectDone != nil {
				trace.ConnectDone("udp", address, err)
			}
			return result{}, err
		}
		if trace != nil && trace.ConnectDone != nil {
			trace.ConnectDone("udp", address, nil)
		}
		connectDone := time.Now()
		return result{
			conn:   conn,
			packet: packet,
			timing: DialTiming{
				ConnectStart:    connectStart,
				ConnectDone:     connectDone,
				ConnectDuration: connectDone.Sub(connectStart),
				TLSStart:        tlsStart,
				TLSDone:         tlsDone,
				TLSDuration:     tlsDone.Sub(tlsStart),
				QUIC:            true,
			},
		}, nil
	}, func(loser result) {
		if loser.conn != nil {
			_ = loser.conn.CloseWithError(0, "HTTP/3 address race lost")
		}
		if loser.packet != nil {
			_ = loser.packet.Close()
		}
	})
	if err != nil {
		return nil, nil, DialTiming{}, err
	}
	if selector := dialTimingSelector(ctx); selector != nil {
		selector.ConnectionSelected(winner.timing)
	}
	if trace != nil && trace.GotConn != nil {
		trace.GotConn(httptrace.GotConnInfo{Conn: traceAddrConn{remote: winner.conn.RemoteAddr()}})
	}
	return winner.conn, winner.packet, winner.timing, nil
}

func (t *automaticHTTP3Transport) roundTripTCP(req *http.Request, prepared preparedAutomaticConnection, key string) (*http.Response, error) {
	t.mu.Lock()
	rt := t.tcpTransports[key]
	var closeH3 []automaticH3Close
	if rt == nil {
		rt = t.fallback.Clone()
		first := prepared.tcp
		echCandidates := cloneServiceCandidates(prepared.echCandidates)
		tcpECH := len(echCandidates) > 0 && t.ech != core.ECHUnknown && t.ech != core.ECHOff
		var firstMu sync.Mutex
		rt.DialContext = nil
		rt.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			firstMu.Lock()
			conn := first
			first = nil
			firstMu.Unlock()
			if conn != nil {
				return conn, nil
			}
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			if tcpECH {
				return t.dialAutomaticECHTCP(ctx, req.URL, nil, port, echCandidates)
			}
			cfg := t.tlsConfig.Clone()
			cfg.NextProtos = []string{"h2", "http/1.1"}
			got, err := t.dialer.Dial(ctx, DialRequest{
				Network: "tcp", Host: host, Port: port, OriginHost: req.URL.Hostname(), OriginPort: originPort(req.URL),
				Resolver: t.resolver, TLSConfig: cfg, ALPN: cfg.NextProtos,
			})
			if err != nil {
				return nil, err
			}
			t.mu.Lock()
			if t.tcpTransports[key] == rt {
				t.tcpOriginAddrs[key] = got.ResolvedAddrs
			}
			t.mu.Unlock()
			return got.Conn, nil
		}
		t.tcpTransports[key] = rt
		t.tcpOriginAddrs[key] = prepared.tcpAddrs
		t.transportLastUsed[key] = time.Now()
		closeH3 = t.evictTransportOriginLocked(key)
	} else {
		t.transportLastUsed[key] = time.Now()
		_ = prepared.tcp.Close()
	}
	t.mu.Unlock()
	closeH3Transports(closeH3)
	resp, err := rt.RoundTrip(req)
	if resp != nil && resp.Header != nil {
		t.scheduleAltSvc(req.URL, prepared.tcpAddrs, resp.Header.Get("Alt-Svc"))
	}
	return resp, err
}

func (t *automaticHTTP3Transport) roundTripH3(req *http.Request, prepared preparedAutomaticConnection, key string) (*http.Response, error) {
	candidate := prepared.candidate
	t.mu.Lock()
	var h3 automaticH3RoundTripper
	var closeH3 []automaticH3Close
	h3 = t.h3Transports[key]
	if h3 == nil {
		first := prepared.h3
		var firstMu sync.Mutex
		var h3Transport *http3.Transport
		h3Transport = &http3.Transport{
			DisableCompression: true,
			TLSClientConfig:    t.tlsConfig.Clone(),
			Dial: func(ctx context.Context, _ string, _ *tls.Config, _ *quic.Config) (*quic.Conn, error) {
				firstMu.Lock()
				conn := first
				first = nil
				firstMu.Unlock()
				if conn != nil {
					return conn, nil
				}
				conn, packet, _, err := t.dialH3(ctx, req.URL, candidate)
				if err != nil {
					return nil, err
				}
				t.replaceH3Packet(key, h3Transport, packet)
				return conn, nil
			},
		}
		h3 = h3Transport
		t.h3Transports[key] = h3
		t.h3TransportCandidates[key] = candidate
		t.h3Packets[key] = prepared.packet
		t.registerH3TransportLocked(key, h3, prepared.packet)
		t.acquireH3TransportLocked(key, h3)
		closeH3 = t.evictTransportOriginLocked(key)
	} else {
		_ = prepared.h3.CloseWithError(0, "duplicate HTTP/3 race winner")
		_ = prepared.packet.Close()
		t.acquireH3TransportLocked(key, h3)
	}
	t.mu.Unlock()
	closeH3Transports(closeH3)
	resp, err := roundTripHTTP3WithDone(h3, req, func() { t.releaseH3Transport(h3) })
	if err != nil {
		var bodyErr *HTTP3RequestBodyError
		if errors.As(err, &bodyErr) || (req != nil && req.Context().Err() != nil) {
			return nil, err
		}
		t.removeH3Transport(key, h3)
		if !suppressH3Candidate(req, err) {
			t.cache.remove(candidate, key)
		}
		if automaticRequestCanFallback(req) {
			fallbackReq, replayErr := replayAutomaticRequest(req)
			if replayErr != nil {
				return nil, replayErr
			}
			return t.fallback.RoundTrip(fallbackReq)
		}
		return nil, err
	}
	if resp != nil && resp.Header != nil {
		t.scheduleAltSvc(req.URL, nil, resp.Header.Get("Alt-Svc"))
	}
	return resp, nil
}

func suppressH3Candidate(req *http.Request, err error) bool {
	if req != nil && req.Context().Err() != nil {
		return true
	}
	return errors.Is(err, context.Canceled)
}

func automaticRequestCanFallback(req *http.Request) bool {
	if req == nil || (req.Body != nil && req.Body != http.NoBody) {
		return false
	}
	return req.Method == http.MethodGet || req.Method == http.MethodHead
}

// replayAutomaticRequest returns a request with an independent body for a
// policy-approved fallback. Bodyless requests are returned unchanged. Keeping
// this helper explicit prevents a future fallback path from accidentally
// reusing a stream already consumed by QUIC.
func replayAutomaticRequest(req *http.Request) (*http.Request, error) {
	if req == nil || req.Body == nil || req.Body == http.NoBody {
		return req, nil
	}
	if req.GetBody == nil {
		return nil, errors.New("HTTP/3 fallback requires a replayable request body")
	}
	body, err := req.GetBody()
	if err != nil {
		return nil, fmt.Errorf("replay request body for HTTP/3 fallback: %w", err)
	}
	copy := req.Clone(req.Context())
	copy.Body = body
	return copy, nil
}

func (t *automaticHTTP3Transport) registerH3TransportLocked(key string, transport automaticH3RoundTripper, packet net.PacketConn) {
	if t.h3TransportStates == nil {
		t.h3TransportStates = make(map[automaticH3RoundTripper]*automaticH3TransportState)
	}
	state := t.h3TransportStates[transport]
	if state == nil {
		state = &automaticH3TransportState{}
		t.h3TransportStates[transport] = state
	}
	if packet != nil {
		state.packet = packet
	}
	state.lastUsed = time.Now()
	if t.transportLastUsed == nil {
		t.transportLastUsed = make(map[string]time.Time)
	}
	t.transportLastUsed[key] = state.lastUsed
}

func (t *automaticHTTP3Transport) acquireH3TransportLocked(key string, transport automaticH3RoundTripper) {
	t.registerH3TransportLocked(key, transport, t.h3Packets[key])
	state := t.h3TransportStates[transport]
	state.active++
	state.lastUsed = time.Now()
	t.transportLastUsed[key] = state.lastUsed
}

func (t *automaticHTTP3Transport) releaseH3Transport(transport automaticH3RoundTripper) {
	if transport == nil {
		return
	}
	t.mu.Lock()
	state := t.h3TransportStates[transport]
	if state == nil || state.active == 0 {
		t.mu.Unlock()
		return
	}
	state.active--
	var closeH3 *automaticH3Close
	if state.active == 0 && state.evicted && !state.closed {
		state.closed = true
		closeH3 = &automaticH3Close{transport: transport, packet: state.packet}
		delete(t.h3TransportStates, transport)
	}
	t.mu.Unlock()
	if closeH3 != nil {
		_ = closeH3Transport(*closeH3)
	}
}

func (t *automaticHTTP3Transport) markH3TransportEvictedLocked(transport automaticH3RoundTripper, packet net.PacketConn) *automaticH3Close {
	state := t.h3TransportStates[transport]
	if state == nil {
		state = &automaticH3TransportState{packet: packet}
		t.h3TransportStates[transport] = state
	} else if state.packet == nil {
		state.packet = packet
	}
	state.evicted = true
	if state.active != 0 || state.closed {
		return nil
	}
	state.closed = true
	delete(t.h3TransportStates, transport)
	return &automaticH3Close{transport: transport, packet: state.packet}
}

func closeH3Transport(closeH3 automaticH3Close) error {
	if err := closeH3.transport.Close(); err != nil {
		if closeH3.packet != nil {
			_ = closeH3.packet.Close()
		}
		return err
	}
	if closeH3.packet != nil {
		_ = closeH3.packet.Close()
	}
	return nil
}

func closeH3Transports(closeH3 []automaticH3Close) {
	for _, closeH3 := range closeH3 {
		_ = closeH3Transport(closeH3)
	}
}

// evictTransportOriginLocked bounds retained per-origin transports. It is
// called while t.mu is held. Idle transports are preferred; when every H3
// transport is active, the least recently used one is marked evicted and is
// closed after its final request releases it.
func (t *automaticHTTP3Transport) evictTransportOriginLocked(exclude string) []automaticH3Close {
	if len(t.tcpTransports)+len(t.h3Transports) <= automaticTransportOriginLimit {
		return nil
	}
	type candidate struct {
		key      string
		lastUsed time.Time
		active   bool
		h3       automaticH3RoundTripper
		tcp      *http.Transport
	}
	var candidates []candidate
	for key, transport := range t.h3Transports {
		if key == exclude {
			continue
		}
		state := t.h3TransportStates[transport]
		active := state != nil && state.active > 0
		lastUsed := t.transportLastUsed[key]
		if state != nil && state.lastUsed.Before(lastUsed) {
			lastUsed = state.lastUsed
		}
		candidates = append(candidates, candidate{key: key, lastUsed: lastUsed, active: active, h3: transport})
	}
	for key, transport := range t.tcpTransports {
		if key == exclude {
			continue
		}
		candidates = append(candidates, candidate{key: key, lastUsed: t.transportLastUsed[key], tcp: transport})
	}
	if len(candidates) == 0 {
		return nil
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].active != candidates[j].active {
			return !candidates[i].active
		}
		if !candidates[i].lastUsed.Equal(candidates[j].lastUsed) {
			return candidates[i].lastUsed.Before(candidates[j].lastUsed)
		}
		return candidates[i].key < candidates[j].key
	})
	winner := candidates[0]
	delete(t.transportLastUsed, winner.key)
	if winner.tcp != nil {
		delete(t.tcpTransports, winner.key)
		delete(t.tcpOriginAddrs, winner.key)
		winner.tcp.CloseIdleConnections()
		return nil
	}
	delete(t.h3Transports, winner.key)
	delete(t.h3TransportCandidates, winner.key)
	packet := t.h3Packets[winner.key]
	delete(t.h3Packets, winner.key)
	if closeH3 := t.markH3TransportEvictedLocked(winner.h3, packet); closeH3 != nil {
		return []automaticH3Close{*closeH3}
	}
	return nil
}

func (t *automaticHTTP3Transport) replaceH3Packet(key string, transport automaticH3RoundTripper, packet net.PacketConn) {
	t.mu.Lock()
	state := t.h3TransportStates[transport]
	if state == nil {
		state = &automaticH3TransportState{}
		t.h3TransportStates[transport] = state
	}
	old := state.packet
	state.packet = packet
	if t.h3Transports[key] == transport {
		t.h3Packets[key] = packet
	}
	t.mu.Unlock()
	if old != nil && old != packet {
		_ = old.Close()
	}
}

func (t *automaticHTTP3Transport) removeH3Transport(key string, transport automaticH3RoundTripper) {
	t.mu.Lock()
	if t.h3Transports[key] != transport {
		t.mu.Unlock()
		return
	}
	delete(t.h3Transports, key)
	delete(t.h3TransportCandidates, key)
	packet := t.h3Packets[key]
	delete(t.h3Packets, key)
	delete(t.transportLastUsed, key)
	closeH3 := t.markH3TransportEvictedLocked(transport, packet)
	t.mu.Unlock()
	if closeH3 != nil {
		_ = closeH3Transport(*closeH3)
	}
}

func serviceAdvertisesH3(candidate resolver.ServiceCandidate) bool {
	for _, alpn := range candidate.ALPN {
		if string(alpn) == http3.NextProtoH3 {
			return true
		}
	}
	return false
}

func automaticH3CacheKey(u *url.URL, res *resolver.Resolver) string {
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	port := 0
	if parsed, err := strconv.Atoi(originPort(u)); err == nil {
		port = parsed
	}
	return strings.ToLower(u.Scheme) + "://" + net.JoinHostPort(host, strconv.Itoa(port)) + "|" + res.CacheIdentity()
}

func ttlExpiry(ttl uint32, present bool) time.Time {
	if !present {
		return time.Now().Add(24 * time.Hour)
	}
	return time.Now().Add(time.Duration(ttl) * time.Second)
}

func parsePort(value string) int {
	port, err := strconv.Atoi(value)
	if err != nil || port < 1 || port > 65535 {
		return 443
	}
	return port
}

// scheduleAltSvc records the Alt-Svc alternatives of a response from origin.
// originAddrs holds freshly resolved addresses of origin, if any.
func (t *automaticHTTP3Transport) scheduleAltSvc(origin *url.URL, originAddrs []net.IPAddr, header string) {
	if t == nil || strings.TrimSpace(header) == "" || origin == nil {
		return
	}
	select {
	case t.altSvcSlots <- struct{}{}:
	default:
		// Alt-Svc is an optimization. Never make response delivery wait for
		// DNS or cache maintenance, and never create an unbounded goroutine
		// backlog when a server sends it on every response.
		return
	}
	go func() {
		defer func() { <-t.altSvcSlots }()
		// The request can end before this update, so do not use its context.
		t.recordAltSvc(context.Background(), origin, originAddrs, header)
	}()
}

// waitAltSvc waits at most altSvcCloseWait for pending Alt-Svc updates. It
// keeps the slots that it takes, so call it only when the transport closes.
// A slower update ends at its lookup timeout and is not saved.
func (t *automaticHTTP3Transport) waitAltSvc() {
	timer := time.NewTimer(altSvcCloseWait)
	defer timer.Stop()
	for range cap(t.altSvcSlots) {
		select {
		case t.altSvcSlots <- struct{}{}:
		case <-timer.C:
			return
		}
	}
}

func (t *automaticHTTP3Transport) recordAltSvc(ctx context.Context, origin *url.URL, originAddrs []net.IPAddr, header string) {
	if strings.TrimSpace(header) == "" {
		return
	}
	lookupTimeout := time.Second
	if t.connectLimit > 0 && t.connectLimit < lookupTimeout {
		lookupTimeout = t.connectLimit
	}
	lookupCtx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	key := automaticH3CacheKey(origin, t.resolver)
	if _, static, _ := t.resolver.ResolveAddressOverride("tcp", origin.Hostname(), originPort(origin)); static {
		// A static mapping applies only to its own port.
		originAddrs = nil
	}
	for _, item := range splitAltSvc(header) {
		if item.clear {
			t.cache.clearAltSvc(key)
			continue
		}
		if item.alpn != http3.NextProtoH3 {
			continue
		}
		host := item.host
		if host == "" {
			host = origin.Hostname()
		}
		var addresses []net.IPAddr
		if override, ok, err := t.resolver.ResolveAddressOverride("udp", host, strconv.Itoa(int(item.port))); ok {
			if err != nil {
				continue
			}
			addresses = override.Addrs
		} else if len(originAddrs) > 0 && strings.EqualFold(host, origin.Hostname()) {
			addresses = originAddrs
		} else {
			addresses, err = t.resolver.LookupIPAddr(lookupCtx, host)
			if err != nil {
				continue
			}
		}
		t.cache.addAltSvc(key, automaticH3Candidate{host: host, port: item.port, addresses: addresses, expires: time.Now().Add(item.maxAge), source: h3SourceAltSvc, learned: time.Now()})
	}
}

type altSvcValue struct {
	alpn   string
	host   string
	port   uint16
	maxAge time.Duration
	clear  bool
}

func splitAltSvc(header string) []altSvcValue {
	var out []altSvcValue
	for _, field := range strings.Split(header, ",") {
		field = strings.TrimSpace(field)
		if strings.EqualFold(field, "clear") {
			out = append(out, altSvcValue{clear: true})
			continue
		}
		parts := strings.Split(field, ";")
		if len(parts) == 0 {
			continue
		}
		alpn, authority, ok := strings.Cut(strings.TrimSpace(parts[0]), "=")
		if !ok {
			continue
		}
		alpn = strings.Trim(strings.TrimSpace(alpn), `"`)
		authority = strings.Trim(strings.TrimSpace(authority), `"`)
		if alpn == "" || authority == "" {
			continue
		}
		host, portText, err := parseAltSvcAuthority(authority)
		if err != nil {
			continue
		}
		value := altSvcValue{alpn: alpn, host: host, port: portText, maxAge: 24 * time.Hour}
		for _, parameter := range parts[1:] {
			name, raw, has := strings.Cut(strings.TrimSpace(parameter), "=")
			if !has || !strings.EqualFold(name, "ma") {
				continue
			}
			seconds, err := strconv.ParseUint(strings.Trim(strings.TrimSpace(raw), `"`), 10, 31)
			if err == nil {
				value.maxAge = time.Duration(seconds) * time.Second
			}
		}
		out = append(out, value)
	}
	return out
}

func parseAltSvcAuthority(value string) (string, uint16, error) {
	if strings.HasPrefix(value, ":") {
		port, err := strconv.ParseUint(value[1:], 10, 16)
		if err != nil || port == 0 {
			return "", 0, fmt.Errorf("invalid Alt-Svc port")
		}
		return "", uint16(port), nil
	}
	host, port, err := net.SplitHostPort(value)
	if err != nil {
		return "", 0, err
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return "", 0, fmt.Errorf("invalid Alt-Svc port")
	}
	return strings.Trim(host, "[]"), uint16(portNumber), nil
}
