package client

import (
	"context"
	"crypto/tls"
	"net"
	"net/url"
	"strconv"

	"github.com/ryanfowler/fetch/internal/core"
	"github.com/ryanfowler/fetch/internal/resolver"
)

func serviceAdvertisesTCP(candidate resolver.ServiceCandidate) bool {
	if len(candidate.ALPN) == 0 {
		return true
	}
	for _, alpn := range candidate.ALPN {
		if string(alpn) == "h2" || string(alpn) == "http/1.1" {
			return true
		}
	}
	return false
}

func cloneServiceCandidates(values []resolver.ServiceCandidate) []resolver.ServiceCandidate {
	out := make([]resolver.ServiceCandidate, len(values))
	copy(out, values)
	for i := range out {
		out[i].ALPN = cloneECHALPN(out[i].ALPN)
		out[i].ECH = append([]byte(nil), out[i].ECH...)
		out[i].Hints = append([]net.IPAddr(nil), out[i].Hints...)
		out[i].Addresses = append([]net.IPAddr(nil), out[i].Addresses...)
	}
	return out
}

func cloneECHALPN(values [][]byte) [][]byte {
	out := make([][]byte, len(values))
	for i, value := range values {
		out[i] = append([]byte(nil), value...)
	}
	return out
}

// dialAutomaticECHTCP opens a TCP connection to the first of services, which
// must not be empty, and uses its ECH configuration. tcpAddrs and tcpPort
// apply if the service has no address or port.
func (t *automaticHTTP3Transport) dialAutomaticECHTCP(ctx context.Context, origin *url.URL, tcpAddrs []net.IPAddr, tcpPort string, services []resolver.ServiceCandidate) (DialResult, error) {
	service := services[0]
	configList, err := resolver.SupportedECHConfigList(service.ECH)
	if err != nil {
		return DialResult{}, err
	}
	cfg := t.tlsConfig.Clone()
	cfg.MinVersion = tls.VersionTLS13
	cfg.EncryptedClientHelloConfigList = configList
	cfg.NextProtos = []string{"h2", "http/1.1"}
	if cfg.ServerName == "" {
		cfg.ServerName = core.TLSVerificationName(origin.Hostname())
	}
	addresses := service.Addresses
	if len(addresses) == 0 {
		addresses = tcpAddrs
	}
	port := tcpPort
	if service.Port != 0 {
		port = strconv.Itoa(int(service.Port))
	}
	host := origin.Hostname()
	if service.TargetName.String() != "" && service.TargetName.String() != "." {
		host = service.TargetName.String()
	}
	return DialResolverWithECH(ctx, t.dialer, DialRequest{
		Network:    "tcp",
		Host:       host,
		Port:       port,
		OriginHost: origin.Hostname(),
		OriginPort: originPort(origin),
		Resolver:   t.resolver,
		Candidates: addresses,
	}, cfg, t.ech)
}
