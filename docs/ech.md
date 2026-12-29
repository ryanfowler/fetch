# Encrypted ClientHello

`fetch` uses Go's `crypto/tls` implementation for Encrypted ClientHello (ECH).
Control it with `--ech off|auto|on`.

- `off` is the default. It does not query HTTPS/SVCB records only for ECH and
  does not send ECH.
- `auto` discovers HTTPS/SVCB records with address resolution. It uses a valid
  advertised ECH configuration when available. When no configuration is
  usable, it uses ordinary TLS. When the server rejects an advertised
  configuration, it falls back to ordinary TLS after a verified rejection.
- `on` requires a usable advertised configuration and an accepted ECH
  handshake. It fails on missing configuration, discovery failure, or rejection.

With `auto` and `on`, `fetch` does not start a TLS handshake before discovery
finishes. The network therefore does not see the origin name in a handshake that
ECH could protect. If only HTTP/3 services advertise a configuration, ECH cannot
protect a TCP connection. `auto` can then use ordinary TLS over TCP, which shows
the origin name. Use `on` to prevent this.

ECH requires TLS 1.3. Explicit TLS 1.2 bounds are rejected. `--ech on` cannot
be combined with forced HTTP/3 because acceptance must be verified over the
TCP TLS path. ECH is not used through proxies or cleartext HTTP/2. A request or
redirect that needs a proxy fails when ECH is `auto` or `on`. A proxy setting
that does not apply to the URL does not change the ECH mode. Automatic HTTP
version selection uses TCP when hard ECH is requested.

ECH is not available over a Unix socket. With `--unix`, `auto` uses ordinary TLS
on the socket, and `on` fails for HTTPS requests.

## Discovery and downgrade safety

HTTPS/SVCB discovery is scoped to the effective origin and configured resolver.
For port 443, `fetch` queries the HTTPS records of the host. For any other port,
it queries `_PORT._https.HOST`, for example `_8443._https.example.com`.
Validated ECH configurations keep DNS priority order. If the
address lookup of a record fails and the record has no address hints, `fetch`
ignores that record and uses the others. Authenticated resolver
transport, parsing, and malformed-RRset failures are not silently downgraded.
Authenticated no-data results may continue according to the selected mode.
Unverified resolver failures may fall back with a verbose warning.

At `-vvv`, `fetch` warns once when discovery uses system or plaintext DNS, or an
encrypted resolver whose certificate verification is disabled. `--silent`
suppresses that warning. Redirects perform fresh origin-scoped discovery.

## Inspection

Use these commands to inspect the path before changing trust settings:

```sh
fetch --inspect-dns --dns-server https://1.1.1.1/dns-query example.com
fetch --inspect-tls --ech auto https://example.com
```

TLS inspection reports ECH acceptance or rejection, outer SNI, and final
fallback when the rejection can be verified. The `-v` flag has no effect in TLS
inspection mode. If QUIC cannot expose a rejected handshake's certificate state, inspection fails
closed instead of downgrading (unless `--insecure` is explicit). DNS inspection
displays ECH bytes as base64. Terminal diagnostics escape untrusted values.

See [Advanced Features](advanced-features.md) for resolver, TLS, proxy, and
HTTP/3 details and [Limits and safety](limits.md) for shared bounds.
