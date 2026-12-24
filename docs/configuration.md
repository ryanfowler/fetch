# Configuration Guide

This guide provides comprehensive documentation for configuring the Go
implementation of `fetch` using a configuration file. The public option
registry, CLI reference, and completion generator use the same option names.

## Configuration File Format

`fetch` uses an INI-like configuration file format that supports both global and host-specific settings.

### File Locations

`fetch` searches for configuration files in the following order:

1. **Specified path**: The file location specified with the `-c` or `--config` flag
2. **XDG**: `$XDG_CONFIG_HOME/fetch/config` (if `XDG_CONFIG_HOME` is set)
3. **Home**: `$HOME/.config/fetch/config` (or `%USERPROFILE%/.config/fetch/config` on Windows)
4. **Windows fallback**: `%AppData%\fetch\config`

### Configuration Precedence

Settings are applied in the following order (lowest to highest precedence):

1. **Default values** - Built-in application defaults
2. **Global configuration** - Global settings in config file
3. **Domain-specific configuration** - Matching host section
4. **Command line flags** - Override all other settings

Scalar values replace lower-precedence values. Repeatable headers, query
parameters, and CA certificate paths are merged in global, host, then CLI
order. CLI options remain distinguishable from configuration defaults, so an
inspection-mode warning is emitted only for an explicitly supplied request
option.

This allows you to set global defaults and override them per-domain or per-command as needed.

### File Structure

Configuration files use a simple key-value format with optional sections:

```ini
# Global settings
option = value

# Host-specific settings
[example.com]
option = host_specific_value
```

## Available Configuration Options

### Auto-Update Options

#### `auto-update`

**Type**: Boolean or duration interval
**Default**: `false` (disabled)

Enable or disable automatic updates, or set the minimum interval between update checks.

```ini
# Enable auto-update with default 24-hour interval
auto-update = true

# Disable auto-update
auto-update = false

# Custom update interval (fractional values, + prefix, and days are supported)
auto-update = 4h
auto-update = +1.5d
```

Automatic-update state is stored in the platform user cache, not beside the
configuration file. The metadata is bounded and treated as advisory: corrupt,
unsupported, future, or symlinked state causes a fresh check and never blocks a
normal request. A successful or failed real update attempt records the check
interval. Dry runs, metadata commands, and lock contention do not.

### Output Control Options

#### `copy`

**Type**: Boolean
**Default**: `false`

Copy the response body to the system clipboard.

```ini
copy = true
copy = false
```

#### `color` / `colour`

**Type**: String
**Values**: `auto`, `off`, `on`
**Default**: `auto`

Control colored output in the terminal.

```ini
# Automatically detect terminal color support
color = auto

# Always disable colors
color = off

# Always enable colors
color = on
```

#### `format`

**Type**: String
**Values**: `auto`, `off`, `on`
**Default**: `auto`

Control automatic formatting of response bodies (JSON, XML, etc.).

```ini
# Automatically detect and format supported content types
format = auto

# Disable all formatting
format = off

# Always attempt formatting
format = on
```

#### `image`

**Type**: String
**Values**: `auto`, `external`, `native`, `off`
**Default**: `auto`

Control image rendering in the terminal.

```ini
# Use built-in decoders only (external adapters require image = external)
image = auto

# Allow bounded external adapters after built-in decoders
image = external

# Disable image rendering
image = off
```

#### `compress`

**Type**: String
**Values**: `auto`, `br`, `brotli`, `gzip`, `zstd`, `off`

Select automatic content-encoding negotiation and response decoding.

```ini
compress = auto
```

#### `ech`

**Type**: String
**Values**: `auto`, `on`, `off`

Configure Encrypted ClientHello behavior.

#### `pager`

**Type**: String
**Values**: `auto`, `on`, `off`

Select automatic, forced, or disabled paging. `pager` and `no-pager` control
the same behavior. A `pager` mode from a higher-precedence scope, such as the
`--pager` flag or a host section, overrides `no-pager`. In one scope,
`no-pager = true` overrides `pager`.

#### `sort-headers`

**Type**: Boolean

Compatibility no-op. Go's `net/http` uses its normal deterministic header
serialization and does not preserve user-specified wire order. Header names and
duplicate values remain deterministic in CLI output.

#### `no-pager`

**Type**: Boolean
**Default**: `false`

Disable piping output through a pager like `less`. This is equivalent to
`pager = off`. It overrides a `pager` mode from the same scope and from a
lower-precedence scope.

```ini
# Disable pager
no-pager = true

# Enable pager (default)
no-pager = false
```

#### `silent`

**Type**: Boolean
**Default**: `false`

Suppress verbose output. Only warnings and errors are written to stderr.

```ini
# Enable silent mode
silent = true

# Normal output (default)
silent = false
```

#### `timing`

**Type**: Boolean
**Default**: `false`

Display a timing waterfall chart after the response, showing DNS, TCP, TLS, TTFB, and body download phases.

```ini
# Enable timing waterfall
timing = true

# Disable timing waterfall (default)
timing = false
```

#### `verbosity`

**Type**: Integer
**Values**: `0` or greater
**Default**: `0`

Set the verbosity level for debug output.

```ini
# Normal output (default)
verbosity = 0

# Verbose - show response headers
verbosity = 1

# Extra verbose - show request and response headers with direction prefixes
verbosity = 2

# Debug - show DNS and TLS details with direction prefixes
verbosity = 3
```

### Network Options

#### `ca-cert`

**Type**: CA certificate path
**Repeatable**: Yes
**Default**: System default

Use a custom CA cert pool.

```ini
# Set to filepath to cert file
ca-cert = ca-cert.pem
```

#### `dns-server`

**Type**: Resolver endpoint
**Default**: System default

Use a custom DNS server for hostname resolution. Without this option, DNS inspection queries the nameservers listed in the system resolver configuration (`/etc/resolv.conf`) directly, including on macOS, and reports all supported record types with per-record TTLs. This does not apply macOS scoped, per-interface, VPN, or `/etc/resolver` routing. On platforms without a usable resolver file, or when a name is resolved only through OS mechanisms (the hosts file, NSS modules, or mDNS), it uses the platform resolver for A and AAAA records without per-record TTLs. Records already returned by direct DNS remain visible. The inspection summary identifies the nameserver that actually answered each query. For direct DNS lookups, normal output shows `Query name` when IDNA normalization changes the input, using the absolute punycode name sent to DNS. Single-label names also show their absolute query name; the root terminator is omitted for ordinary multi-label hostnames when it is the only difference. DNS inspection output is complete by default, and `-v` has no effect in inspection mode. Use `-vv` for resolver internals, including the configured nameserver list, policy limits, normalized query name, direct-resolution caveats, bootstrap details, per-query responder, transport, timing, and attempts. Supported custom forms are bare IPv4 or
bracketed IPv6 UDP addresses, `host:port`, `udp://`, `tcp://`,
`tls://`/`dot://`, `quic://`/`doq://`, and HTTPS DoH URLs. UDP/TCP default to
port 53, while DoT/DoQ default to 853. Non-DoH paths and queries, userinfo,
and fragments are rejected during configuration validation. The policy applies
to HTTP/1.1, HTTP/2, forced HTTP/3, gRPC, WebSocket, TLS inspection, and update
downloads. Address candidates use Happy Eyeballs while preserving resolver
family preference. TCP and DoT use pipelined operation-scoped connections. DoQ
uses a verified QUIC connection per resolver operation and one bidirectional
stream per DNS query. Explicit DNS inspection queries all supported record
types concurrently and reports partial results with a nonzero status when a
query fails. A truncated UDP response is retried over TCP and reported as
`Transport: UDP → TCP fallback`, not as a warning; use `-vv` to identify the
record-type queries that used the fallback, including failed retries.

```ini
# Use Google DNS
dns-server = 8.8.8.8

# Use Cloudflare DNS with custom port
dns-server = 1.1.1.1:53

# Use IPv6 DNS server
dns-server = [2001:4860:4860::8888]:53

# Use DNS-over-TCP
dns-server = tcp://1.1.1.1:53

# Use DNS-over-TLS
dns-server = dot://dns.example

# Use DNS-over-HTTPS
dns-server = https://1.1.1.1/dns-query
dns-server = https://dns.google/dns-query
```

#### `proxy`

**Type**: URL
**Default**: None

Route requests through the specified proxy server. An address without a scheme
is an HTTP proxy.

```ini
# HTTP proxy
proxy = http://proxy.example.com:8080

# HTTPS proxy
proxy = https://secure-proxy.example.com:8080

# SOCKS5 proxy
proxy = socks5://localhost:1080
```

#### `connect-timeout`

**Type**: Number (seconds)
**Default**: None (no connect timeout)

Set a timeout for the connection phase (DNS resolution, TCP connect, TLS handshake). Independent of `timeout`, which covers the entire request. Accepts decimal values.

```ini
# 5 second connect timeout
connect-timeout = 5

# 2.5 second connect timeout
connect-timeout = 2.5
```

#### `timeout`

**Type**: Number (seconds)
**Default**: None (no timeout)

Set a timeout for HTTP requests. Accepts decimal values.

```ini
# 30 second timeout
timeout = 30

# 2.5 second timeout
timeout = 2.5
```

#### `redirects`

**Type**: Integer
**Default**: `10`

Set the maximum number of automatic redirects to follow.

```ini
# Disable redirects
redirects = 0

# Allow up to 10 redirects
redirects = 10
```

Redirects that would preserve a request body across a scheme, host, or port
boundary are refused before the destination receives a request. The rule is
based on body presence and the status/method semantics, rather than only on
PUT, PATCH, or custom methods; body-bearing GET, HEAD, DELETE, OPTIONS, POST,
and custom methods are covered when their redirect would preserve the body.
There is no cross-origin body-replay opt-in. A 301 or 302 POST and every
non-HEAD 303 are converted to GET without a body; same-origin body-preserving
redirects remain allowed.

#### `retry`

**Type**: Integer
**Default**: `0` (no retries)

Maximum number of retries for transient failures. Retries occur on transient connection errors and retryable status codes (408, 425, 429, 500, 502, 503, 504) only for GET, HEAD, OPTIONS, and TRACE by default. DNS name-not-found failures are not retried. PUT, DELETE, POST, PATCH, and custom methods require `retry-unsafe = true`.
The value must be between `0` and `100`.

```ini
# Retry up to 3 times
retry = 3

# Disable retries (default)
retry = 0
```

#### `retry-unsafe`

**Type**: Boolean
**Default**: `false`

Allow automatic retries for POST, PATCH, PUT, DELETE, and custom methods.
PUT and DELETE are included because HTTP describes them as idempotent, but an
individual API can still make them unsafe to replay. Set this only when the
endpoint provides an application-level replay guarantee.

```ini
# Explicitly allow retries for non-safe methods
retry-unsafe = true
```

#### `retry-delay`

**Type**: Number (seconds)
**Default**: `1`

Initial delay between retries in seconds. Uses exponential backoff with jitter. Accepts decimal values.

```ini
# 2 second initial delay
retry-delay = 2

# 500ms initial delay
retry-delay = 0.5
```

#### `http`

**Type**: String
**Values**: `1`, `2`, `3`

Specify the highest allowed HTTP version.

```ini
# Force HTTP/1.1
http = 1

# Cap requests at HTTP/2; direct HTTPS may otherwise try automatic HTTP/3
http = 2
```

#### `tls`

**Type**: String
**Values**: `1.2`, `1.3`
**Default**: `1.2`

Specify the minimum TLS version to use. This is an alias for `min-tls`. Supported values are `1.2` and `1.3`.

```ini
# Require TLS 1.2 or higher
tls = 1.2

# Require TLS 1.3 or higher
tls = 1.3
```

#### `min-tls`

**Type**: String
**Values**: `1.2`, `1.3`
**Default**: `1.2`

Specify the minimum TLS version to use.

```ini
min-tls = 1.2
```

#### `max-tls`

**Type**: String
**Values**: `1.2`, `1.3`
**Default**: No maximum

Specify the maximum TLS version to use. Supported values are `1.2` and `1.3`. Set `min-tls` and `max-tls` to the same value to require an exact TLS version.

```ini
# Require exactly TLS 1.2
min-tls = 1.2
max-tls = 1.2
```

#### `insecure`

**Type**: Boolean
**Default**: `false`

Allow connections to servers with invalid TLS certificates.

```ini
# Allow invalid certificates (not recommended)
insecure = true

# Require valid certificates (default)
insecure = false
```

### mTLS (Mutual TLS) Options

#### `cert`

**Type**: File path
**Default**: None

Path to a client certificate file for mTLS authentication. The file should be in PEM format. If the file contains both the certificate and private key, no separate `key` option is needed.

```ini
# Client certificate for mTLS
cert = /path/to/client.crt

# Combined certificate and key file
cert = /path/to/client.pem
```

#### `key`

**Type**: File path
**Default**: None

Path to a client private key file for mTLS authentication. The file should be in PEM format. Required if `cert` points to a certificate-only file.

```ini
# Client private key for mTLS
key = /path/to/client.key
```

**mTLS Example Configuration:**

```ini
# Global mTLS settings
cert = /path/to/default-client.crt
key = /path/to/default-client.key

# Host-specific mTLS for API server
[api.secure.example.com]
cert = /path/to/api-client.crt
key = /path/to/api-client.key
ca-cert = /path/to/api-ca.crt
```

**Notes:**

- If `cert` is provided without `key`, the tool will attempt to read the private key from the certificate file (combined PEM format)
- A certificate file that contains its matching private key does not use a `key` from a lower-precedence scope, such as the global section when `cert` is set in a host section. A `key` set in a higher-precedence scope always applies
- If the private key cannot be found, an error will be displayed
- Encrypted private keys are not supported

#### `no-encode`

**Type**: Boolean
**Default**: `false`

Disable automatic response compression. This is equivalent to
`compress = off`. A `compress` mode from a higher-precedence scope, such as
the `--compress` flag or a host section, overrides `no-encode`.

```ini
# Disable compression
no-encode = true

# Enable compression (default)
no-encode = false
```

### Session Options

#### `session`

**Type**: String
**Default**: None

Set a named session for persistent cookie storage. Cookies set by servers are saved to disk and automatically sent on subsequent requests using the same session name. The name must contain only alphanumeric characters, hyphens, and underscores.

```ini
# Global default session
session = default

# Per-host session names
[api.example.com]
session = api-prod

[staging.example.com]
session = api-staging
```

CLI `--session` flag overrides the config value. See [CLI Reference](cli-reference.md) for more details.

### Request Options

#### `header`

**Type**: String (name:value format)
**Repeatable**: Yes

Set custom HTTP headers. Can be specified multiple times.

```ini
# Single header
header = X-API-Key: your-api-key

# Multiple headers
header = X-Custom-Header: value1
header = Authorization: Bearer token
header = User-Agent: MyApp/1.0
```

#### `query`

**Type**: String (key=value format)
**Repeatable**: Yes

Append query parameters to requests. Can be specified multiple times.

```ini
# Single query parameter
query = api_version=2

# Multiple query parameters
query = page=1
query = limit=50
query = sort=name
```

#### `ignore-status`

**Type**: Boolean
**Default**: `false`

Don't determine exit code from HTTP status. Always exit with code 0.

```ini
# Ignore HTTP status for exit code
ignore-status = true

# Use HTTP status for exit code (default)
ignore-status = false
```

## Host-Specific Configuration

You can configure different settings for specific hosts or domains using sections:

```ini
# Global settings apply to all requests
timeout = 30
color = auto

# Settings for api.example.com
[api.example.com]
timeout = 10
header = X-API-Key: secret-key-for-api
query = version=2

# Settings for internal.company.com
[internal.company.com]
insecure = true
proxy = http://internal-proxy:8080
header = Authorization: Bearer internal-token

# Settings for slow.example.com
[slow.example.com]
timeout = 120
redirects = 0
```

### Wildcard Subdomain Matching

You can use `[*.domain.com]` syntax to match any subdomain of a domain:

```ini
# Match any subdomain of example.com
[*.example.com]
header = X-API-Key: shared-key

# Match any subdomain of api.example.com (more specific)
[*.api.example.com]
header = X-API-Key: api-specific-key

# Exact match always takes priority
[admin.example.com]
header = X-API-Key: admin-key
```

**Matching rules:**

- `*.example.com` matches `api.example.com`, `a.b.example.com`, etc.
- `*.example.com` does **not** match `example.com` itself
- Exact matches always take priority over wildcard matches
- When multiple wildcards match, the most specific (longest suffix) wins
- Only one host config section is applied per request (no merging across sections)

### Host Section Rules

- Section names should be the exact hostname (without protocol or path), or a wildcard pattern like `*.domain.com`
- Do not add a port or a scheme. A name such as `example.com:8443` is an error.
  A section applies to all ports of its host
- Write an IPv6 address with or without brackets: `[::1]` or `[[::1]]`
- `fetch` compares section names and request hosts in one standard form. Letter
  case, a final dot, Unicode or punycode spelling, and different spellings of
  an IPv6 address do not change the result
- Two sections for the same host are an error, also when their spelling is
  different. The error shows both line numbers
- Host-specific settings override global settings
- Command-line flags override both global and host-specific settings
- Multiple headers and query parameters are merged in global, host-specific,
  then CLI order.
- The `ca-cert`, `cert`, and `key` files of a host section are read only for a
  request to that host. A missing file in another host's section is not an
  error.

## Configuration Examples

### Basic Global Configuration

```ini
# Enable colored output and formatting
color = on
format = on

# Set reasonable timeouts
timeout = 30
redirects = 5

# Enable auto-update checks every 12 hours
auto-update = 12h

# Add common headers
header = User-Agent: fetch/1.0
```

### API Development Configuration

```ini
# Global API settings
format = on
color = on
timeout = 10

# Development API
[api.dev.example.com]
header = X-API-Key: dev-key-here
header = X-Environment: development
query = debug=1

# Production API (more restrictive)
[api.example.com]
header = X-API-Key: prod-key-here
timeout = 30
redirects = 3
```

### Enterprise/Corporate Configuration

```ini
# Corporate proxy settings
proxy = http://corporate-proxy.company.com:8080

# Internal services (allow self-signed certificates)
[internal.company.com]
insecure = true

# External APIs (strict security)
[external-api.vendor.com]
min-tls = 1.2
timeout = 60
header = X-Company-ID: company-identifier
```

## Configuration File Validation

`fetch` validates configuration files when loading them and will report errors. The `ca-cert`, `cert`, and `key` files of a host section are checked only for a request to that host:

```
config file '/home/user/.config/fetch/config': line 15: invalid option: 'invalid-option'
```

Validation errors may include:

- Invalid option names
- Invalid values for specific options (e.g., `color = invalid`)
- Malformed key=value pairs
- Empty host section names `[]`
- Host section names with a port or a scheme
- Two sections for the same host

## Best Practices

1. **Use host-specific sections** for API keys and service-specific settings
2. **Set reasonable timeouts** to avoid hanging requests
3. **Use global settings** for common preferences like colors and formatting
4. **Keep sensitive data secure** - configuration files may contain API keys
5. **Test configurations** with dry-run mode: `fetch --dry-run example.com`
6. **Use comments** to document complex configurations
7. **Enable auto-update** for security and feature updates

## See Also

- [Documentation index](index.md) - Complete user and maintainer guide index
- [CLI Reference](cli-reference.md) - All command-line options
- [Authentication](authentication.md) - Detailed authentication setup
- [Advanced Features](advanced-features.md) - DNS, proxies, HTTP versions, and TLS/ECH
- [Limits and safety](limits.md) - Shared caps and security invariants
