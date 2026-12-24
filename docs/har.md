# HAR recording

`--har PATH` writes one HTTP Archive (HAR) 1.2 sidecar while the normal
response continues through the usual output pipeline:

```sh
fetch --har request.har https://example.com
fetch --har request.har -o response.bin https://example.com/download
```

The file records the final effective exchange after redirects, retries, and
Digest authentication. Request and response headers retain duplicate values.
The `blocked`, `dns`, `connect`, and `ssl` timing fields are `-1` when they are
not available. `connect` includes the TLS time, which `ssl` also gives. The
`time` of the entry is the sum of the timings, with the TLS time counted one
time. HAR 1.2 does not permit `-1` for `send`, `wait`, and `receive`.
`wait` starts when the connection is ready, so it includes the time to send the
request. `send` is always `0`, because `fetch` does not measure it separately.
The `comment` field of the timings says this, and also says when `wait` is `0`
because it is not available. `receive` is `0` when it is not available.

Header values that are not UTF-8 are read as ISO-8859-1. Query names and values
that cannot be decoded are stored as they are in the URL.

Request and response bodies are captured through a bounded streaming tee. Each
body is limited to 16 MiB. UTF-8 text is stored as `text`; binary data is stored
as base64 while within the limit. If a body is larger, the captured payload is
omitted entirely and the HAR contains:

```text
Body omitted by fetch because it exceeds the 16 MiB HAR capture limit
```

Unary gRPC calls are supported when a local schema or successful reflection
positively identifies the method as unary. Framed non-text bodies are base64
encoded and trailers and gRPC status remain in the exchange. Schema-less or
unresolved gRPC methods are rejected for HAR because their cardinality is not
known. WebSocket sessions, DNS/TLS inspection, gRPC list/describe, dry runs,
and unbounded gRPC streams do not support HAR recording.

## Safety and sensitivity

HAR files are intentionally faithful reproductions. They can contain
Authorization headers, cookies, session tokens, request bodies, and response
bodies. Store them with private permissions, review them before sharing, and do
not commit them to a repository.

The HAR destination cannot be `-` and cannot be the response output path. The
file is written to an exclusive temporary file and committed atomically. Use
`--clobber` to replace an existing regular file. Symlink destinations are
rejected.
