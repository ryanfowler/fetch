# WebSocket

`fetch` supports WebSocket connections for real-time bidirectional communication.

## Basic Usage

Connect using `ws://` or `wss://` URL schemes:

```sh
fetch ws://echo.websocket.events
fetch wss://echo.websocket.events
```

## Sending Messages

### Initial Message

Use `-d` or `-j` to send a single message on connect:

```sh
fetch ws://echo.websocket.events -d "hello"
fetch ws://echo.websocket.events -j '{"type": "subscribe", "channel": "updates"}'
```

### Piped Input

Pipe lines from stdin — each line is sent as a separate text message. Empty lines are preserved, and both LF and CRLF endings are accepted:

```sh
echo "hello" | fetch ws://echo.websocket.events
printf "msg1\nmsg2\n" | fetch ws://echo.websocket.events
```

Use `--ws-message-mode` to select the message type:

```sh
# Auto-detect the initial payload; piped input remains line-delimited text
fetch --ws-message-mode auto ws://api.example.com/ws -d "hello"
# Require UTF-8 text for the initial payload and piped input
fetch --ws-message-mode text ws://api.example.com/ws
# Stream stdin as bounded binary WebSocket messages, preserving newlines
cat payload.bin | fetch --ws-message-mode binary ws://api.example.com/ws
```

The initial payload and each text line are limited to 16 MiB. Binary stdin uses bounded reusable chunks. After stdin reaches EOF, `fetch` sends a normal close frame and waits for the peer close response while receiving in-flight messages. Cancellation closes the connection and input source.

If the server closes the connection, `fetch` stops reading stdin and does not send the remaining input. A close with code 1000 or 1001, or without a code, is normal, and the exit code is 0. For other codes, `fetch` prints the code and the reason, and the exit code is 1.

When stdin/stdout/stderr are terminals, `fetch` opens an interactive prompt. Type a message and press Enter to send it. Empty entries are valid messages. Ctrl+D performs a normal close handshake; Ctrl+C cancels the connection. Interactive history is byte-bounded.

You can enter or paste more messages while `fetch` sends a message. `fetch` queues up to 16 MiB of messages and sends them in order. If a send fails, `fetch` discards the queued messages and shows the number of discarded messages in the status line. Ctrl+D closes the connection after all messages are sent.

With `-d @-` or `--json @-`, the initial message is read from stdin. The prompt would read the same terminal, so `auto` does not open the prompt when the message comes from stdin, and `on` returns an error before `fetch` connects. On a terminal, type the message, press Enter, and then press Ctrl+D to send it. `fetch` then prints the server messages until the server closes the connection or you cancel. This is also true when stdin is a pipe or a file.

Control this behavior with `--ws-interactive`:

```sh
# Automatically use the prompt when attached to a terminal
fetch ws://api.example.com/stream --ws-interactive auto

# Require the prompt, failing if stdio is not a terminal
fetch ws://api.example.com/stream --ws-interactive on

# Disable the prompt and stream server messages to stdout
fetch ws://api.example.com/stream --ws-interactive off
```

## Output

- **Text messages**: Written to stdout. JSON messages are automatically formatted when connected to a terminal.
- **Binary messages**: A `[binary N bytes]` indicator is printed to stderr.
- **Formatting**: Use `--format on` to force JSON formatting, or `--format off` to disable it.

```sh
# Force JSON formatting
fetch ws://api.example.com/stream --format on

# Disable formatting
fetch ws://api.example.com/stream --format off
```

## Verbose Output

Use `-v` flags to see connection details:

```sh
# Show response status and headers
fetch -v ws://echo.websocket.events -d "hello"

# Show request and response headers with prefixes
fetch -vv ws://echo.websocket.events -d "hello"
```

## Authentication

Basic, Bearer, AWS SigV4, mTLS, session cookies, and custom headers can apply
to the HTTP upgrade handshake. Digest authentication is not supported for
WebSockets:

```sh
fetch --bearer mytoken ws://api.example.com/ws
fetch --basic user:pass ws://api.example.com/ws
fetch -H "Authorization: Bearer mytoken" ws://api.example.com/ws
```

## Subprotocols

Specify WebSocket subprotocols via the `Sec-WebSocket-Protocol` header:

```sh
fetch -H "Sec-WebSocket-Protocol: graphql-ws" wss://api.example.com/graphql
```

## Timeout

The connect timeout covers DNS, proxy, TCP, and TLS setup. The request
`--timeout` applies to the WebSocket handshake only. After a successful
handshake, the connection stays open until the server closes or the operation
is canceled:

```sh
fetch --timeout 5 ws://api.example.com/ws
```

## Limitations

- WebSocket requires HTTP/1.1 for the upgrade handshake. Forcing HTTP/2 or HTTP/3 is rejected; HTTP/1.1 remains supported.
- WebSocket uses the normal proxy, DNS, TLS, ECH, and session-cookie configuration.
  WSS uses the same ECH policy and connect budget as HTTPS.
- WebSocket (`ws://` / `wss://`) cannot be combined with `--grpc`,
  `--grpc-list`, `--grpc-describe`, `--form`, `--multipart`, `--xml`, `--edit`,
  `--output`, `--remote-name`, `--remote-header-name`, `--copy`, `--clobber`,
  `--discard`, Digest authentication, redirects, ranges, `--compress`,
  `--no-encode`, `--ignore-status`, or retry/retry-delay flags.
- Incoming WebSocket messages are limited to 16 MiB.
- Binary messages are written byte-for-byte to a pipe or redirected stdout. A terminal receives only a safe size indicator.
- The pager and image rendering do not apply to WebSocket output; fetch warns when these options are selected.
- `--har`, `--article`, `--copy`, `--discard`, `--remote-name`,
  `--remote-header-name`, and `--output` are rejected before connecting.
