# ProxyScope — Product Design Document

| | |
|---|---|
| Status | Implemented (v1) |
| Date | 2026-12-01 |
| Scope | v1 |

## 1. Overview

ProxyScope is an intercepting HTTP(S) proxy for developers. It forwards traffic from
client applications to their destinations and captures the complete details of every
exchange: request line, headers, bodies, response status, headers, bodies, timing, and
WebSocket frames. Captures are written to files that can later be reopened for
inspection in a web GUI. Behaviour can be extended at runtime with WebAssembly modules
without recompiling the proxy.

### 1.1 Requirements

| # | Requirement | How it is met |
|---|---|---|
| R1 | Backend written in Go | Single Go binary (`cmd/proxyscope`), stdlib-first |
| R2 | Modules without recompilation | WASM modules loaded at runtime via wazero, hot-reloaded from a directory |
| R3 | Performance & low latency | Streaming pass-through, bounded tee capture, async persistence, pooled upstream connections, module fast-path |
| R4 | Write captures to files and load them later | Append-only binary capture files (`.pxc`), indexed on open; HAR import/export |
| R5 | Frontend GUI | React + TypeScript SPA, embedded into the binary |
| R6 | List of exchanges with click-through details | Virtualized list + detail pane (headers, bodies, timing, WS frames) |

### 1.2 Design decisions (agreed with product owner)

| Topic | Decision |
|---|---|
| HTTPS | Full TLS interception (MITM) with a locally generated root CA; allow/deny host lists; non-intercepted hosts are tunnelled opaquely |
| Module mechanism | WebAssembly (wazero, pure Go, no cgo) |
| Module capabilities | Observe **and** modify: rewrite request/response, block, or synthesize a mock response; body access is opt-in |
| GUI | Web UI embedded in the Go binary with live streaming of traffic; can also open saved capture files |
| File format | Custom append-only binary format with zstd compression; HAR 1.2 export/import for interoperability |
| Large bodies | Always stream; capture up to a configurable cap (default 10 MiB per body), mark truncated beyond it |
| Deployment | Local single-user developer tool; UI/API bound to `127.0.0.1`, no authentication |
| v1 scope extras | HTTP/2, WebSocket frame capture, search & filter in the UI |
| Out of scope for v1 | Multi-user auth, HTTP/3/QUIC |
| Repeater (added) | Scriptable resend: JS scripts in a browser worker, requests sent by the backend, data-driven runs with assertions (§9.1) |
| Interception (added) | Hold, edit, forward or drop live requests and responses before they continue (§9.0) |
| Analytics (added) | Aggregated view of a session: domains, site tree, parameters, MIME types, and passive technology/auth fingerprinting (§9.2) |
| Dead links (added) | References are extracted from captured bodies; requests are only sent when the user starts a check (§9.2.2) |
| Sessions (added) | Startup continues the last capture; `-new` starts a fresh one (§6) |
| AI assistant (added) | OpenAI-compatible providers; per-capability switches, risky actions need approval, secrets masked by default (§9.6) |
| Developer tools (added) | Encode/decode any selected text in place, plus a chained Decoder tab; runs entirely in the browser (§9.3) |

### 1.3 Non-goals

- Acting as a production reverse proxy or load balancer.
- Transparent (iptables/TPROXY) interception — clients are configured to use the proxy explicitly.
- Persisting captures in a database.

## 2. Architecture

```
                         ┌──────────────────────────── proxyscope (single binary) ─────────────────────────────┐
                         │                                                                                     │
 client ──HTTP/CONNECT──▶│  Proxy listener :8080                                                               │
                         │   ├─ absolute-URI HTTP ───────────────┐                                             │
                         │   └─ CONNECT ─▶ peek 1st byte         │                                             │
                         │        ├─ TLS & host allowed ─▶ TLS server (leaf cert from CA cache, ALPN h2/h1)    │
                         │        │                         └──▶ internal http.Server (h1 + h2) ─┐             │
                         │        ├─ plain HTTP ───────────────▶ internal http.Server ───────────┤             │
                         │        └─ denied / not TLS-able ─▶ opaque TCP tunnel (bytes + timing)  │             │
                         │                                                                       ▼             │
                         │                      Exchange handler ──▶ Module chain (request hooks, WASM)        │
                         │                               │                                                     │
                         │                               ▼                                                     │
                         │                    httputil.ReverseProxy ──▶ capturing RoundTripper ──▶ upstream    │
                         │                               │                (pooled http.Transport, h1/h2)       │
                         │                               ▼                                                     │
                         │                    ModifyResponse ─▶ Module chain (response hooks) ─▶ tee capture   │
                         │                               │                                                     │
                         │                     finished Exchange (non-blocking send)                           │
                         │                               ▼                                                     │
                         │                    Recorder goroutine ──▶ capture file (.pxc, zstd, batched flush)  │
                         │                               │                                                     │
                         │                               ▼                                                     │
                         │                    Session index (in-memory summaries + file offsets)               │
                         │                               │                                                     │
 browser ◀──HTTP/SSE────▶│  UI/API listener 127.0.0.1:8081: REST API, SSE live events, embedded SPA            │
                         └─────────────────────────────────────────────────────────────────────────────────────┘
```

### 2.1 Package layout

```
cmd/proxyscope/          main: flags, wiring, graceful shutdown
internal/config/         configuration struct and flag parsing
internal/ca/             root CA generation/loading, leaf certificate cache
internal/proxy/          listener, CONNECT handling, MITM, tunnelling, ReverseProxy wiring
internal/capture/        Exchange model, bounded tee bodies, WebSocket frame parser
internal/store/          capture file format (writer/reader/scanner), sessions, search
internal/har/            HAR 1.2 export/import
internal/module/         wazero host, module manager, instance pools, hot reload
internal/abi/, wire/     module ABI codec and its varint/byte encoding helpers
internal/intercept/      held-item queue, decisions, timeouts for live interception
internal/repeater/       raw and batched request sending for the Repeat view
internal/scripts/        saved repeater scripts on disk
internal/scratch/        scratchpad: scripts run as processes, workspaces, triggers, manual
internal/rules/          scope and capture-rule normalization and persistence
internal/analytics/      session aggregation, passive fingerprinting, references, per-capture index
internal/ai/             assistant: provider client, team of agents, budgets, approvals, secret masking
internal/api/            REST + SSE handlers
internal/webui/          go:embed of the built frontend (dist/)
sdk/                     Go SDK for module authors (compiled with GOOS=wasip1 GOARCH=wasm)
modules/examples/        example modules
frontend/                React + TypeScript + Vite SPA (src/decoder: codecs, selection decoder, Decoder tab)
docs/                    this document
```

## 3. Proxy core

### 3.1 Request paths

1. **Plain HTTP** — the client sends an absolute-form request (`GET http://host/path`). It
   is handled directly by the exchange handler.
2. **CONNECT** — the connection is hijacked and `200 Connection Established` is written.
   The first byte is peeked:
   - `0x16` (TLS handshake) and the host passes the MITM policy → wrap in `tls.Server`
     with a leaf certificate for the CONNECT host, ALPN `h2`, `http/1.1`.
   - Any other byte → treat as plaintext HTTP inside the tunnel.
   - Host denied by policy or MITM disabled → opaque bidirectional copy; a *tunnel*
     exchange (host, bytes in/out, duration) is still recorded.
3. Intercepted connections are pushed into a channel-backed `net.Listener` consumed by one
   internal `http.Server`. That server negotiates HTTP/2 via ALPN automatically (stdlib
   bundled h2) and serves HTTP/1.1 otherwise. The original CONNECT target is attached to
   the connection and surfaced via `ConnContext`, so requests are reconstructed as
   `https://<target><path>`.

### 3.2 Forwarding

- `httputil.ReverseProxy` with a `Rewrite` func that sets the outbound URL, preserves the
  client's `Host`, strips `Proxy-*` headers and does **not** add `X-Forwarded-*` headers
  (the proxy stays transparent).
- Upstream `http.Transport`: `ForceAttemptHTTP2`, large idle pools
  (`MaxIdleConnsPerHost=256`), keep-alives, `Proxy=nil` (prevents loops). Certificate
  verification is on by default (`-upstream-insecure` to disable).
- `BufferPool` backed by `sync.Pool` of 32 KiB buffers to avoid per-request allocations.
- Default flush behaviour auto-detects streaming responses (SSE, unknown length) and
  flushes immediately.

### 3.3 WebSockets

- Upgrade requests are forwarded as HTTP/1.1 (Go's Transport forces h1 for `Upgrade`).
- On `101 Switching Protocols` the backend connection (`res.Body` as
  `io.ReadWriteCloser`) is wrapped: bytes read from upstream are fed to a
  server→client frame parser, bytes written to upstream to a client→server parser.
  The proxy never re-frames traffic; parsing is a passive observer.
- The parser handles fragmentation, masking (client frames are unmasked for display),
  control frames and close codes. Each captured frame payload is capped (64 KiB).
- `Sec-WebSocket-Extensions` is stripped from the upgrade request by default so that
  `permessage-deflate` is not negotiated and payloads remain readable (configurable).
- The handshake exchange is recorded immediately; frames are persisted as batched
  records (every 64 frames or 250 ms) linked by exchange ID, and streamed live to the UI.

### 3.4 Errors

Upstream failures produce a `502 Bad Gateway` (or `504` on timeout) to the client and an
exchange with an `error` field, so failures are visible in the GUI.

## 4. TLS interception

- **Root CA**: ECDSA P-256, 10-year validity, generated on first run into
  `<data>/ca/ca.pem` + `ca-key.pem` (key file mode 0600). Downloadable from the UI
  (`/api/ca.pem`) with install instructions.
- **Leaf certificates**: one shared ECDSA P-256 leaf key; per-host certificates signed
  on demand (SAN = DNS name or IP), 1-year validity, `NotBefore` back-dated 1 h.
  Cached in memory; concurrent first requests for the same host are de-duplicated
  (single-flight), so each host costs exactly one signature.
- **Policy**: `-mitm` (default on), `-mitm-allow` / `-mitm-deny` comma-separated glob
  lists (`*.example.com`). Deny wins. Useful for certificate-pinned apps.

## 5. Capture model

### 5.1 Exchange

```
Exchange {
  ID            uint64            // monotonic within a session
  Kind          http | websocket | tunnel
  StartedAt     time
  Timing        { RequestSent (handed to upstream transport, i.e. proxy + module
                  overhead), FirstByte (response headers received), Completed }
                  — offsets from StartedAt
  ClientAddr    string
  Request       { Method, URL, Proto, Headers [ordered], Body, BodySize, Truncated }
  Response      { Status, Proto, Headers [ordered], Body, BodySize, Truncated }
  TLS           { Intercepted bool, ServerName, ALPN }
  Error         string
  Tags          []string          // set by modules ("modified-by:x", custom labels)
}
WSFrame { ExchangeID, Time, Direction (c2s|s2c), Opcode, Fin, Payload, Size, Truncated }
```

Headers are stored as `(name, value)` pairs, sorted by name (Go's `net/http` does not
preserve wire order), after module modification — the record reflects what was actually
sent upstream and returned to the client.

### 5.2 Bounded tee capture

Request and response bodies are wrapped in a tee reader: bytes stream to their
destination unchanged while the first `max-body` bytes are copied into a pooled buffer.
Beyond the cap, capture stops and `Truncated` is set; total `BodySize` is still counted.
The client never waits for capture. Bodies are stored as raw wire bytes (possibly
`Content-Encoding` compressed); decoding (gzip, deflate, br, zstd) happens on demand when
the UI requests details.

### 5.3 Capture rules (ignored MIME types)

Users can exclude content they don't care about (images, fonts, media, ...) from capture.
This reduces disk usage and keeps the list readable.

- **Rules**: a list of MIME patterns (`type/subtype`, `type/*` or `*/*`; case-insensitive;
  parameters such as `; charset=` are ignored) plus a mode:
  - `metadata` (default) records the exchange (URL, headers, status, sizes, timing) but
    not the body of the message whose `Content-Type` matched. The message is flagged
    `Skipped` and its byte size is still counted.
  - `drop` does not record the exchange at all. The number of dropped exchanges is
    exposed as the `ignored` counter.
- **Matching**: the request `Content-Type` is checked when the request arrives (after
  request modules run). The response `Content-Type` is checked when the response headers
  arrive (after response modules run). Either side can trigger the rule. WebSocket
  frames and tunnels are not affected.
- **Cost**: rules are held in an atomically swapped, pre-compiled form (an exact-match
  set plus a type-wildcard set), so a check is a couple of map lookups with no locking and
  no allocation. Skipped bodies are only counted (a tee with a 0-byte limit); dropped
  responses aren't wrapped at all. Proxied traffic is never altered.
- **Configuration**: edited live in the GUI (`GET`/`PUT /api/settings/capture`) and saved to
  `<data>/settings.json`. The `-ignore-mime` / `-ignore-mode` flags override and replace the
  saved rules at startup.
- **File format**: exchange records are now version 2, which adds a `skipped` flag per
  message. Version 1 records still decode.

### 5.4 Scope

Scope reduces the number of tracked requests to the ones the user is working on.

- **Model**: `include` prefixes define the scope (an empty list means everything);
  `exclude` prefixes then remove parts of it. A request is in scope if
  `(include is empty OR it matches an include) AND it matches no exclude`.
- **Prefix syntax**: `[scheme://]host[:port][/path-prefix]`.
  - The scheme is optional: `http`/`https`, with `ws`/`wss` as aliases.
  - The host matches case-insensitively. `*.example.com` matches the apex domain and all
    of its subdomains.
  - With no port, any port matches.
  - The path prefix is a case-sensitive plain prefix of path+query. An omitted path or
    `/` means the whole host.
  - Prefixes are validated and stored in canonical form.
- **Out-of-scope requests** are forwarded normally (modules still see them) but never
  recorded. No capture work is done: no tee buffers, no recorder traffic.
- **TLS pass-through**: at CONNECT time the proxy asks whether any URL on `host:port`
  could be in scope. That's false when no include rule matches the host, or when an
  exclude rule covers the whole host. If so, the connection is tunnelled without
  decryption and without a record. This saves CPU and avoids certificate errors on
  unrelated sites. Hosts excluded only by a path are still decrypted, since some of
  their URLs are in scope.
- **Counters**: the `outOfScope` counter covers both skipped requests and skipped
  connections, and is shown in the status bar.
- **Matching cost**: rules are pre-parsed and swapped atomically, so a check is a short
  loop over parsed rules with no locking and no allocation beyond `url.URL` accessors.
- **Configuration**: the GUI scope editor includes a "test a URL" helper that evaluates
  the unsaved draft. Right-click on a row (or **Scope ▾** in the detail pane) offers
  include/exclude host or directory prefix, with undo. Settings are saved in
  `<data>/settings.json` alongside the capture rules. The `-scope-include` /
  `-scope-exclude` flags override them at startup.
- **Saved captures**: `scope=1` on the exchange list and HAR export endpoints filters
  recorded exchanges by the *current* scope. The GUI's **In scope only** filter uses it
  for older capture files and imported HARs.

### 5.5 Highlights

Users can highlight exchanges with one of six fixed colors (red, orange, yellow, green,
blue, purple) and attach a note (≤ 1000 characters). Color and note are independent: an
entry can have either or both, and only entries with a color count as highlighted.

- **Storage**: a sidecar file `<capture>.pxc.marks.json` next to the capture
  (`{"version":1,"marks":{"<id>":{"color":"red","note":"…"}}}`), written atomically
  (temp file + rename) and removed when the last highlight is cleared. Capture files
  stay append-only, and saved captures can be highlighted without opening them for
  writing. Deleting a capture deletes its sidecar. Copy both files to move a capture
  with its highlights.
- **Summaries** carry `highlight` and `note`, overlaid from the sidecar at read time
  (they are not part of the `.pxc` summary record).
- **Filter**: `highlight=any` or `highlight=red,blue` on the exchange list and HAR
  export endpoints. Free-text search also matches notes.
- **Updates**: `PUT /api/sessions/{sid}/marks` changes many exchanges at once and
  broadcasts the changed summaries as an `exchanges` SSE event for that session.
- A sidecar that cannot be parsed is left untouched: its capture shows no highlights
  and highlight changes are refused rather than overwriting it.

### 5.6 Pipeline

1. On completion (response body closed, or error) the exchange is sent to the recorder
   over a buffered channel with a **non-blocking send**. If the channel is full, the
   capture is dropped and a `dropped` counter increments — proxying is never slowed by
   disk I/O.
2. The recorder goroutine encodes, compresses and appends records, and flushes when the
   channel drains (natural batching under load).
3. After a record is flushed, its summary is added to the session index and broadcast
   to SSE subscribers. Details are read back from the file via `ReadAt` on demand, so
   memory usage is bounded by summaries, not bodies.

## 6. Capture file format (`.pxc`)

Append-only, self-describing, crash tolerant. All integers little-endian.

```
File header (16 bytes):
  magic   [8]  "PXSCOPE\x00"
  version u16  = 1
  flags   u16  bit0 = zstd compression
  reserved[4]

Record:
  length      u32   total length of the remaining record bytes
  type        u8    1 = exchange, 2 = websocket frame batch
  crc32c      u32   over summary + payload
  summaryLen  u32
  summary     [summaryLen]   uncompressed binary summary
  payload     [...]          zstd-compressed full record
```

- **Summary** contains everything the list view needs (id, kind, time, method, URL,
  status, sizes, content type, duration, tags, error flag). Opening a file scans only
  record headers + summaries and seeks over payloads, so multi-GB files open quickly.
- **Payload** is a versioned binary encoding (uvarint lengths) of the full exchange or
  frame batch.
- A torn final record (crash, power loss) is detected via length/CRC and ignored; all
  preceding records remain readable.
- Live captures go to `<data>/captures/<timestamp>.pxc`; a new file can be started
  ("rotate") from the UI at any time.
- **Resuming**: startup continues the last live capture unless `-new` is given, and any older
  capture can be resumed from the UI. Resuming appends; it cuts off a torn final record and
  refuses files damaged elsewhere. The live file is locked, so two processes never write to one
  capture. The last capture and the names users give sessions are in `captures/sessions.json`.

### 6.1 HAR interoperability

- Export any session (optionally filtered) as HAR 1.2. Bodies are text when valid UTF-8,
  otherwise base64 with `encoding: "base64"`. WebSocket frames use Chrome's
  `_webSocketMessages` extension.
- Import a HAR file → converted into a new `.pxc` file and opened.

## 7. Module system (WASM)

### 7.1 Runtime

- wazero runtime with the compiler backend and an on-disk compilation cache
  (`<data>/cache/wazero`), so restarts don't recompile modules.
- Modules are `*.wasm` files in `<data>/modules` (`-modules` flag). The directory is
  polled (2 s) for added/changed/removed files; changes are compiled in parallel in the
  background and swapped in atomically. In-flight calls finish on the old version.
  Typical load time: ~1–2 s for a first compile of a Go module, ~50 ms from cache.
- Each module is compiled once and instantiated into a **pool** of instances (wasm
  instances are single-threaded). The pool grows on demand up to `GOMAXPROCS × 2`.
- WASI preview1 is provided (needed by the Go runtime) with no filesystem, no network,
  and stdout/stderr routed to the proxy log under the module name.
- Each hook call has a deadline (`-module-timeout`, default 100 ms). A call that exceeds
  it is aborted (`WithCloseOnContextDone`), the instance is discarded, the exchange
  continues unmodified, and the error is logged and tagged.

### 7.2 ABI (v1)

Guest exports:

| Export | Signature | Purpose |
|---|---|---|
| `pxy_abi_version` | `() -> u32` | Must return `1` |
| `pxy_info` | `() -> u64` | Packed `(ptr<<32 \| len)` of encoded manifest |
| `pxy_input` | `(size u32) -> u32` | Returns pointer to a guest buffer of at least `size` bytes |
| `pxy_on_request` | `(len u32) -> u64` | Input at buffer; returns packed ptr/len of action (len 0 = continue) |
| `pxy_on_response` | `(len u32) -> u64` | Same, for responses |
| `_initialize` | `()` | Optional (WASI reactor init); called once per instance |

Host imports (module `proxyscope`): `log(level u32, ptr u32, len u32)`.

**Manifest**: name, version, description, priority (lower runs first), flags:
`HOOK_REQUEST`, `HOOK_RESPONSE`, `NEED_REQUEST_BODY`, `NEED_RESPONSE_BODY`,
`DECODE_BODIES` (host decodes `Content-Encoding` before handing bodies to the module).

**Messages** are compact binary (length-prefixed strings, header pair lists, optional
body with a "not provided" marker). The response hook also receives the request's method
and URL for context.

**Actions**: `Continue`, `Modify` (any of method/URL/headers/body/status; unspecified
fields unchanged), `Respond` (short-circuit with a synthetic response — used for block
and mock), plus optional tags to attach to the exchange.

### 7.3 Performance rules

- If no module registers a hook, the hook stage is skipped entirely (zero overhead).
- Bodies are buffered **only** if at least one active module requests them, and only up
  to `max-body`; larger bodies are passed to modules as "not provided" and stream
  normally.
- Header-only modules never cause buffering, so streaming responses stay streaming.

### 7.4 SDK

`sdk/` provides a Go package for module authors (standard Go ≥ 1.24,
`GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared`). Authors implement:

```go
func init() {
    sdk.Register(sdk.Module{
        Name: "add-header", Version: "1.0.0", Priority: 100,
        OnRequest: func(r *sdk.Request) sdk.Action {
            r.Headers.Set("X-Debug", "1")
            return sdk.Modify(r)
        },
    })
}
func main() {}
```

The ABI is language-neutral; Rust/TinyGo/Zig modules can implement it directly.
Example modules: `add-header`, `block-hosts` (mock 403), `tag-errors`, `json-charset` (adds a missing
`charset=utf-8` to `application/json` requests and responses).

## 8. API (127.0.0.1:8081)

| Method & path | Description |
|---|---|
| `GET /api/status` | Proxy address, live session, counters (exchanges, dropped, bytes), version |
| `GET /api/sessions` | Capture files + live session |
| `POST /api/sessions/live/rotate` | Start a new live capture file |
| `POST /api/sessions/{sid}/resume` | Continue recording into an older capture |
| `PUT /api/sessions/{sid}/name` | Display name `{name}`; `""` removes it |
| `GET /api/sessions/{sid}/exchanges?q=&method=&status=&host=&type=&body=1&regex=1&highlight=&after=&limit=` | Filtered summaries (`highlight=any` or comma-separated colors; `regex=1` treats `q` as a case-insensitive RE2 expression, 400 if invalid) |
| `GET /api/sessions/{sid}/exchanges/{id}` | Full details (headers, decoded bodies, timing, TLS) |
| `GET /api/sessions/{sid}/exchanges/{id}/body/{request\|response}?decode=1` | Raw/decoded body download |
| `GET /api/sessions/{sid}/exchanges/{id}/frames` | WebSocket frames |
| `PUT /api/sessions/{sid}/marks` | Highlight/note: `{ids, color?, note?}`. `""` clears that field; omitted fields are kept (§5.5) |
| `GET /api/sessions/{sid}/har` | HAR export (honours the same filters) |
| `GET /api/sessions/{sid}/analytics?<filters>&domain=` | Analytics report (§9.2) over the filtered exchanges; `domain` limits everything except the domain list to that host and its subdomains; `pending` counts exchanges not indexed yet, `check` is the link check's progress |
| `POST /api/sessions/{sid}/links/{check\|stop}?<filters>&domain=&recheck=1` | Request the unvisited links (§9.2.2), or stop |
| `GET /api/ai`, `PUT /api/ai/settings`, `GET /api/ai/models` | Assistant (§9.6): chat, settings (never the key) and tools / settings / the provider's models |
| `GET /api/ai/audit?q=&type=&chat=&limit=`, `GET /api/ai/audit/{id}`, `GET /api/ai/audit/file` | AI audit log: newest matches with shortened text / one record in full / the whole file |
| `POST /api/ai/{send\|stop\|reset\|decide}` | Chat: `{session, text, exchanges, note}`; approval: `{n, decision: allow\|chat\|deny\|change, text}` |
| `POST /api/ai/{open\|delete}`, `/{branch\|leave-out\|put-back}` | Saved chat `{id}` / question `{n}` of the open chat |
| `GET /api/ai/chats` | Saved chats, latest first |
| `GET /api/ai/agents/{id}` | Steps of one agent (the chat has only the coordinator's) |
| `POST /api/ai/scripts/{id}/run`, `/result` | A tab takes an approved script, and the response stays open while it runs / returns its output |
| `GET`/`POST /api/sessions/{sid}/notes` | Case notes / add (`id` 0), change, or remove (empty text) one: `{id, text, important}` |
| `GET`/`POST /api/sessions/{sid}/artifacts` | Artifacts and exchanges still to search / add `{kind, name, value}` or `{remove: id}` |
| `GET`/`POST /api/settings/artifacts` | Artifact patterns / add, change or switch one by name: `{name, kind, regex, off, remove}` |
| `POST /api/import/har` | HAR upload → new session |
| `DELETE /api/sessions/{sid}` | Delete a capture file (not the live one) |
| `GET /api/events` | SSE stream: `exchange`, `frames`, `stats`, `modules`, `session`, `ai`, `ai-script` events |
| `GET /api/modules`, `POST /api/modules/{name}/enabled` | Module list, enable/disable |
| `GET /api/ca.pem` | Root CA certificate download |
| `GET /api/intercept`, `PUT /api/intercept/settings` | Interception state (settings + held items) and settings |
| `GET`/`POST /api/intercept/items/{id}` | Held item with its message / decision `{action, head, body, keepBody, interceptResponse, response}` |
| `POST /api/intercept/forward-all`, `/drop-all` | Bulk decisions |
| `POST /api/repeat/raw` | Raw mode: `{target, rawBase64, updateContentLength, normalizeCRLF, insecure, sni, timeoutMs, record}` → parsed response + exact sent/received bytes |
| `POST /api/repeat/send` | Repeater batch `{requests: [...]}` → NDJSON stream `{i, result}` in completion order; `?script=<id>`: within the limits of that AI script run |
| `GET /api/scratchpad`, `/manual` | Scripts and latest runs / the manual |
| `GET`/`PUT`/`DELETE /api/scratchpad/scripts/{name}`, `POST …/run`, `GET`/`PUT`/`DELETE …/files/{path}` | A scratchpad script and its workspace files; `PUT` with an outdated `modified` is a 409 |
| `POST /api/scratchpad/scripts/{name}/folder`, `/move` | Create a folder `{path}` / rename or move `{path, to}`; replaces nothing |
| `GET /api/scratchpad/runs/{id}`, `POST …/stop` | State and output of a run |
| `GET /api/scripts`, `GET`/`PUT`/`DELETE /api/scripts/{name}` | Saved repeater scripts |
| `GET`/`PUT /api/settings/scope` | Scope `{include: [...], exclude: [...]}` (+ `outOfScope` counter) |
| `POST /api/settings/scope/test` | Evaluate an unsaved scope against `{url}` → `{inScope}` |
| `GET /api/sessions/{sid}/security` | Security report (§9.4): scan state, progress, issues with settings applied |
| `POST /api/sessions/{sid}/security/{start\|pause\|resume\|stop\|rescan}` | Control the session's scan; returns the report |
| `GET`/`PUT /api/settings/security` | `{failOn, disabled, severity, suppress}`; unknown rule IDs are a 400 |
| `GET`/`PUT /api/settings/capture` | Capture rules `{ignoreMime: [...], mode: "metadata"\|"drop"}` (+ `ignored` counter) |

`sid` is `live` or a capture file name. Searching bodies (`body=1`) streams through the
file decoding payloads; summary-only filters are served from memory. In the GUI the `.*`
toggle next to the search box turns on regex mode, and the detail pane marks every match
of the active search (URL, headers, bodies) with the CSS Custom Highlight API, so the
JSON colouring is untouched, scrolling to the first match (`frontend/src/searchHighlight.ts`).
A bar at the bottom of the detail pane counts the matches on the open tab, steps through them
(↑/↓, F3/Shift+F3; the current one is marked in the accent colour) and links to the other
Request/Response tab when only that one matches. While a query runs (including the 250 ms
typing debounce) the search box shows a spinner, the count reads "Searching…" and the list fades.

## 9. GUI

React 19 + TypeScript + Vite, no heavy UI framework. Built into `internal/webui/dist`
and embedded with `go:embed`. During development, Vite proxies `/api` to the backend.

- **Toolbar**: session picker (Live / files), pause/resume live updates, autoscroll,
  clear view, new capture file, import HAR, export HAR, CA certificate download, status
  counters.
- **Filter bar**: free text (URL), method, status class (2xx/3xx/4xx/5xx/error), content
  type, host, highlight (all / any highlight / specific colors), plus "search bodies"
  toggle (server-side).
- **Exchange list**: virtualized table (fixed row height, handles 100k+ rows), sortable by
  every column (click header: ascending → descending → capture order; remembered per
  browser; auto-scroll is suspended while sorted); columns:
  #, time, method, host, path, status, type, size, duration, tags. Colour-coded status;
  keyboard navigation (↑/↓). Multi-select with Ctrl/Cmd+click, Shift+click,
  Shift+↑/↓ and Ctrl/Cmd+A. Highlighted rows get a tinted background and a colour
  stripe; notes are shown as a chip. Highlight the selection from the row context
  menu (colour swatches, *Add/Edit note…*) or with keys 1–6 (0 clears the colour).
- **Detail pane** (resizable split): tabs *Request*, *Response*, *Messages*
  (WebSocket), *Timing*. Headers as tables; body viewer with pretty-printed JSON/XML,
  raw text, hex dump for binary, image preview; truncation notices; copy-as-cURL.
- **Views**: *Traffic*, *Intercept* (§9.0), *Repeat* (§9.1), *Analytics* (§9.2),
  *Security* (§9.4), *AI* (§9.6) and *Decoder* (§9.3). Selecting text in any view offers in-place decoding (§9.3).
- Light/dark theme following the OS.

### 9.0 Live interception

Holds live traffic for manual review and editing (`internal/intercept`, `internal/proxy/intercept.go`).

- **What is held**:
  - Only when interception is **on**. It is never persisted as on, so the proxy always
    starts with it off.
  - Only **in-scope** HTTP requests that pass the filters: URL substring or
    `/regex/flags`, a method list, and *skip static files* (by extension or
    `Sec-Fetch-Dest`; on by default).
  - Never held: WebSocket upgrades, CONNECT tunnels, request/response bodies larger than
    `-max-body`, and `text/event-stream` responses. They are tagged
    `intercept:skipped-*`.
- **Where**:
  - Requests are held after request modules run, so you review what would actually be
    sent.
  - A response is held after response modules run, when the reviewer ticked *Intercept
    response* for that request or the global *Intercept all responses* is on.
  - The held body is buffered; the hold blocks only that exchange.
- **Editing model**:
  - The message is shown as raw HTTP/1.1 text: request or status line, headers (minus
    `Content-Length`/`Transfer-Encoding`, which are recomputed), blank line, body.
  - HTTP/2 requests are shown in HTTP/1.1 form.
  - Compressed response bodies are decoded for editing.
  - Binary bodies are not editable and are kept as-is.
  - Edits are validated server-side (request line, status line, header syntax) and
    rejected with a line-numbered error.
  - A **message forwarded without edits passes through unchanged**, including its
    original compressed bytes.
  - Editing `Host` changes the header. An absolute URL in the request line changes the
    destination.
- **Decisions**:
  - *forward* (optionally edited; request phase can also set `interceptResponse`);
  - *drop*: the request is not sent and the client receives an editable custom response
    (default `403`); in the response phase, the server's response is replaced.
- **Automatic decisions**: auto-forward unchanged on timeout (default 5 min,
  configurable, or never), when the client disconnects, or when interception is turned
  off. **Forward all** and **Drop all** act on the queue.
- **Capture**: the exchange records what was actually sent and returned, tagged
  `intercepted`, `intercepted-response`, `intercept:edited`, `intercept:response-edited`,
  `intercept:dropped`, `intercept:response-dropped`, `intercept:timeout`,
  `intercept:disabled`, `intercept:bulk` and `intercept:client-gone`.
- **UI**:
  - An **Intercept** view with a red badge counting held items, and a status-bar
    indicator while interception is on.
  - A settings bar, a queue with countdowns, and a raw HTTP editor (Ctrl/Cmd+Enter
    forwards).
  - *Intercept response*, Reset, Drop/Replace with an editable response, and
    confirmation before Drop all.
  - The queue updates live via the `intercept` SSE event.
  - Selecting text in the editor (a token, a parameter value) opens the selection
    decoder (§9.3); its *Replace selection* writes the decoded or re-encoded value back
    into the held message before it is forwarded.

### 9.1 Repeat

Lets developers resend captured requests and script data-driven request tests.

- **Modes**: each tab has a **Raw | Script** switch and keeps both representations.
  The last used mode becomes the default for new tabs.
  - **Raw**: an HTTP/1.x request editor (syntax highlighting, header-name completion)
    with a separate **Target** (`http(s)://host[:port]`), so the Host header can differ
    from where the request goes.
  - `POST /api/repeat/raw` dials a **new TCP/TLS connection** (ALPN `http/1.1`, optional
    SNI override and skipped verification) and writes the bytes exactly. Optional
    processing:
    - *Update Content-Length* edits or adds only that header line;
    - *CRLF line endings* normalizes the header block and never touches the body;
    - *Escapes* (`\r \n \t \0 \\ \xHH`, applied client-side) produce arbitrary
      bytes.
  - One response is read with `http.ReadResponse`. Interim 1xx responses are skipped,
    except 101. A tee captures the **exact response bytes**, including chunk framing.
    Unparseable responses still return the bytes received, with an error.
  - The UI shows request and response side by side (resizable). The response has
    parsed, raw-bytes and sent-bytes views (optionally showing CR/LF), timing (connect,
    first byte, total) and the TLS version. A per-tab **send history** (last 100,
    in memory) has previous/next and "Restore this request".
  - **Conversions**: *Raw → Script* regenerates the script from the parsed raw request.
    *Script → Raw* uses the last request the script actually sent. Both ask for
    confirmation in an in-app dialog when the destination was edited since it was
    generated.
  - Saved scripts (document version 2) store the mode and the raw request too.
- **Entry points**: **Repeat…** in every row's context menu and a **Repeat** button in the
  detail pane. Both open the exchange in a new repeater tab as a generated script: a
  `request` object (method, URL, headers without hop-by-hop/derived ones, and the body
  as `json`/`form`/`body`/`bodyBase64`) plus a `run(item, ctx)` with commented
  tailoring examples. **Traffic | Repeater** in the toolbar switches views. Repeater
  state lives in a module store, so tabs and running jobs survive view switches.
  Tabs (without results) are kept in `localStorage`.
- **Execution model**:
  - The script is compiled once with `new Function` inside a dedicated **Web Worker**.
  - It is instantiated per item with item-bound helpers (`send`, `expect`, `log`, …).
    This is how concurrent items keep their own assertions and logs without
    async-context tracking.
  - Shared state goes through `setup()` → `ctx.state`.
  - `fetch`, `XMLHttpRequest`, `importScripts`, `WebSocket`, `postMessage`, `self`
    etc. are shadowed. That isolation is best-effort: scripts are the user's own code,
    and the worker keeps them away from the UI and its DOM.
- **Sending**:
  - `send()` posts to the main thread. A `Dispatcher` batches calls (2 ms window, up to
    200 per batch) into `POST /api/repeat/send`.
  - The backend runs each batch concurrently and **streams NDJSON results in completion
    order**. That avoids the browser's ~6 connections per host limit: 300 concurrent
    sends complete in 2 HTTP requests.
  - The backend uses its own pooled `http.Transport` (HTTP/2, compression untouched).
    Any header can be set, including `Host`. Go's default User-Agent is suppressed.
  - Redirects are not followed unless requested. The timeout defaults to 30 s (max 5
    min).
  - Bodies are decoded for scripts (gzip/br/zstd/deflate), and the returned body is
    bounded by `-max-body`.
- **Data sources**:
  - none (run once);
  - JSON array;
  - CSV (RFC 4180, optional header row → objects);
  - wordlist (one item per line). Files over 256 KiB loaded from disk stay in memory
    instead of the textarea;
  - a script `data()` returning an array, iterable, generator or async iterable (up to
    5M items).
- **Run control**:
  - Concurrency 1–500, with a per-slot delay between items.
  - Pause/resume blocks before the next `send()`.
  - Stop aborts in-flight batches and resolves pending sends as `stopped`.
- **Assertions**:
  - `expect()` (soft) in the script.
  - No-code rules on status, body, a named header, all header lines, size or time:
    equals, contains, regex (`/pattern/flags`), `<`/`≤`/`>`/`≥`, exists.
  - Rules are evaluated against each item's primary response: the value returned by
    `run()`, otherwise its last `send()`.
- **Results**:
  - A virtualized table with status, time, size and pass/fail, plus a run summary
    (passed/failed/errors, avg time, rate, progress).
  - A detail view with assertions, logs, the returned value and every request/response
    the item sent.
  - **Open in Traffic** for recorded exchanges.
  - CSV/JSON export.
  - To bound memory, full request/response details are kept for the latest 500 rows.
- **Recording**: per-run toggle (default on). Recorded requests are tagged `repeater`
  and `run:<id>`.
- **Saved scripts**: `GET/PUT/DELETE /api/scripts/{name}` store the script, data
  config, options and rules as JSON in `<data>/scripts` (names validated, ≤ 8 MiB).
- **API protection**: all state-changing API requests must carry `X-ProxyScope: 1`.
  Browsers cannot send that cross-origin without a CORS preflight, which the server never
  approves. So other web pages cannot use the repeater as an open relay or modify
  settings.

### 9.2 Analytics

Summarises a session so a developer can see what an application talks to and how
(`internal/analytics`, `frontend/src/analytics`).

- **Index** (`index.go`): what is read from an exchange's bodies (body parameters, technology
  hits, references) is extracted once, in the background with half the CPUs, and saved next to the
  capture as `<capture>.pxc.index`. The live capture is indexed while it records.
- **Reports** combine these facts with the in-memory summaries, so they honour any filter
  without reading bodies and need no cache. While `pending` > 0 the UI shows progress and
  refreshes; it also follows a live session.
- The index is rebuilt when its format or the extraction rules change (`factsVersion`), and can be
  deleted safely, except that link check results are kept in it.
- **Report contents**:
  - **Domains**: hosts grouped by registrable domain (heuristic, not the public suffix
    list), always over all filtered exchanges so they can be used as scopes.
  - **Site tree**: host → path segments with counts; expand/collapse, search, copy.
  - **GET parameters**: from query strings, kept raw (still encoded) so drilling can
    search the captured URL text. Count, distinct values (capped at 1000) and the 20 most
    frequent values; values are cut at 200 characters.
  - **Body parameters**: from urlencoded, multipart (file parts shown as
    `<file: name>`) and JSON request bodies (dotted paths, arrays as `[]`).
  - **MIME types**: response count and bytes per content type.
  - **Technologies**: passive fingerprinting, below.
- **UI**: a domain sidebar picks the scope; values, paths, MIME types and hosts can be
  clicked to drill down, with breadcrumbs and *Back*. *Traffic →* opens the current
  drill-down as Traffic filters.

#### 9.2.1 Passive fingerprinting

Identifies each host's technology stack and authentication from traffic that was
already captured. It never sends a request.

- **Technology signals** (`fingerprint.go`, more signatures in `signatures.go`):
  - `Server`, `X-Powered-By`, `X-Generator` product tokens, mapped to a category through
    a table of known products; unknown servers are kept under their own name.
  - The OS from `Server` comments (`(Ubuntu)`, `(Win64)`) and distro version suffixes
    (`PHP/7.4.3-4ubuntu2`).
  - Tell-tale headers (CDN, WAF, hosting, cache, gateway, framework), cookie names
    (`PHPSESSID`, `JSESSIONID`, `laravel_session`, …) and, for HTML, the generator meta
    tags (plugins add their own), framework/library markers with versions, WordPress plugins and
    themes, default error pages that name a hidden server, and leaked debug pages (category
    *Debug*). A plugin's `?ver=` is often WordPress' own version, so it only shows in the evidence.
  - Scripts (jQuery, React, Vue, Next.js and Bootstrap versions, bundlers, SDKs), JSON (error formats of
    Spring Boot, FastAPI, NestJS…, Elasticsearch banners, GraphQL, JSON-RPC) and XML (SOAP, WordPress feeds).
  - Request headers of client libraries and tracing (htmx, Supabase, Sentry, Datadog, W3C Trace
    Context…). Credentials among them are masked.
  - URL paths (`.php`, `/graphql`, `/socket.io/`), only when the request succeeded and is not a probe
    of the active scan.
  - API styles: GraphQL, gRPC, gRPC-Web, Connect, SOAP, OData, tRPC, MCP, SSE, WebSocket and others.
  - Cookies the browser sent are only *implied* evidence, because a sibling subdomain or another port
    may have set them.
  - Implications (Laravel → PHP, IIS → Windows) are recorded as *implied* and replaced
    when direct evidence appears.
- **Third-party services** (`services.go`): analytics, monitoring, payments, support, feature flags,
  bot protection, consent, marketing, backend and AI services, by host. A service is credited to its own
  host, to the page that loads it (`src`), and to the in-scope app whose page called it
  (`Origin`/`Referer`); opening a link to a service's site doesn't count. Services a CSP only allows are *implied*.
- **Auth signals** (`auth.go`), in categories *Auth*, *Identity provider* and
  *Auth warning*:
  - JWT/JWE in `Authorization`, cookies, query parameters and bodies, with `alg`
    as the version and issuer/`kid` in the evidence.
  - `Authorization`/`WWW-Authenticate` schemes (Bearer, Basic, Digest, NTLM,
    Kerberos, AWS SigV4, Hawk, OAuth 1.0a, DPoP, …), API-key and CSRF headers.
  - OAuth 2.0 and OpenID Connect (authorization requests, PKCE, callbacks, token
    requests/responses, discovery documents, JWKS) and SAML 2.0.
  - Identity providers by request host, JWT issuer or cookie name. A provider is also
    credited to the in-scope app whose page called it (from `Origin`/`Referer`).
  - Warnings: unsigned JWT (`alg: none`), JWT with `jku`/`x5u`, credentials in the URL,
    Basic auth over plain HTTP.
- **Result**: per host, each technology with category, versions seen, how many
  responses showed it, the first piece of evidence and the exchange holding it.
  **Secrets are masked in evidence** (a short prefix and the length).
- **UI**: a *Technologies* card with one row of category-labelled chips per host
  (warnings first and highlighted, implied entries dashed), a filter over hosts and
  technology names, copy, and an expandable table with versions, counts and evidence.
- Rules are heuristics compiled into the binary; there is no external signature database. Patterns
  that would be slow on large bodies carry a keyword that is looked for first (`TestRuleKeywords`).

#### 9.2.2 References and dead links

- **Extraction** (`refs.go`): links, forms, scripts, styles and media in HTML, `url()`/`@import` in
  CSS, and URL-like strings in scripts and JSON. References from forms, scripts and JSON are
  marked *unsure*: they may need another method or not be links.
- References to captured or in-scope hosts that were never captured appear in the site tree as
  *not visited*. Other hosts are only counted.
- **Check** (`internal/api/analytics.go`): started by the user after a dialog listing the hosts. 4
  workers, 10 requests/s, at most 5000 URLs, HEAD then GET, no captured credentials, no redirects,
  not recorded. Paths that may change data (`/logout`, `/delete`…) are skipped.
- **Dead** means 404/410, or an HTML page where a file was expected (catch-all pages). No answer
  is *unreachable*; 429 and 5xx leave a link unchecked. If nothing answers at all, nothing is
  marked, because the network is the likely cause.

### 9.3 Developer tools: encoding and decoding

Lets developers read and tamper with encoded values while testing
(`frontend/src/decoder`). Everything runs in the browser; no data is sent to the server.

- **Codecs** (`codecs.ts`): URL (component or every byte), Base64, Base64URL, hex, HTML
  entities, `\uXXXX`/`\xXX` escapes, JSON string ↔ text, JSON pretty/minify, JWT decode
  and encode (re-sign with HS256/384/512 or `alg: none`), gzip and deflate (compressed
  output as Base64), MD5, SHA-1, SHA-256, SHA-512.
  - Text is UTF-8. Bytes that are not valid UTF-8 are carried as a Latin-1 "binary
    string", so a chain such as Base64 decode → gzip decompress works.
  - SHA and HMAC use WebCrypto, which browsers only offer in a secure context
    (`localhost` or HTTPS); MD5 is implemented locally.
- **Detection**: a candidate format counts only if decoding succeeds and the result
  reads as text (≤ 5% control characters). Order: JWT, JSON string, URL, Unicode
  escapes, HTML entities, gzip, deflate, hex, Base64, Base64URL. *Auto decode* applies
  the best match repeatedly, up to 6 layers (e.g. URL → Base64 → JSON).
- **Selection decoder** (`SelectionDecoder.tsx`), mounted once for the whole app, so it
  works in Traffic details, Intercept, Repeat and Analytics:
  - Selecting text shows a small chip naming the detected format. Clicking it opens a
    panel with the auto-decoded value and quick encode/decode buttons.
  - *Copy*; *Open in Decoder* (carries the steps over); *Edit & re-sign JWT*.
  - *Replace selection* for editable sources: code editors register a minimal handle
    (`decoder/editors.ts`) so the popover does not load CodeMirror, and textareas are
    edited through `execCommand('insertText')` to keep undo. The replacement is refused
    if the text changed since it was selected.
- **Decoder tab** (`DecoderView.tsx`): an input followed by a chain of steps, each
  running on the previous output and showing its own result or error. Each step
  suggests the next detected decoding; *Use as input* restarts the chain from an output
  (e.g. to edit decoded JWT claims, then add *JWT encode*). Input and steps are kept in
  `localStorage` for this browser only.

### 9.4 Security scanning (passive)

`internal/security`. Scans run **on demand**, never while capturing, and send no traffic.

- **Rules** (`rules.go`, `check.go`, `owasp.go`): one catalog entry per rule (ID, title, severity, CWE,
  OWASP 2021 category, description, fix). `Check(exchange)` runs all of them on one exchange
  and returns findings `{rule, where, evidence}`. Text rules look at the first 2 MiB of the decoded
  body. Rules that need a site signal (security headers) only look at 2xx HTML responses;
  loopback/private hosts are exempt from cleartext and internal-IP rules (local dev);
  exposed-file rules need a body signature, so SPAs that answer every path with
  `index.html` are not reported. `owasp.go` adds rules for the less covered categories, each
  built to fire only on clear evidence:
  - JWT HMAC secrets are checked offline against a list of well-known defaults.
  - Roles in cookies only count when the cookie is readable JSON (plain, URL-encoded or base64),
    not a signed format.
  - Raw SQL in parameters needs a real statement shape.
  - Session fixation is a POST to a login path that succeeded (set a cookie or redirected) without
    reissuing the session cookie.
  - Mass assignment skips admin paths.
  - Internal-URL parameters are ignored when the app itself runs locally.
  - File paths are not reported from JS bundles, whose module ids hold build paths.
  - Log content needs three timestamped log lines.

  Every expensive body pattern carries keywords (`TestPatternKeywords`).
- **Grouping**: `rule|host|method|path pattern|where`, where the path pattern replaces numeric,
  UUID, hex and long token segments with `{id}`. Site-wide rules (`PerHost`) drop method and
  path. Each group keeps the first evidence, a count and up to 20 example exchange IDs.
- **Persistence**: `<capture>.pxc.findings.json`, written atomically every second, on pause
  and at the end. It stores `rulesVersion` (results from older rules are flagged *stale*)
  and `done`, the number of exchanges scanned in capture order, so a scan resumes after a
  stop or restart and a growing live capture is scanned incrementally. Deleting a capture
  deletes the file.
- **Speed** (`passive.go`):
  - Expensive body regexes (SQL errors, stack traces, secrets) carry lower-case keywords they
    can't match without. The body is lowercased once, and a regex runs only when a keyword is
    present: about 10× faster on scripts. `TestPatternKeywords` checks that keywords never hide a
    match.
  - Body-rule results are cached per scan by a hash of request line, status, content headers
    and raw bodies. A repeated response replays its findings (counts stay right) without
    decoding or matching. Header rules still run per response.
  - Which exchanges get costly work is fixed before the scan, in capture order, so parallel
    workers give the same result as one: body fingerprinting goes to the first occurrence of
    each of a host's first 50 distinct HTML URLs, and retire.js and script fingerprinting to the
    first occurrence of each script URL.
  - `scanItems` runs `workers` goroutines (setting, default 1) over windows of 4×workers
    exchanges and commits results in capture order, so `done` stays a finished prefix.
  - Measured on an 82 MiB, 300-exchange capture: 90 s before, 6.6 s with 1 worker, 4.8 s
    with 4, with identical findings.
- **Jobs** (`scanner.go`): one job per session (passive workers as configured), with pause, resume, stop and rescan
  actions. The UI polls the report once a second while a scan runs.
- **Settings**: the `security` section of `settings.json` (kept as raw JSON by
  `rules.Store`, so saving capture rules or scope never drops it). Disabled rules,
  severity overrides and suppressions (rule + optional host) are applied when the report is
  built, so changing them never needs a rescan.
- **CLI**: `proxyscope scan` (`cmd/proxyscope/scan.go`) opens a `.pxc` or imports a `.har`
  into a temp dir, runs `ScanAll`, and writes text, JSON (also the `-baseline` format) or
  SARIF 2.1.0. Exit code 1 means the gate tripped.
- **Components** (`components.go`, `internal/vulndb`): during the scan each exchange also
  yields versioned components: the analytics fingerprinter (`analytics.Fingerprint`:
  Server/X-Powered-By tokens, generator tags, page markers) and, for scripts, retire.js
  extractors (file name, URL, banner in the first 512 KiB; each script URL once per scan,
  since a capture holds a copy per page load and matching costs ~0.4 s per large bundle). Distribution builds
  (`7.4.3-4ubuntu2`, or an OS token such as Ubuntu) are flagged, because vendors backport
  fixes without changing the upstream version. When the scan finishes (state `matching`),
  components are looked up:
  - retire.js advisories (version ranges) for scripts;
  - endoflife.date for the release cycle (`eol-component`) and the product's CPE, then NVD
    `cves/2.0?virtualMatchString=<cpe>:<version>` (NVD applies its version ranges; keyless,
    one request per 6 s) for everything that isn't a script;
  - CISA KEV raises any matching CVE to critical.

  A library seen as a page `<script>` tag and as the script itself is reported once (retire.js).
  One `vulnerable-component` issue per host and component version lists its advisories, worst
  first; its severity is the worst advisory's (CVSS ≥ 9 critical, ≥ 7 high, ≥ 4 medium).
  Sources are cached in `data/vulndb` for 24 h (404s too). A failed refresh uses the stale
  copy and adds a warning. A source with no data at all sets `vulnError`: the UI shows it and
  the CLI exits 2 (fail closed; `-vuln=false` opts out). OSV is not used: traffic only
  reveals packages through their scripts, which retire.js already covers.
### 9.5 Security scanning (active)

`internal/security/active.go`. Started only by an explicit action (`POST
/api/sessions/{sid}/security/active`, after a confirmation dialog that lists the targets, or
`proxyscope scan -active`).

- **Prober**: the only way probes are sent (through `repeater.Sender`, recorded with tags
  `probe`, `probe:<rule>`). Each request is checked against `active.targets` (compiled with
  the scope rules; an empty list refuses to start) and `active.methods`, rate-limited, and
  passes the job's pause gate. Redirects are never followed, so no hop can leave the targets.
  Probes go to the URL's host (a captured `Host` header is dropped).
- **Work list** (`activeWork`): one item per target origin (well-known paths) and per
  distinct endpoint: method + origin + path pattern + sorted parameter names, skipping static
  assets and `probe` traffic. Probed items are saved in `activeSeen`, so a stopped or paused
  scan continues and a grown capture only probes new endpoints.
- **Per endpoint**: a baseline replay (with the `primary` profile's credentials if set), then:
  access control when the request carried credentials (anonymous replay similar to the baseline →
  `active-auth-bypass`; otherwise each profile similar → `active-access-control`; forged JWTs →
  `active-jwt-none` / `active-jwt-unverified`); `Origin` and `X-Forwarded-Host` probes; and per
  parameter (query, form, top-level JSON strings, at most 20) XSS marker, quote → SQL error
  not in the baseline, `{{1337*1337}}` → `1787569`, shell `echo psx$((7*191))psx` →
  `psx1337psx`, traversal to `/etc/passwd` / `win.ini`, redirect to `psx-probe.invalid`
  (reserved TLD), and CRLF → injected header. "Similar" means word-set overlap ≥ 90% and
  lengths within 20%.
- **Per origin**: `/.env`, `/.git/HEAD`, actuator, phpinfo, server-status, OpenAPI paths…
  and a GraphQL introspection POST (if POST is allowed). Responses go through the passive
  rules, whose body signatures decide whether something is really exposed.
- **Expired credentials**: three baselines in a row refused (401/403) although the capture
  succeeded pause the job with an explanation. Refused endpoints are not marked done;
  resuming reloads the profiles and retries every endpoint refused in that streak. The CLI
  stops with an error instead.
- Auth headers removed for anonymous and other-user replays: `Cookie`, `Authorization`,
  `X-Api-Key`, `Api-Key`, `X-Auth-Token`, `X-Access-Token`.
- Findings from probe responses run through passive rules carry `where: "found by probe"`, so
  an active rescan drops them without touching the same rule found in captured traffic.
- Passive rescans keep active findings and progress; `active-rescan` drops them.
- **Discovery** (`discovery.go`): one work item per target origin, after the host items and
  before schemas. Seeds: captured URLs on the origin, which are never reported as found,
  plus links and routes in up to 300 captured HTML/JS responses, `robots.txt` (Allow/Disallow,
  Sitemap) and sitemaps (`<loc>`, nested indexes), and wordlist guesses under `/` and every captured
  directory. Then up to `depth` levels: each level's new candidates (deduplicated by method + path
  pattern + parameter names, ignoring a trailing slash; static assets skipped) are fetched by
  `concurrency` workers. Existing pages are scanned for more links and routes; redirects
  add their target; wordlist hits without a file extension, and paths ending in `/`, become
  directories for the next level's guesses (shallow first). Every request is a GET through the
  prober (targets, rate limit, pause), counted against `maxRequests` per host, followed by `delayMs`.
  - "Exists": not 400/404/405/410/429/5xx, and not the same as the directory's not-found
    baseline (one request to `<dir>/psx-nf-<random>`: same 3xx status, or same status with
    similar body, means "missing"). Without a baseline (limit reached, error) a candidate counts
    as unconfirmed, not found.
  - Found pages become `active-discovered-page` findings (`where` = how they were found), go
    through the passive rules (marked `found by probe`), are saved in `activeFound`, and are
    probed as endpoint items with the credentials discovery used: the captured ones, or the
    `primary`/first profile. A resumed scan probes saved pages with the profile credentials.
  - `active-auth-bypass` is only reported for endpoints that look protected (account/admin/API
    paths, JSON/XML), because credentialed requests to public pages (discovery's, or browsers'
    cookies) would otherwise all look like bypasses.
- **Destructive paths** (`destructivePath`: logout, sign-out, log-off, delete, remove, destroy,
  unsubscribe, deactivate, revoke, disable as a path word) are skipped everywhere: discovery
  candidates, captured endpoints and schema operations (which keep their schema findings,
  `noProbe`). `logout` is not in the wordlist.
- **Speed**:
  - Probe timeout is 10 s until an endpoint's baseline is known. After that its probes use
    4× the baseline time plus 2 s, clamped to 5–20 s (`fitTimeout`, passed through the context).
    If the baseline times out or can't connect, the endpoint is skipped: its other probes would
    hang the same way. This doesn't count toward expired credentials.
  - Each parameter gets a harmless unique value first (`canary`). XSS and template injection
    run only if it comes back in the body (XSS: HTML only), CRLF only if it comes back in a header,
    and command injection only if the response changed at all. SQL, path traversal and redirect
    probes always run: a query-only value or a file name with a fallback page can still be
    exploitable. A parameter that changes nothing costs 3 requests instead of 9.
  - Endpoint items run with `active.concurrency` workers (default 4). Host and discovery items
    run first, in order. The prober reserves rate-limit slots under a mutex, so the limit holds
    across workers. Refusals are counted across workers. On expiry, every endpoint refused since
    the last success is requeued, and a refusal from an item that started under older credentials
    (`credGen`), or that arrives while paused, is requeued too.
- **CLI**: `ActiveAll` runs the same `runActive` loop synchronously, with a gate that never
  pauses. Expired credentials end the run (`runErr`) instead of pausing.
- **Schemas** (`schema.go`): after the host items, the scan loads `active.schemas` (file paths,
  or URLs fetched through the prober), schemas the host probes discovered (`activeSpecs`,
  saved so a resumed scan still has them) and schema responses in the capture. A URL whose
  path contains `graphql` is sent the introspection query (POST if allowed, else GET).
  - OpenAPI 3 / Swagger 2 (JSON only): one operation per path, method and server. Relative
    servers resolve against the document URL, or the targets' origins for files. Parameters
    and bodies come from example → default → enum → a value generated from the type/format,
    following `$ref` (depth ≤ 4). Operations that need auth carry the `primary` profile (else the first).
  - GraphQL: one query per root query field. Scalar and enum arguments are passed as typed
    variables (probed as `gql-json`/`gql-query` parameters), and up to 10 scalar fields are selected.
    Fields needing an input object are skipped. Mutations are never generated.
  - Operations become work items (`schema <endpoint key>`) unless a captured endpoint has the
    same key. Disallowed or off-target ones are not sent, but their schema findings
    (`schema-operation-no-auth`, `schema-cleartext-server`, `schema-sensitive-field`) are still
    recorded. `activeNotes` reports what each schema yielded.
- Not done: time-based and boolean blind injection, nested JSON and header parameters,
  out-of-band (SSRF/XXE) detection, parallel probing (only discovery runs in parallel).

### 9.6 AI assistant

- **Provider** (`internal/ai/client.go`): `POST {baseUrl}/chat/completions` with tools. One chat at
  a time, not streamed. The backend makes the calls, so the key never reaches the browser.
- **Agents** (`internal/ai/chat.go`, `agent.go`; roles in `internal/api/ai_roles.go`): the coordinator has
  `ask_agent`, `propose_plan`, `add_note` and `free_context`. `ask_agent` runs a specialist with a fresh context
  holding its rules, the task and the case notes, and returns its report (at most 250 words by instruction). Several asks in one
  message run at the same time, at most three. Specialists don't call each other: they say what they need from
  another area and the coordinator asks. A test makes sure that every tool belongs to a role.
- **Saved chats** (`internal/ai/saved.go`): `data/ai-chats/<id>.json`, written after each question, each round of tool
  results and each change by the user. Only the coordinator's messages are kept; specialists keep their steps. Work cut
  off by a restart is marked as stopped, and a call without a result is dropped, since providers reject it. Approvals aren't saved.
- **What stays in a chat**: each message knows its question. Leaving one out moves its messages aside, so budgets, clean-up
  and the audit log need no special case. A branch is a saved copy up to a question, with a new ID and token count. Each
  question names its capture session, as any other question may be missing. A chat made with masking off can't go on with masking on.
- **Plans**: a question may use two specialists. More need an approved `propose_plan`, which then allows its
  steps plus one. After a refused plan no specialist can be asked for that question. This is enforced, not left to the model.
- **Budgets**: context thresholds apply to min(window, working budget). Data an agent hasn't read yet may exceed the
  budget up to twice. A specialist may use a third of the question's limit and 15 requests. When there is no room for another
  step, the last request forbids tools and asks for an answer with what is there. The check comes before a request, so
  specialists working at the same time can exceed the question's limit by about one request each.
- **Approvals**: one at a time across agents. The card names the agent. `EachTime` tools (scripts, plans) can't be allowed for the
  chat, and `Prepare` binds what was shown to what runs.
- **Scripts** (`internal/api/ai_scripts.go`, `frontend/src/repeater/aiRun.ts`): `run_script` announces the approved script
  with an `ai-script` event, and the first tab to claim it runs it. The tab is not trusted with limits: `/api/repeat/send?script=`
  checks host, count (at most 500) and ProxyScope's own ports for each request, doesn't follow redirects, always records, and refuses once
  the run has ended (10 minutes at most). `send({from})` reuses captured headers on the server, so the script never sees them.
  The worker file is served with `Content-Security-Policy: default-src 'none'`, because hiding `fetch` by name is easy to
  get around and the UI's API could approve actions. The development server doesn't send it, so AI scripts are refused there.
- **Artifacts** (`internal/artifacts`, `internal/api/artifacts.go`): regex patterns (22 predefined, some with a checksum test in code, up to 50 own, kept in the settings)
  run in the background over the text of each exchange: decoded `name=value` lines for URL, form, JSON and cookie values, headers, path
  segments, and at most 1 MB of bodies without fields. Values are unique per kind, keep their ID when patterns change, and are
  limited to 500 per pattern, oldest seen first out. WebSocket messages, probes of the active scan and the requests the assistant sends are not searched.
  A value is secret if its kind is (password, token, session, key, secret, card, iban, identity), if it is in a cookie, or if `Redact` would mask it where it was found, so a
  pattern the assistant writes can't unmask anything. References `{{artifact:ID}}` are filled in by the server only in what the
  assistant wrote, never in captured content that is resent, encoded for the URL, form or JSON they are in. In scripts only IDs in the
  approved text work. An answer that repeats a hidden value gets the reference back, but reading that exchange later relies on `Redact`.
  `Tool.Ask` makes a secret going to a new host, or from https to http, need approval even if the tool is allowed for the chat.
- **Case notes** (`internal/store/notes.go`, `internal/ai/notes.go`): `<capture>.notes.json`, at most 35 of 300
  characters, deleted with the capture. The assistant can replace its own but not the user's. Before each request an agent
  gets the notes that are new, changed or removed since its last one, masked and marked as untrusted, so there is no bus and
  no extra request. If a tool result that carried notes is dropped, all are sent again.
- **Important notes**: when the coordinator answers, each important note written during the question must be named ("note 5") in its
  answer, a task or a plan. Otherwise it is reminded once, and after that the user sees the open note. This checks that the
  note was dealt with, not how well. An agent that raised some is marked in the graph.
- **Tools** (`internal/api/ai_tools.go`): 32, most of them wrapping the REST handlers, so they get
  the same validation as the UI. Tools that are off are not sent to the model. Risky ones are off
  by default and each call waits for approve / allow for this chat / deny; the approval shows the
  resulting request, scan targets, link hosts or held items, not only the model's arguments.
- **Sessions**: tools work on the session the user is viewing. Each chat entry keeps its session, so
  its `#ID` links open there, and the model is told when the user switches.
- **Limits on tools**: captured headers and cookies are reused only on the server they came from,
  and requests to ProxyScope's own ports are refused, since the assistant could otherwise change
  its own permissions. A masked value used as an argument is an error. Auth profile headers are
  never shown to it.
- **Data navigation** (`internal/api/ai_data.go`): every list takes `offset` and `limit`, and ends with
  how many rows there are and the next offset; a page stays under 10,000 characters, below the 12,000
  at which the chat cuts results. `search_traffic` also filters by exact status, time, duration and
  size, sorts, returns chosen columns, and counts with `groupBy`. `get_exchange` gives the outline of a
  JSON body, values by path, or grep matches; `compare_exchanges` lists only differences. Unknown
  arguments (checked before any approval) and filter values are errors that name the valid ones, since
  ignoring them would answer another question.
- **Instructions**: the user's text is appended to the built-in rules (`ai.Rules`) in the system message,
  which is rebuilt for every request. Presets live in the UI (`frontend/src/ai/presets.ts`).
- **Audit log** (`internal/ai/audit.go`): append-only JSON lines in `data/ai-audit.jsonl`, mode 0600.
  A request repeats the whole conversation, so each message is logged once, before it is sent, and a
  `request` record tells how many messages went out, how many old results were shortened, which tools
  were offered, tokens and time. Replies are kept as received. It fails closed: without a log, no message is
  sent, no risky action runs and no setting changes. The API key is never logged and the assistant has no tool to read the log.
  A record's ID is its position in the file. Searching reads the whole file.
- **Token use**: results are plain text rather than JSON. Tool definitions cost an agent 250 to 1,250
  tokens per request by default (at most 1,700 with everything on). A chat ends at its token limit.
- **Context** (`internal/ai/context.go`): tool results over 400 characters are numbered with their size, and the
  newest message ends with the context used, the budget and the remaining tokens. The model removes
  results or all earlier turns with `free_context`, which is always on since it changes nothing but its own
  history; its notes stay as the arguments of that call. From 60% of the budget it is reminded, at 80% the oldest
  results it has seen are cut until 50%, then unseen ones if the request would not fit otherwise, and what
  still doesn't fit is not sent. Sizes are estimated
  (four characters per token) and corrected by the provider's last count. The window is the
  setting, else what `GET /models` reports (asked again with each message while unknown), else 32,000. Removals are
  logged as `context` records.
- **Masking** (`redact.go`) runs on whole bodies before they are cut. It is pattern-based, so it
  is best effort.

### 9.7 Autonomous tasks

`internal/ai/auto.go`. `POST /api/ai/send` with `task: {budget, grants}` runs the coordinator in a loop that ends with its
`finish_task` call instead of its first answer.

- **Grants** are names of risky tools and last for the task. They replace the approval, `EachTime` included, but not the `Ask`
  hook: a secret artifact going to a new host still waits. `CoveredBy` lets `scratch_run` stand for every script tool.
- **Budget**: replaces the limits per chat and question. When it is used up, the model sums up without tools, then the user
  decides about more. One specialist gets at most a third of the budget the user chose, or of the
  question limit if that is more: with less, it is cut off in the middle and the next one starts from nothing.
- **Context**: `save_progress` keeps a record in the system message. When dropping results isn't enough, `compact` removes whole
  steps (a call together with its results), oldest first; the task stays.
- **Idling**: an answer without a tool call gets a reminder; the third in a row ends the task.
- **Provider errors** 429, 408, 5xx and network failures are tried again after 5 s, 20 s, 1 min and 3 min.
- **Questions and approvals** share one queue. The `ai-notice` event lets the browser notify the user.

### 9.8 Scratchpad

`internal/scratch`, `internal/api/scratch.go`, `frontend/src/scratch/`. The manual, `internal/scratch/MANUAL.md`, is embedded and
served to the UI and the assistant.

- `<data>/scratchpad/<name>/script.json` holds code and settings in one file, replaced atomically. `workspace/` is the working
  directory. The code is copied there as `script.<ext>` when it is saved and before each run, so exactly the approved version
  runs. A copy changed by others is renamed, never used or overwritten, and the file API refuses to change the copy.
- The UI keeps the open tabs of each script (`bench.ts`, pure functions) in memory. All editors of a group stay mounted for their undo
  history. Highlighting comes from `@codemirror/language-data`, one lazily loaded chunk per language.
- The shebang is read by ProxyScope, not the kernel, so scripts also run on Windows and on `noexec` mounts.
- A run is a process group, killed as a whole at the end, on stop, at the time limit and when ProxyScope closes. On Windows,
  processes left behind by a script that ended by itself are not found.
- One run per script at a time. The last 1 MiB of output and the last 50 runs are kept in memory.
- Traffic triggers listen to the `exchanges` event, which is lossy under heavy load, so a script can miss exchanges.
- When the assistant changes the code of a script, its trigger is turned off; it can't set triggers.

## 10. Configuration

| Flag | Default | Meaning |
|---|---|---|
| `-listen` | `:8080` | Proxy listen address |
| `-ui` | `127.0.0.1:8081` | UI/API listen address |
| `-data` | `./data` | Data directory (captures, CA, modules, cache) |
| `-new` | `false` | Start a new capture instead of continuing the last one |
| `-modules` | `<data>/modules` | Module directory |
| `-max-body` | `10MiB` | Per-body capture cap |
| `-mitm` | `true` | Enable TLS interception |
| `-mitm-allow` / `-mitm-deny` | empty | Host glob lists |
| `-upstream-insecure` | `false` | Skip upstream certificate verification |
| `-module-timeout` | `100ms` | Per-hook deadline |
| `-ws-strip-extensions` | `true` | Strip WebSocket compression negotiation |
| `-queue` | `4096` | Recorder channel capacity |
| `-scope-include` / `-scope-exclude` | empty | URL prefixes (overrides saved scope) |
| `-ignore-mime` | empty | MIME patterns not to capture (overrides saved rules) |
| `-ignore-mode` | `metadata` | `metadata` (track without body) or `drop` (don't track) |

## 11. Security considerations

- The root CA key can impersonate any site for clients that trust it. It is generated
  locally, stored with 0600 permissions, and never leaves the machine. Users are told to
  trust it only on development machines.
- The UI/API binds to localhost only and has no auth (local tool decision). Binding it to
  another interface prints a warning. API requests carrying `Sec-Fetch-Site: cross-site`
  are rejected, so web pages open in the user's browser cannot read captured traffic.
- Body downloads are served with `Content-Security-Policy: sandbox` and as attachments, so
  captured HTML/JS never executes in the UI's origin.
- Capture files contain credentials, cookies and tokens; they are written with 0600
  permissions.
- The scratchpad runs programs as the user, so reaching the API means running code. The scratchpad is off unless the UI
  listens on loopback, or with `-scratchpad=false`. With a loopback UI the API accepts only `localhost` and IP addresses as `Host`,
  against DNS rebinding. The proxy refuses requests and tunnels of other machines to the UI, also for reading, since the
  proxy port is open to them by default. Other users of the same machine are not kept out.
- An approved script can use the whole API, including settings and approvals of the assistant.
- The assistant's provider receives what the assistant reads, masked by default (§9.6). Its key is in
  `settings.json` in plain text, with 0600 permissions, and is dropped when the provider changes.
  Captured content can try to steer the model (prompt injection); per-action approval is the defence.
- Modules are sandboxed by WASM: no filesystem or network access, bounded execution time.
- Fingerprinting is passive: it only reads captured exchanges. Credentials shown as
  evidence (Basic credentials, tokens, API keys) are masked.
- The developer tools never send selected text, secrets or JWT signing keys to the
  backend. The Decoder tab's input persists in `localStorage`, so it may hold tokens
  until cleared.

## 12. Testing strategy

- Unit tests: file format round-trip & torn-tail recovery, tee capture truncation,
  WebSocket frame parser, ABI codec, HAR round-trip, MITM policy globs, analytics
  aggregation, technology and auth fingerprinting (including evidence masking).
- Frontend codecs: a self-check run with `node frontend/src/decoder/codecs.check.ts`
  (known MD5/SHA vectors, round-trips, JWT re-signing against a known token, detection
  with and without false positives).
- Integration tests: `httptest` upstream servers (HTTP/1.1, HTTP/2 over TLS, WebSocket)
  driven through the proxy with a client trusting the generated CA; module chain with
  example modules.
- Benchmarks: proxied request latency overhead with capture on/off and with a
  header-only module.

## 13. Future work

HTTP/3, multi-user mode with auth, capture file retention policies, module
configuration UI, TLS/certificate fingerprinting, an on/off toggle for the selection
decoder.
