# ProxyScope

> **Disclaimer**: This was mostly made with Claude Code.

An intercepting HTTP(S) proxy for developers and security professionals. It captures full request and response
details (headers, bodies, timing, WebSocket frames), writes them to capture files you can
reopen later, and shows them in a web GUI. You can extend it at runtime with WebAssembly
modules, without recompiling.

See [`docs/DESIGN.md`](docs/DESIGN.md) for the full design.

Review [`docs/gallery.md`](docs/gallery.md) for the user interface screenshots.

## Quick start

Requirements: Go ≥ 1.24, Node + pnpm (only to build the UI).

```sh
make build            # builds frontend/ into the Go binary -> bin/proxyscope
make modules          # optional: builds example modules into ./data/modules
./bin/proxyscope      # proxy on :8080, UI on http://127.0.0.1:8081
```

Then send traffic through it:

```sh
export HTTP_PROXY=http://127.0.0.1:8080 HTTPS_PROXY=http://127.0.0.1:8080
curl --cacert data/ca/ca.pem https://example.com
```

Open http://127.0.0.1:8081 to watch traffic live. The first run generates a root CA in
`data/ca/ca.pem`. Clients must trust this CA before HTTPS traffic can be decrypted. The
**Setup** dialog in the UI explains how to install it. Install it only on development
machines.

## Features

- HTTP/1.1, HTTP/2 (to clients and upstream) and WebSocket, with frame-level capture
- TLS interception with per-host certificates generated on demand; `-mitm-allow` /
  `-mitm-deny` host globs; hosts that aren't intercepted are tunnelled and still recorded
- Bodies stream through unchanged. Each body is captured up to `-max-body` (default 10 MiB)
  and marked truncated beyond that
- Captures are written in the background to append-only, zstd-compressed `.pxc` files in
  `data/captures`. A crash loses at most the record that was being written
- Sessions continue: ProxyScope resumes the last capture when it starts (`-new` starts a fresh
  one). **Capture → Sessions…** names, resumes and deletes captures in bulk
- Analytics: domains, site tree, parameters, MIME types and technologies (servers, frameworks,
  libraries, API styles, databases, third-party services, sign-in methods). Each exchange is
  analysed once, in the background, and the result is kept in `<capture>.pxc.index`, so
  reopening a large capture is quick
- Dead links: URLs that captured pages, scripts, stylesheets and JSON mention but nobody
  visited show in the site tree. **Check links…** requests them (at most 10 per second, only on
  captured or in-scope hosts, without your cookies) and reports the broken ones with the pages
  that mention them, exportable as CSV
- An AI assistant that can use ProxyScope for you, also autonomously. See [AI assistant](#ai-assistant)
- A scratchpad for your own scripts in any language, which run on your machine and extend what you and the AI can do. See
  [Scratchpad](#scratchpad)
- The GUI has a virtualized exchange list that sorts by any column, filters (URL/tag text, host, method, status,
  type), server-side body search, and a detail view with pretty-printed JSON/XML, hex
  view, image preview, decoded gzip/br/zstd/deflate bodies, a WebSocket message view,
  timing and copy-as-cURL
- HAR 1.2 export (respects the current filters) and import
- Live interception: turn on **Intercept** to hold in-scope requests (narrowed by optional
  URL, method and static-file filters) before they are sent. You can edit a held request
  as raw HTTP, **forward** it, or **drop** it and answer the client with a custom
  response. Ticking **Intercept response** on a held request also holds its response, and
  **Intercept all responses** does this for every intercepted request. Responses can be
  edited or replaced the same way. Held items are auto-forwarded after a configurable
  timeout, **Forward all** and **Drop all** act on the whole queue, and interception
  always starts off. Captures record what was actually sent, tagged `intercepted`,
  `intercept:edited` and so on
- The repeater lets you resend and script requests. Right-click any request and choose
  **Repeat…** (or use the **Repeat** button in the detail pane). Each repeater tab has two
  modes:
  - **Raw** shows the full HTTP/1.1 request (request line, headers, body), which is sent
    byte-for-byte to a separate **Target**. Content-Length can be kept up to date, line
    endings turned into CRLF, and `\r` `\n` `\xHH` escapes interpreted for malformed
    or smuggling tests. The response appears side by side as a parsed view, the raw
    bytes or the exact sent bytes, with a send history you can step through.
  - **Script** opens the request as an editable JavaScript script.

  **Convert to script →** and **← Use last request as raw** move between the two modes.
  In Script mode, the script Run it over a JSON array, CSV, a wordlist (pasted or loaded from a
  file) or a `data()` generator, with configurable concurrency and delay, plus
  pause/resume/stop. Results show pass/fail for `expect()` assertions and for no-code
  assertion rules (header/body contains, regex, size, status, time), and can be exported
  as CSV/JSON. Scripts can be saved to `data/scripts`. See [Repeater scripts](#repeater-scripts)

- Scope limits recording to the URLs you care about. Include prefixes define the scope
  (an empty list means everything) and exclude prefixes carve parts out, e.g. include
  `https://api.example.com/v1` and `*.example.org`, exclude `api.example.com/v1/health`.
  Out-of-scope traffic is still forwarded but never recorded, and HTTPS hosts that can't
  be in scope are passed through without decryption. You can edit the scope in the UI,
  add to it from a right-click on any row or the **Scope ▾** button in the detail pane
  (with undo), and test URLs against it. The **In scope only** filter applies the scope
  to saved and imported captures
- Capture rules let you ignore MIME types such as `image/*`, `font/*` or `text/css` (pick
  several). Matching exchanges are either tracked without bodies or not tracked at all.
  You can edit the rules live from **Capture rules** in the UI, or from the "Ignore
  <type>…" button on a response. They're saved in `data/settings.json`
- WASM modules that can observe, modify, block or mock traffic. They're hot-reloaded from
  `data/modules`
- Security scanning: the **Security** tab runs 66 passive rules over a capture on demand (no
  requests are sent to the target), covering every OWASP Top 10 (2021) category:
  - A01 access control: CSRF, open redirects, roles in unsigned cookies, tokens leaking to other
    sites in the Referer header, passwords and card or ID numbers in responses
  - A02 cryptography: cleartext credentials, mixed content, HSTS, JWTs with `alg: none` or a guessable
    secret, password hashes in responses
  - A03 injection: reflected input, SQL/LDAP/XPath/XML/NoSQL errors, raw SQL in parameters, DOM XSS
  - A04 insecure design: secrets in URLs, cacheable private responses
  - A05 misconfiguration: security headers, CSP, cookies, CORS, stack traces, file paths, secrets,
    exposed files and debug pages, GraphQL introspection, TRACE, cross-domain policies
  - A07 authentication: session fixation, password forms sent by GET, long-lived or over-shared
    session cookies, Basic auth, JWT lifetimes
  - A08 integrity: serialized objects, missing SRI, postMessage to `*`, mass-assignment fields
  - A09 logging: log content served to clients
  - A10 SSRF: URL parameters, internal or cloud-metadata targets, leaked instance credentials
  - A06 vulnerable components: see below Server software, frameworks and JavaScript libraries
    whose versions show in the traffic (headers, page markers, script names and banners) are
    checked against public vulnerability data: retire.js and NVD for known CVEs, CISA KEV
    (known-exploited CVEs become critical) and endoflife.date for unsupported releases. That
    data is downloaded when a scan needs it and cached in `data/vulndb` for 24 hours.
    Findings are grouped (one issue per host or endpoint), each has a severity, CWE, OWASP category and fix, and they're saved next to the capture
    (`<capture>.pxc.findings.json`) so reopening it needs no rescan. Scans can be paused, resumed and
    continued as a live capture grows. The **Workers** setting on the Passive scan card (`workers` in
    settings, `-workers` on the command line) scans several responses at once; it defaults to 1 to go
    easy on laptops. See [Security scanning in CI](#security-scanning-in-ci)

### Active scanning

Active scans send requests and attack payloads, so they only start when you click **Active
scan** (which asks for confirmation and lists the targets) or pass `-active` to
`proxyscope scan`. Only scan systems you are allowed to test.

- **Targets** (`security.active.targets`, URL prefixes in scope syntax) are the only places
  probes go. An empty list turns active scanning off; it never means "everything".
  Redirects are never followed.
- **Methods** (`methods`, default `GET`, `HEAD`, `OPTIONS`): captured requests with other
  methods are not replayed. Allow `POST`/`PUT`/`DELETE` only against disposable data.
- **Rate limit** (`rateLimit`, default 10 requests/s) and **parallel probe requests**
  (`concurrency`, default 4 endpoints at a time). The rate limit decides how fast a scan can go;
  raise it for your own development server. Parallel requests help when the server is slow to answer. Scans can be paused, resumed, stopped
  and continued later; endpoints already probed are skipped.
- **Auth profiles** (`profiles`: name → headers such as `Cookie` or `Authorization`): every
  authenticated endpoint is replayed without credentials and as each profile, to find
  missing authentication and broken access control (IDOR). `primary` names a profile that
  replaces the captured credentials. When requests that worked in the capture start getting
  401/403, the scan pauses so you can paste a fresh token and resume. Profiles are stored in
  `settings.json` in plain text.
- **Probes:** missing authentication, user-to-user access, forged JWTs (`alg: none`, broken
  signature), reflected XSS, SQL errors, template injection, path traversal, command
  injection, open redirect, CRLF header injection, CORS with arbitrary origins,
  `X-Forwarded-Host` trust, and well-known sensitive files and debug pages. Each parameter
  of each distinct endpoint is probed (query, form fields, top-level JSON strings).
- **API schemas** (`schemas`: OpenAPI 3 / Swagger 2 JSON documents or GraphQL endpoints, as
  URLs inside the targets or file paths): their operations are probed too, so endpoints the
  captured traffic never hit are covered. Values come from the schema's examples and defaults
  or are generated from its types; schema-made requests use the `primary` profile (else the
  first profile). Schemas at `/openapi.json`, `/swagger.json`, `/v3/api-docs`, `/api-docs`,
  GraphQL introspection at `/graphql`, and schemas seen in the capture are found automatically.
  GraphQL query fields become queries with variables that get the injection probes; mutations are
  never generated. The schema itself is checked for operations without authentication,
  `http://` servers and sensitive response fields. YAML schemas are not supported yet.
- **Page discovery** (`discovery`) finds pages nobody visited while capturing, so forgotten
  pages are tested too. It follows links, forms and redirects (`links`), pulls paths and API
  routes out of scripts (`js`), reads `robots.txt` and the sitemap (`robots`), and guesses
  common names (`wordlist`: a built-in list of about 650 paths, plus your own file in
  `wordlist`). Each found page is reported ("Page found that the capture never reached") and
  gets every passive check and active probe. Only GET requests are sent, with the captured
  credentials (or the `primary` profile). Pages that answer like a known-missing path are
  ignored, so catch-all single-page apps don't flood the results. Settings: `depth` (default
  3), `maxRequests` per host (default 2000, 0 = no limit), `concurrency` (default 4 parallel
  requests) and `delayMs` (pause per worker). The rate limit still applies to all of them.
  `"sources": []` turns discovery off.
- Paths that end a session or change data even with GET (`/logout`, `/sign-out`,
  `/account/delete`, `/unsubscribe`, `/revoke`…) are never crawled or probed, so a scan doesn't
  log itself out or destroy test data. Schema operations at such paths keep their schema
  findings but aren't sent.
- Probe traffic is recorded in the live capture, tagged `probe` and `probe:<check>`, and
  ignored by passive scans.

```json
{
  "security": {
    "active": {
      "targets": ["https://staging.example.com"],
      "methods": ["GET", "HEAD", "OPTIONS"],
      "rateLimit": 10,
      "profiles": { "bob": { "Cookie": "session=…" } },
      "schemas": ["./api/openapi.json", "https://staging.example.com/graphql"],
      "discovery": {
        "depth": 3,
        "maxRequests": 2000,
        "concurrency": 4,
        "delayMs": 0,
        "wordlist": "./security/paths.txt"
      }
    }
  }
}
```

## Artifacts

The **Artifacts** tab collects values from the captured traffic that are useful for testing other parts of an
application: usernames, passwords, emails, IDs, tokens, session cookies, API keys, phone numbers, card numbers,
IBANs, identity numbers, birth dates, locations and IP addresses. Each one shows the field and host it comes from and links to the latest exchange that contains it. Filter by kind or text, copy a
value, add your own, or remove one for good.

- **Patterns** opens the regular expressions that find them. Turn predefined ones off, or add your own for
  things like order numbers; the AI assistant can create patterns too. They apply to all sessions, and a
  change searches the open session again.
- Card numbers and IBANs are kept only if their checksum is right.
- In the artifact list the AI sees usernames, emails and IDs, but only the length of passwords, tokens, card numbers, IBANs and identity numbers unless you share secrets
  with it. It can still use them by writing `{{artifact:12}}` in a request or script: ProxyScope puts the value in
  when it sends. The approval names the artifacts, and warns and always asks when a secret would go to a host where it was never seen, or
  over plain HTTP when it was only seen over HTTPS.
- WebSocket messages are not searched, only the request that opens the connection.
- Artifacts are saved, unencrypted like the capture itself, in `<capture>.artifacts.json` and deleted with it.

## AI assistant

The **AI** tab connects to any service with an OpenAI-compatible API (hosted, or local such as
Ollama or LM Studio): enter the base URL, a key if needed, and pick a model that supports tool
calls. Ask questions, or ask it to do things. Right-click requests and choose **Ask AI…**, or use
**Ask AI** on a security finding, to attach them. The settings hide once a model is chosen; the
**Settings** button opens them again.

- **Agents**: a coordinator talks to you and asks specialists: Traffic, Security, Repeater, Analytics,
  Scripting and Proxy control. Each has only the tools of its area and a context of its own, and reports back a short
  answer, so raw traffic stays out of the main chat. The panel on the right shows who is working, who
  waits for you and who is no longer in use; click an agent to see its task, steps and answer.
- **Autonomous tasks**: tick **Work autonomously**, describe the goal and press **Start task**. The AI plans, acts, checks the
  result and goes on until it reports the task as finished. You decide two things in advance: a token budget, after which it
  sums up and asks whether to go on, and which risky actions it may do without asking. All others still wait for you.
  It asks you when only you can decide, and its record of the progress is shown above the input. The browser notifies you
  when it needs you or is done. When the provider is briefly unavailable, it tries again. A task ends when ProxyScope stops.
- **Plans**: before asking more than two specialists for one question, the coordinator shows its plan and
  the expected tokens. Start it, say what to change, or refuse.
- **Artifacts**: agents look up captured usernames, IDs, tokens and so on (see [Artifacts](#artifacts)), record
  their own, create patterns, and use a value by writing `{{artifact:12}}` in a request or script.
- **Case notes**: agents record confirmed facts with their `#IDs`, and later questions build on them. Read,
  edit and add notes in the same panel. They are saved next to the capture. New notes, also yours, reach
  agents that are already working. A note marked **important** must be followed up by the coordinator, or it
  says why not; if it does neither after one reminder, the chat shows you the open note.
- **Chats**: every chat is saved and continues after a restart; the last one opens by itself. **Chats** in the
  side panel lists them to open or delete. **New chat** starts fresh and keeps the old one. Under each question,
  **Leave out** takes it and its answer out of what the AI gets (you can put it back), and **Branch from
  here** copies the chat up to that answer into a new one, to try another direction.
- **Purpose**: choose a preset (security tester, API debugger, performance analyst, API documenter)
  or write your own instructions. They are added to built-in safety rules, which you can read in the
  settings and which always apply.
- **Capabilities**: every kind of action has its own switch. Reading, highlighting and passive
  scans are on. Risky actions (sending requests, active scans, changing settings, deciding held
  requests, deleting…) are marked, start off, and when on wait for your approval each time unless
  you choose *Allow for this chat*. The list in the settings is complete and shows which agents
  have each action.
- **Scripts**: the assistant can write and run [repeater scripts](#repeater-scripts) and read their output.
  Every run needs your approval: you see the whole script, the hosts it may contact and the most requests
  it may send, and ProxyScope enforces both. Scripts run in your open ProxyScope tab, where you can watch
  them under **Repeater**; without an open tab they don't run.
- **Privacy**: what the assistant reads goes to the provider. Passwords, tokens and cookies are
  masked first, on a best-effort basis: common names and formats are recognized, other private
  data is not. Use a local model for traffic that must not leave your machine.
- **Untrusted traffic**: a captured page can contain text written to mislead the assistant. Read
  what an action does before approving it, and be careful with *Allow for this chat*.
- **Tokens**: three limits, all adjustable: per chat (200,000), per question for all agents together
  (150,000; near it they answer with what they have), and the working budget of each agent (16,000).
  Everything an agent keeps in mind is paid for again with each of its steps, which is why the budget is
  far below what models can take.
- **Context**: each agent sees how full its working budget is. It removes results it finds
  irrelevant or no longer needs, and earlier turns after a change of topic, keeping its own notes.
  If the budget still gets 80% full, the oldest results are dropped. The chat shows every removal
  and keeps the full text. The window size comes from the provider if it reports one, otherwise from the
  settings, or 32,000 tokens. Set it for local servers: some, like Ollama, silently cut what doesn't fit.
- **Audit log**: every message sent to and received from the provider, every request, your approvals
  and every settings change are appended to `data/ai-audit.jsonl`. **AI → Audit log** searches and
  filters it, shows records in full and downloads the file. If the log can't be written, the assistant
  stops. The log holds what was sent, so captured data too, and secrets if masking is off. It is not
  rotated, and anyone who can write to the file can change it.
- Saved chats are plain files in `data/ai-chats` (readable only by you) and can hold captured data. Deleting a
  chat doesn't remove its records from the audit log. *Allow for this chat* ends when the chat is closed or
  ProxyScope stops.
- The API key is stored in plain text in `data/settings.json` (readable only by you). It is never
  sent to the browser, and is forgotten when you change to another provider.

## Scratchpad

The **Scratchpad** tab holds scripts that run on your machine, in any language you have installed: the first line names
it (`#!/usr/bin/env bash`, `python3`, `node`…). They have full access to the shell and to ProxyScope's API.

- Every script has a workspace directory of its own, where it starts and where its files stay between runs. The tab shows
  them as a tree next to the script and edits them in tabs, also side by side, with syntax highlighting.
- Python scripts get a virtual environment there. Packages declared in the script (PEP 723) are installed with `uv`, or
  `pip` without it.
- Scripts take parameters, and can run on a schedule or when matching traffic is captured.
- The AI can write, run and delete scripts, each behind a switch that starts off, and with your approval. Offer a script to it as a
  tool and it uses it like its built-in abilities.

The full [manual](internal/scratch/MANUAL.md) is also in the tab, and the AI reads the same one.

**Scripts are not sandboxed**: they can do whatever you can. The scratchpad turns itself off when `-ui` is reachable from other
machines. Other users of the same machine can reach the UI, so start ProxyScope with `-scratchpad=false` on shared machines.

## Security scanning in CI

`proxyscope scan` runs the same rules on a capture file or a HAR (for example one recorded
by Playwright with `recordHar`) without starting the proxy:

```sh
proxyscope scan -data ./data -format sarif -out results.sarif e2e.har
```

- `-active` also runs the active probes (see above) against `security.active.targets`;
  `-insecure` skips TLS verification for self-signed staging servers. Expired credentials
  end the run with exit 2.
- `-format text|json|sarif`. SARIF 2.1.0 can be uploaded to GitHub/GitLab code scanning.
- Exit code 1 when an unsuppressed finding is at or above the gate (`-fail-on`, else the
  `failOn` setting, else `high`; `none` never fails), 2 on errors, 0 otherwise.
- Component checks need internet the first time each day (cached in `<data>/vulndb`, or
  `-vulndb dir`, which CI can cache between runs). If the data can't be downloaded and
  isn't cached, the scan fails with exit 2 rather than pass without checking; `-vuln=false`
  skips component checks explicitly. A stale cache is used with a note when a refresh fails.
- `-baseline previous.json` (a `-format json` report): issues already in it don't fail the
  run, so an existing project can adopt the gate and only block new issues.
- Settings come from the `security` section of `<data>/settings.json`, which the CI step can write:

```json
{
  "security": {
    "failOn": "medium",
    "disabled": ["referrer-policy-missing"],
    "severity": { "csp-missing": "high" },
    "suppress": [{ "rule": "hsts-missing", "host": "localhost:3000" }]
  }
}
```

Unknown rule IDs are rejected, so typos don't silently disable nothing. Evidence is stored
and reported unmasked (tokens, keys), so treat reports and SARIF artifacts as sensitive.

## Repeater scripts

A repeater script defines `run(item, ctx)`, which is called once per data item. Scripts run
in a sandboxed Web Worker. Requests go through `send()`, which ProxyScope performs, so
any header can be set and CORS doesn't apply.

```js
async function setup(ctx) {
  // optional, runs once; result is ctx.state
  const login = await send({
    method: "POST",
    url: "https://api.example.com/login",
    json: { user: "u", password: "p" },
  });
  return { token: login.json().token };
}

async function run(item, ctx) {
  // item: the current JSON element / CSV row / wordlist line
  const res = await send({
    method: "GET",
    url: "https://api.example.com/users",
    query: { id: item.id }, // merged into the URL
    headers: { authorization: `Bearer ${ctx.state.token}` },
  });
  expect(res).toHaveStatus(200);
  expect(res).toContain(item.name); // body contains
  expect(res.body).toMatch(/"id":\s*\d+/); // regex
  expect(res).toHaveHeader("content-type", /json/);
  expect(res.size).toBeLessThan(10_000);
  return res;
}

function* data() {
  // optional data source ("Script data()")
  for (const id of range(1, 100)) yield { id, name: randomString(6) };
}
```

- `send(request)` options: `method`, `url`, `query`, `headers`, and a body given as one
  of `json`, `form`, `body` (string, object, `URLSearchParams` or bytes) or
  `bodyBase64`. Also `timeout`, `followRedirects`, `record` and `tags`. With a body, the
  method defaults to POST.
- The response has `status`, `ok`, `headers` (lower-cased), `header(name)`, `body`,
  `json()`, `size` (bytes), `time` (ms), `error` and `exchangeId`.
- `expect(value)` matchers: `toBe`, `toEqual`, `toContain`, `toMatch`, `toBeLessThan`,
  `toBeGreaterThan` (and their `OrEqual` variants), `toBeTruthy`, `toBeFalsy`,
  `toBeDefined`, `toHaveLength`, `toHaveProperty`, `toHaveStatus`, `toHaveHeader`, plus
  `.not`. Assertions are soft: every check is reported, and the item fails if any check
  fails.
- Helpers: `log`, `sleep`, `range(start, end, step)` (inclusive), `randomInt`,
  `randomString`, `uuid`, `pick`.
- **Record in capture** (on by default) records sent requests in the live capture,
  tagged `repeater` and `run:<id>`.

## Writing a module

```go
//go:build wasip1

package main

import "proxyscope/sdk"

func init() {
	sdk.Register(sdk.Module{
		Name: "add-header", Version: "1.0.0",
		OnRequest: func(r *sdk.Request) sdk.Action {
			r.Headers.Set("X-Debug", "1")
			return sdk.ModifyRequest(r)
		},
	})
}

func main() {}
```

```sh
GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -o data/modules/add-header.wasm .
```

Available actions are `sdk.Continue()`, `sdk.ModifyRequest(r)`, `sdk.ModifyResponse(r)`,
`sdk.Respond(status, headers, body)` (to block or mock) and `sdk.Tag(...)`. Bodies are
only buffered and passed to a module if it sets `NeedRequestBody` / `NeedResponseBody`.
Set `DecodeBodies` to receive decompressed bodies. Each hook call has a deadline
(`-module-timeout`, default 100 ms). A module that fails or times out never breaks the
exchange. See `modules/examples/` for complete modules.

## Flags

| Flag                         | Default          |                                                                                         |
| ---------------------------- | ---------------- | --------------------------------------------------------------------------------------- |
| `-listen`                    | `:8080`          | proxy address                                                                           |
| `-ui`                        | `127.0.0.1:8081` | UI/API address (no auth — keep it on localhost)                                         |
| `-new`                       | `false`          | start a new capture instead of continuing the last one                                  |
| `-data`                      | `./data`         | captures, CA, modules, compilation cache                                                |
| `-modules`                   | `<data>/modules` | module directory                                                                        |
| `-max-body`                  | `10MiB`          | per-body capture cap                                                                    |
| `-scratchpad`                | `true`           | allow scripts that run on this machine (always off when `-ui` isn't local)              |
| `-mitm`                      | `true`           | TLS interception                                                                        |
| `-mitm-allow` / `-mitm-deny` |                  | comma-separated host globs, e.g. `*.example.com`                                        |
| `-upstream-insecure`         | `false`          | skip upstream certificate verification                                                  |
| `-module-timeout`            | `100ms`          | per-hook deadline                                                                       |
| `-ws-strip-extensions`       | `true`           | disable WebSocket compression so frames are readable                                    |
| `-queue`                     | `4096`           | recorder queue size (captures are dropped, never delayed, when full)                    |
| `-scope-include`             |                  | comma-separated URL prefixes to record, e.g. `https://api.example.com/v1,*.example.org` |
| `-scope-exclude`             |                  | comma-separated URL prefixes never to record                                            |
| `-ignore-mime`               |                  | comma-separated MIME patterns not to capture, e.g. `image/*,font/*`                     |
| `-ignore-mode`               | `metadata`       | `metadata` (track without body) or `drop` (don't track)                                 |

The `-scope-*` and `-ignore-*` flags override the settings saved in `data/settings.json`
and are saved as the new settings. If they're not given, the saved settings are used.

Scope prefix syntax: `[scheme://]host[:port][/path-prefix]`. The scheme is optional
(http/https). `*.example.com` matches the domain and all of its subdomains. With no port,
any port matches. Paths are case-sensitive plain prefixes over path+query, so add a
trailing `/` to match a whole path segment only.

## Development

```sh
go test ./...          # integration tests (HTTP, HTTPS h1/h2, WebSocket, modules, file format)
make bench             # proxied round-trip benchmark
./bin/proxyscope &     # backend
make dev-ui            # Vite dev server with hot reload, proxies /api to :8081
```

Layout: `cmd/proxyscope` (main), `internal/{proxy,ca,capture,store,analytics,ai,scratch,module,abi,wire,har,api,webui}`,
`sdk/` (module SDK), `modules/examples/`, `frontend/` (React + TypeScript + Vite).

## Legal disclaimer

ProxyScope is provided "as is", without warranty of any kind, as set out in the
[MIT License](LICENSE.md). It is intended for lawful development and authorized security
testing only. You are solely responsible for how you use it, and for making sure you have
permission to intercept, record or scan any traffic or system you point it at.

To the maximum extent permitted by applicable law, the author and contributors are not
liable for any claim, damage, loss or other liability arising from the use, misuse,
modification or redistribution of this software, or of any modified version of it, by
you or by any third party. This includes, without limitation, unauthorized access,
interception of communications, data loss, service disruption, or any violation of law
or of third-party rights. Anyone who modifies or redistributes ProxyScope is solely
responsible for their version and for its use.
