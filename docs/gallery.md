# ProxyScope Gallery

## Traffic View

Every exchange that passes through the proxy, streamed live: HTTP/1.1, HTTP/2, WebSocket
and tunnelled connections. The virtualized list handles 100k+ rows and sorts by any
column. You can filter by URL/tag text, host, method, status, type and highlight. Clicking
a row opens the detail pane with headers, pretty-printed JSON/XML, a hex view, image
previews, decoded gzip/br/zstd/deflate bodies, WebSocket messages, timing and
copy-as-cURL.

![Traffic view](./imgs/traffic.png)

## Search

Free-text or regex (`.*`) search over URLs, tags and notes, with an optional server-side
search through request and response bodies. Every match in the detail pane is marked
without changing the JSON colouring. A bar counts the matches on the open tab and steps
through them (↑/↓, F3/Shift+F3), and links to the other tab when only that one matches.

![Search](./imgs/search.png)

## Decode Data

Select text in any view to get a chip naming its detected format (JWT, URL, Base64, hex,
gzip, …). Click it to see the value auto-decoded through up to 6 layers. From there you can
copy it, re-encode it, re-sign a JWT or replace the selection in an editable request. The
**Decoder** tab chains steps such as Base64 → gzip → JSON. Everything runs in the browser
and nothing is sent to the server.

![Decode data](./imgs/decode.png)

## Highlight Items

Mark exchanges with one of six colours and an optional note, from the row context menu
or with keys 1–6 (0 clears). Highlighted rows get a tinted background and notes show as a
chip. You can filter by highlight, and free-text search also matches notes. Marks are
saved in a sidecar file next to the capture, so the capture itself stays append-only.

![Highlight items](./imgs/highlights.png)

## Intercept

Hold in-scope requests before they are sent, narrowed by URL, method and static-file
filters. You can edit a held request as raw HTTP, forward it, or drop it and send the
client a custom response. Responses can be held and edited the same way. The queue shows
countdowns until each item is auto-forwarded, and offers **Forward all** / **Drop all**.
Captures record what was actually sent, tagged `intercepted`, `intercept:edited` and so on.

![Intercept](./imgs/intercept.png)

## Repeat Raw Request

Resend a captured request byte-for-byte to a separate target, with optional
Content-Length updates, CRLF line endings and `\r` `\n` `\xHH` escapes for malformed or
smuggling tests. The response appears side by side as a parsed view, the raw bytes or the
exact sent bytes. Timing, the TLS version and a send history you can step through are
shown too.

![Repeat raw](./imgs/repeat-raw.png)

## Scripted Repeat Behaviour

Turn a request into a JavaScript script that runs in a sandboxed Web Worker. You can run
it over a JSON array, CSV, a wordlist or a `data()` generator, with set concurrency and
delay, and pause, resume or stop it. Results show pass/fail for `expect()` assertions and
no-code rules (status, header, body, regex, size, time). They can be exported as CSV/JSON
and opened in Traffic.

![Script repeat](./imgs/repeat-script.png)

## Analytics

A report built from the capture: counts of exchanges, hosts, GET and body parameters and
response data. It also shows a searchable site tree, the MIME types and every parameter
with its values. **Technologies** passively fingerprints servers, frameworks, libraries and
identity providers from headers, cookies, tokens and bodies, masking any secrets in the
evidence. Click a domain, path, parameter or value to drill down. Breadcrumbs take you back,
and **Show in Traffic** opens the current view as a filtered list. The report respects the
Traffic filters, and **Items to scan** sets how many bodies are read for the slower cards.

![Analytics](./imgs/analytics.png)
