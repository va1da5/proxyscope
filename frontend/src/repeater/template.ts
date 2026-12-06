import type { Detail } from '../api'

const IDENT = /^[A-Za-z_$][A-Za-z0-9_$]*$/

function key(k: string): string {
  return IDENT.test(k) ? k : JSON.stringify(k)
}

function indent(s: string, n: number): string {
  const pad = ' '.repeat(n)
  return s
    .split('\n')
    .map((l, i) => (i === 0 ? l : pad + l))
    .join('\n')
}

/** Object-literal lines for decoded params; a repeated key becomes an array (send() expands arrays). */
function paramLines(entries: [string, string][], pad: string): string[] {
  const grouped = new Map<string, string[]>()
  for (const [k, v] of entries) grouped.set(k, [...(grouped.get(k) ?? []), v])
  return [...grouped].map(([k, vs]) => `${pad}${key(k)}: ${JSON.stringify(vs.length === 1 ? vs[0] : vs)},`)
}

/**
 * True when URLSearchParams decodes and re-encodes without losing bytes. Invalid
 * UTF-8 (%FF, %C0%AE) or a stray "%zz" would come back changed, so such input stays raw.
 */
function decodesCleanly(encoded: string): boolean {
  try {
    decodeURIComponent(encoded.replace(/\+/g, ' '))
    return true
  } catch {
    return false
  }
}

/** Splits the query string off a URL into decoded params; null when there is none, the URL does not parse, or decoding would lose bytes. */
function splitQuery(raw: string): { url: string; search: string; entries: [string, string][]; exact: boolean } | null {
  let u: URL
  try {
    u = new URL(raw)
  } catch {
    return null
  }
  const search = u.search
  if (!search || search === '?' || !decodesCleanly(search.slice(1))) return null
  const params = new URLSearchParams(search)
  u.search = ''
  return { url: u.toString(), search, entries: [...params.entries()], exact: '?' + params.toString() === search }
}

// Headers that are derived from the URL/body or are connection-specific.
const SKIP = new Set(['content-length', 'connection', 'proxy-connection', 'keep-alive', 'transfer-encoding', 'te', 'upgrade'])

/** Generates a repeater script from a captured exchange. */
export function scriptFromDetail(d: Detail): string {
  const req = d.request
  let urlHost = ''
  try {
    urlHost = new URL(req.url).host.toLowerCase()
  } catch {
    /* keep empty */
  }
  const headers: [string, string][] = []
  for (const h of req.headers) {
    const n = h.name.toLowerCase()
    if (SKIP.has(n)) continue
    if (n === 'host' && h.value.toLowerCase() === urlHost) continue
    const existing = headers.find(([k]) => k.toLowerCase() === n)
    if (existing) existing[1] += n === 'cookie' ? '; ' + h.value : ', ' + h.value
    else headers.push([h.name, h.value])
  }
  const ct = (req.headers.find((h) => h.name.toLowerCase() === 'content-type')?.value ?? '').toLowerCase()

  const lines: string[] = []
  lines.push(`  method: ${JSON.stringify(req.method)},`)
  const q = splitQuery(req.url)
  if (q) {
    lines.push(`  url: ${JSON.stringify(q.url)},`)
    if (!q.exact) lines.push(`  // query is re-encoded when sent; original: ${JSON.stringify(q.search)}`)
    lines.push('  query: {', ...paramLines(q.entries, '    '), '  },')
  } else {
    lines.push(`  url: ${JSON.stringify(req.url)},`)
  }
  if (headers.length) {
    lines.push('  headers: {')
    for (const [k, v] of headers) lines.push(`    ${key(k)}: ${JSON.stringify(v)},`)
    lines.push('  },')
  } else {
    lines.push('  headers: {},')
  }

  const notes: string[] = []
  const b = req.body
  if (b.skipped) notes.push('// NOTE: the captured request body was not stored (capture rules); add it below.')
  else if (b.truncated) notes.push('// NOTE: the captured request body was truncated by the capture limit.')

  let bodyKey = ''
  if (b.captured > 0 && b.isText && b.text !== undefined) {
    const text = b.text
    let done = false
    if (ct.includes('json')) {
      try {
        const v = JSON.parse(text)
        lines.push(`  json: ${indent(JSON.stringify(v, null, 2), 2)},`)
        bodyKey = 'json'
        done = true
      } catch {
        /* fall through to raw text */
      }
    }
    if (!done && ct.includes('application/x-www-form-urlencoded') && decodesCleanly(text)) {
      lines.push('  form: {', ...paramLines([...new URLSearchParams(text).entries()], '    '), '  },')
      bodyKey = 'form'
      done = true
    }
    if (!done) {
      lines.push(`  body: ${JSON.stringify(text)},`)
      bodyKey = 'body'
    }
  } else if (b.captured > 0 && b.base64) {
    lines.push(`  bodyBase64: ${JSON.stringify(b.base64)},`)
  }

  const tailor =
    bodyKey === 'json'
      ? `    // json: { ...request.json, name: item.name },`
      : bodyKey === 'form'
        ? `    // form: { ...request.form, username: item },`
        : bodyKey === 'body'
          ? `    // body: request.body.replace('PLACEHOLDER', item),`
          : q
            ? `    // query: { ...request.query, id: item },`
            : `    // query: { id: item },  // merged into the URL's query string`

  const started = new Date(d.startedAt).toLocaleString(undefined, { hour12: false })
  return `// Repeat of #${d.id} (${req.method} ${req.url})
// Captured ${started}.
//
// run(item, ctx) is called once per data item (see the Data panel). Requests are
// sent by ProxyScope, so any header can be set and CORS does not apply.
// Helpers: send, expect, log, sleep, range, randomInt, randomString, uuid, pick.
${notes.join('\n')}${notes.length ? '\n' : ''}
const request = {
${lines.join('\n')}
}

async function run(item, ctx) {
  const res = await send({
    ...request,
${tailor}
  })

  expect(res.status).toBe(${d.response?.status ?? 200})
  // expect(res).toContain('"ok":true')             // body contains text
  // expect(res.body).toMatch(/"id":\\s*\\d+/)         // regex on the body
  // expect(res).toHaveHeader('content-type', /json/) // header value
  // expect(res.size).toBeLessThan(50_000)          // response size in bytes
  return res
}

// Optional: runs once before all items. The returned value is available
// to every item as ctx.state (e.g. a login token).
// async function setup(ctx) {
//   const login = await send({ method: 'POST', url: 'https://…/login', json: { user: 'u', password: 'p' } })
//   return { token: login.json().token }
// }

// Optional data source (choose "Script data()" in the Data panel):
// function* data() {
//   for (const id of range(1, 20)) yield { id }
// }
`
}

export const blankScript = `// Repeater script.
// run(item, ctx) is called once per data item (see the Data panel).
// Helpers: send, expect, log, sleep, range, randomInt, randomString, uuid, pick.

async function run(item, ctx) {
  const res = await send({
    method: 'GET',
    url: 'https://httpbin.org/anything',
    query: { item },
    headers: { accept: 'application/json' },
  })
  expect(res.status).toBe(200)
  expect(res).toContain(String(item ?? ''))
  return res
}
`
