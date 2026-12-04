import type { Detail, Header } from '../api'
import type { SendRequest } from './types'

const SKIP_FROM_CAPTURE = new Set(['content-length', 'transfer-encoding', 'proxy-connection', 'keep-alive', 'te', 'upgrade'])

function originForm(u: URL): string {
  return (u.pathname || '/') + u.search
}

function targetOf(u: URL): string {
  return `${u.protocol}//${u.host}`
}

/** Builds a raw HTTP/1.1 request text from a captured exchange. */
export function rawFromDetail(d: Detail): { target: string; text: string; note?: string } {
  let u: URL
  try {
    u = new URL(d.request.url)
  } catch {
    return { target: '', text: `${d.request.method} ${d.request.url} HTTP/1.1\n\n` }
  }
  const headers = d.request.headers.filter((h) => !SKIP_FROM_CAPTURE.has(h.name.toLowerCase()))
  const b = d.request.body
  let body = ''
  let note: string | undefined
  if (b.skipped) note = 'The captured request body was not stored (capture rules).'
  else if (b.truncated) note = 'The captured request body was truncated by the capture limit.'
  if (b.captured > 0) {
    if (b.isText && b.text !== undefined) body = b.text
    else note = 'The captured request body is binary and was left out; add it with escape sequences (\\xHH) if needed.'
  }
  return { target: targetOf(u), text: buildText(d.request.method, originForm(u), u.host, headers, body), note }
}

/** Builds a raw request text from a request sent by a script. */
export function rawFromSendRequest(req: SendRequest): { target: string; text: string; note?: string } {
  const u = new URL(req.url)
  let body = req.body ?? ''
  let note: string | undefined
  if (req.bodyBase64) {
    body = ''
    note = 'The request body is binary and was left out; add it with escape sequences (\\xHH) if needed.'
  }
  return { target: targetOf(u), text: buildText(req.method, originForm(u), u.host, req.headers, body), note }
}

function buildText(method: string, path: string, urlHost: string, headers: Header[], body: string): string {
  const lines = [`${method} ${path} HTTP/1.1`]
  const hostHeader = headers.find((h) => h.name.toLowerCase() === 'host')
  lines.push(`Host: ${hostHeader?.value ?? urlHost}`)
  for (const h of headers) {
    if (h.name.toLowerCase() === 'host') continue
    lines.push(`${h.name}: ${h.value}`)
  }
  return lines.join('\n') + '\n\n' + body
}

export interface ParsedRaw {
  method: string
  url: string
  headers: Header[]
  body: string
}

/** Parses raw request text (leniently) for conversion to a script. */
export function parseRaw(text: string, target: string): ParsedRaw {
  const norm = text.replace(/\r\n/g, '\n')
  const sep = norm.indexOf('\n\n')
  const head = sep >= 0 ? norm.slice(0, sep) : norm
  const body = sep >= 0 ? norm.slice(sep + 2) : ''
  const [requestLine = '', ...headerLines] = head.split('\n')
  const parts = requestLine.trim().split(/\s+/)
  const method = (parts[0] || 'GET').toUpperCase()
  const reqTarget = parts[1] || '/'
  const headers: Header[] = []
  for (const l of headerLines) {
    const i = l.indexOf(':')
    if (i > 0) headers.push({ name: l.slice(0, i).trim(), value: l.slice(i + 1).trim() })
  }
  let url: string
  if (/^https?:\/\//i.test(reqTarget)) url = reqTarget
  else {
    try {
      url = new URL(reqTarget, target).toString()
    } catch {
      throw new Error(`Cannot combine target ${JSON.stringify(target)} with ${JSON.stringify(reqTarget)}`)
    }
  }
  return { method, url, headers, body }
}

/** Shapes a parsed raw request like a captured exchange (for the script generator). */
export function detailFromRaw(p: ParsedRaw): Detail {
  const isText = true
  return {
    session: '',
    id: 0,
    kind: 'http',
    startedAt: Date.now(),
    clientAddr: '',
    error: '',
    tags: [],
    highlight: '',
    note: '',
    tls: { intercepted: false, serverName: '', alpn: '' },
    timing: { requestSentUs: 0, firstByteUs: 0, completedUs: 0 },
    bytesIn: 0,
    bytesOut: 0,
    request: {
      method: p.method,
      url: p.url,
      proto: 'HTTP/1.1',
      headers: p.headers,
      body: {
        size: p.body.length,
        captured: p.body.length,
        truncated: false,
        contentType: p.headers.find((h) => h.name.toLowerCase() === 'content-type')?.value ?? '',
        decoded: false,
        isText,
        text: p.body,
      },
    },
    response: null,
  }
}

/**
 * Encodes the editor text to request bytes (base64). With escapes enabled,
 * \r \n \t \0 \\ and \xHH produce the corresponding raw bytes.
 */
export function encodeRaw(text: string, escapes: boolean): string {
  const utf8 = new TextEncoder()
  const bytes: number[] = []
  const pushText = (s: string) => {
    for (const b of utf8.encode(s)) bytes.push(b)
  }
  if (!escapes) pushText(text)
  else {
    let i = 0
    let chunk = ''
    while (i < text.length) {
      const c = text[i]
      if (c === '\\' && i + 1 < text.length) {
        const n = text[i + 1]
        const simple: Record<string, number> = { r: 13, n: 10, t: 9, '0': 0, '\\': 92 }
        if (n in simple) {
          pushText(chunk)
          chunk = ''
          bytes.push(simple[n])
          i += 2
          continue
        }
        if (n === 'x' && /^[0-9a-fA-F]{2}$/.test(text.slice(i + 2, i + 4))) {
          pushText(chunk)
          chunk = ''
          bytes.push(parseInt(text.slice(i + 2, i + 4), 16))
          i += 4
          continue
        }
      }
      chunk += c
      i++
    }
    pushText(chunk)
  }
  let s = ''
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.slice(i, i + 0x8000))
  return btoa(s)
}

/** Decodes base64 to a string, mapping invalid UTF-8 to replacement characters. */
export function decodeBytes(text?: string, b64?: string): string {
  if (text !== undefined) return text
  if (!b64) return ''
  const bin = atob(b64)
  const arr = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i)
  return new TextDecoder('utf-8', { fatal: false }).decode(arr)
}

/** Makes CR and LF visible (for the Raw / Sent views). */
export function showLineEndings(s: string): string {
  return s.replace(/\r\n/g, '␍␊\n').replace(/\r(?!␊)/g, '␍').replace(/(?<!␊)\n/g, '␊\n')
}
