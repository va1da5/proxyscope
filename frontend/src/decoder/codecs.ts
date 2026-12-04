// Encoders/decoders shared by the selection popover and the Decoder tab.
// Self-contained (no imports) so `node src/decoder/codecs.check.ts` can test it.

export interface Op {
  id: string
  label: string
  kind: 'decode' | 'encode' | 'hash' | 'format'
  /** Options this op reads, shown as inputs in the Decoder tab. */
  opts?: { key: string; label: string; placeholder?: string }[]
  run: (input: string, opts: Record<string, string>) => Promise<string> | string
}

const utf8 = new TextEncoder()
const strictUTF8 = new TextDecoder('utf-8', { fatal: true })

/** UTF-8 bytes of s. A "binary string" (from a non-UTF-8 decode) keeps its byte values. */
export function toBytes(s: string): Uint8Array {
  return binary.has(s) ? Uint8Array.from(s, (c) => c.charCodeAt(0)) : utf8.encode(s)
}

// Strings produced from non-UTF-8 bytes, so re-encoding them gives the same bytes back.
// shortcut: identity is by value, so typing the same text by hand also counts as binary; harmless in practice.
const binary = new Set<string>()

/** Decodes bytes as UTF-8, or as one char per byte (Latin-1) when they are not valid UTF-8. */
export function fromBytes(b: Uint8Array): string {
  try {
    return strictUTF8.decode(b)
  } catch {
    let s = ''
    for (const x of b) s += String.fromCharCode(x)
    if (binary.size > 200) binary.clear()
    binary.add(s)
    return s
  }
}

function bytesToB64(b: Uint8Array): string {
  let s = ''
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000))
  return btoa(s)
}

function b64ToBytes(s: string): Uint8Array {
  let t = s.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/')
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(t)) throw new Error('not Base64')
  t = t.replace(/=+$/, '')
  if (t.length % 4 === 1) throw new Error('not Base64 (bad length)')
  return Uint8Array.from(atob(t + '='.repeat((4 - (t.length % 4)) % 4)), (c) => c.charCodeAt(0))
}

const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('')

function hexToBytes(s: string): Uint8Array {
  const t = s.replace(/\s+|0x|\\x|:/gi, '')
  if (!/^(?:[0-9a-f]{2})*$/i.test(t)) throw new Error('not hex')
  return Uint8Array.from(t.match(/../g) ?? [], (h) => parseInt(h, 16))
}

const b64url = (b: Uint8Array) => bytesToB64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')

async function stream(b: Uint8Array, s: CompressionStream | DecompressionStream): Promise<Uint8Array> {
  const out = new Response(new Blob([b as BlobPart]).stream().pipeThrough(s))
  return new Uint8Array(await out.arrayBuffer())
}

/** Compressed input may be Base64 text or a binary string from an earlier step. */
function compressedBytes(s: string): Uint8Array {
  if (binary.has(s)) return toBytes(s)
  return b64ToBytes(s)
}

const NAMED: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' }

function htmlDecode(s: string): string {
  return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e: string) => {
    if (e[0] === '#') {
      const n = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10)
      return n <= 0x10ffff ? String.fromCodePoint(n) : m
    }
    return NAMED[e.toLowerCase()] ?? m
  })
}

function jwtParts(token: string) {
  const parts = token.trim().split('.')
  if (parts.length !== 3) throw new Error('a JWT has 3 dot-separated parts')
  const part = (p: string) => JSON.parse(strictUTF8.decode(b64ToBytes(p)))
  return { header: part(parts[0]), payload: part(parts[1]), signature: parts[2] }
}

const HMAC: Record<string, string> = { HS256: 'SHA-256', HS384: 'SHA-384', HS512: 'SHA-512' }

async function jwtSign(input: string, secret: string): Promise<string> {
  const v = JSON.parse(input)
  if (!v || typeof v !== 'object' || !v.header || !v.payload) throw new Error('expects {"header": {...}, "payload": {...}}, the JWT decode output')
  const alg = String(v.header.alg ?? '')
  const signing = `${b64url(utf8.encode(JSON.stringify(v.header)))}.${b64url(utf8.encode(JSON.stringify(v.payload)))}`
  if (alg.toLowerCase() === 'none') return signing + '.'
  const hash = HMAC[alg]
  if (!hash) throw new Error(`can sign HS256/HS384/HS512 or alg "none", not "${alg}". Change header.alg.`)
  if (!crypto.subtle) throw new Error('signing needs a secure context (open the UI via localhost or HTTPS)')
  const key = await crypto.subtle.importKey('raw', utf8.encode(secret) as BufferSource, { name: 'HMAC', hash }, false, ['sign'])
  return `${signing}.${b64url(new Uint8Array(await crypto.subtle.sign('HMAC', key, utf8.encode(signing) as BufferSource)))}`
}

async function digest(alg: string, s: string): Promise<string> {
  if (!crypto.subtle) throw new Error('hashing needs a secure context (open the UI via localhost or HTTPS)')
  return toHex(new Uint8Array(await crypto.subtle.digest(alg, toBytes(s) as BufferSource)))
}

// MD5 per RFC 1321; WebCrypto has no MD5.
function md5(b: Uint8Array): string {
  const K = Array.from({ length: 64 }, (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 2 ** 32) >>> 0)
  const S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21]
  const n = (((b.length + 8) >>> 6) + 1) * 16
  const w = new Uint32Array(n)
  for (let i = 0; i < b.length; i++) w[i >> 2] |= b[i] << ((i % 4) * 8)
  w[b.length >> 2] |= 0x80 << ((b.length % 4) * 8)
  w[n - 2] = (b.length * 8) >>> 0
  w[n - 1] = Math.floor(b.length / 0x20000000)
  let [a0, b0, c0, d0] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]
  for (let o = 0; o < n; o += 16) {
    let [a, bb, c, d] = [a0, b0, c0, d0]
    for (let i = 0; i < 64; i++) {
      const r = i >> 4
      const f = r === 0 ? (bb & c) | (~bb & d) : r === 1 ? (d & bb) | (~d & c) : r === 2 ? bb ^ c ^ d : c ^ (bb | ~d)
      const g = r === 0 ? i : r === 1 ? (5 * i + 1) % 16 : r === 2 ? (3 * i + 5) % 16 : (7 * i) % 16
      const t = (a + f + K[i] + w[o + g]) >>> 0
      const s = S[r * 4 + (i % 4)]
      ;[a, d, c] = [d, c, bb]
      bb = (bb + ((t << s) | (t >>> (32 - s)))) >>> 0
    }
    ;[a0, b0, c0, d0] = [(a0 + a) >>> 0, (b0 + bb) >>> 0, (c0 + c) >>> 0, (d0 + d) >>> 0]
  }
  return toHex(new Uint8Array(new Uint32Array([a0, b0, c0, d0]).buffer))
}

export const OPS: Op[] = [
  { id: 'url-decode', label: 'URL decode', kind: 'decode', run: (s) => decodeURIComponent(s.replace(/\+/g, ' ')) },
  { id: 'url-encode', label: 'URL encode', kind: 'encode', run: (s) => encodeURIComponent(s) },
  {
    id: 'url-encode-all',
    label: 'URL encode (all chars)',
    kind: 'encode',
    run: (s) => Array.from(toBytes(s), (x) => '%' + x.toString(16).toUpperCase().padStart(2, '0')).join(''),
  },
  { id: 'b64-decode', label: 'Base64 decode', kind: 'decode', run: (s) => fromBytes(b64ToBytes(s)) },
  { id: 'b64-encode', label: 'Base64 encode', kind: 'encode', run: (s) => bytesToB64(toBytes(s)) },
  { id: 'b64url-decode', label: 'Base64URL decode', kind: 'decode', run: (s) => fromBytes(b64ToBytes(s)) },
  { id: 'b64url-encode', label: 'Base64URL encode', kind: 'encode', run: (s) => b64url(toBytes(s)) },
  { id: 'hex-decode', label: 'Hex decode', kind: 'decode', run: (s) => fromBytes(hexToBytes(s)) },
  { id: 'hex-encode', label: 'Hex encode', kind: 'encode', run: (s) => toHex(toBytes(s)) },
  { id: 'html-decode', label: 'HTML entities decode', kind: 'decode', run: htmlDecode },
  {
    id: 'html-encode',
    label: 'HTML entities encode',
    kind: 'encode',
    run: (s) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!),
  },
  {
    id: 'unicode-decode',
    label: 'Unicode unescape (\\uXXXX, \\xXX)',
    kind: 'decode',
    run: (s) =>
      s
        .replace(/\\u\{([0-9a-f]{1,6})\}/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)))
        .replace(/\\u([0-9a-f]{4})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)))
        .replace(/\\x([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))),
  },
  {
    id: 'unicode-encode',
    label: 'Unicode escape (non-ASCII)',
    kind: 'encode',
    run: (s) => s.replace(/[^\x20-\x7e]/g, (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0')),
  },
  {
    id: 'json-unescape',
    label: 'JSON string → text',
    kind: 'decode',
    run: (s) => {
      const t = s.trim()
      const v = JSON.parse(t.startsWith('"') ? t : `"${t}"`)
      if (typeof v !== 'string') throw new Error('not a JSON string')
      return v
    },
  },
  { id: 'json-escape', label: 'Text → JSON string', kind: 'encode', run: (s) => JSON.stringify(s) },
  { id: 'json-pretty', label: 'JSON pretty-print', kind: 'format', run: (s) => JSON.stringify(JSON.parse(s), null, 2) },
  { id: 'json-minify', label: 'JSON minify', kind: 'format', run: (s) => JSON.stringify(JSON.parse(s)) },
  { id: 'jwt-decode', label: 'JWT decode', kind: 'decode', run: (s) => JSON.stringify(jwtParts(s), null, 2) },
  {
    id: 'jwt-encode',
    label: 'JWT encode / re-sign',
    kind: 'encode',
    opts: [{ key: 'secret', label: 'HMAC secret', placeholder: 'used for HS256/384/512; ignored for alg "none"' }],
    run: (s, o) => jwtSign(s, o.secret ?? ''),
  },
  { id: 'gunzip', label: 'Gzip decompress', kind: 'decode', run: async (s) => fromBytes(await stream(compressedBytes(s), new DecompressionStream('gzip'))) },
  { id: 'gzip', label: 'Gzip compress → Base64', kind: 'encode', run: async (s) => bytesToB64(await stream(toBytes(s), new CompressionStream('gzip'))) },
  {
    id: 'inflate',
    label: 'Deflate decompress',
    kind: 'decode',
    run: async (s) => {
      const b = compressedBytes(s)
      // zlib-wrapped (78 xx) or raw deflate.
      const fmt = b[0] === 0x78 ? 'deflate' : 'deflate-raw'
      return fromBytes(await stream(b, new DecompressionStream(fmt)))
    },
  },
  { id: 'deflate', label: 'Deflate (zlib) compress → Base64', kind: 'encode', run: async (s) => bytesToB64(await stream(toBytes(s), new CompressionStream('deflate'))) },
  { id: 'md5', label: 'MD5', kind: 'hash', run: (s) => md5(toBytes(s)) },
  { id: 'sha1', label: 'SHA-1', kind: 'hash', run: (s) => digest('SHA-1', s) },
  { id: 'sha256', label: 'SHA-256', kind: 'hash', run: (s) => digest('SHA-256', s) },
  { id: 'sha512', label: 'SHA-512', kind: 'hash', run: (s) => digest('SHA-512', s) },
]

export const opById = (id: string) => OPS.find((o) => o.id === id)

/** Mostly printable: no more than 5% control characters (tab/CR/LF allowed), and not a binary string. */
function readable(s: string): boolean {
  if (!s || binary.has(s)) return false
  // eslint-disable-next-line no-control-regex
  const bad = s.match(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f�]/g)?.length ?? 0
  return bad / s.length <= 0.05
}

// Cheap pre-checks; a candidate only counts if decoding it succeeds and reads as text.
const CANDIDATES: [string, (s: string) => boolean][] = [
  ['jwt-decode', (s) => /^eyJ[\w-]*\.eyJ[\w-]*\.[\w-]*$/.test(s)],
  ['json-unescape', (s) => /^".*"$/s.test(s) && /\\/.test(s)],
  ['url-decode', (s) => /%[0-9a-f]{2}/i.test(s)],
  ['unicode-decode', (s) => /\\u[0-9a-f]{4}|\\u\{[0-9a-f]+\}|\\x[0-9a-f]{2}/i.test(s)],
  ['html-decode', (s) => /&(?:#x[0-9a-f]+|#\d+|[a-z]+);/i.test(s)],
  ['gunzip', (s) => s.startsWith('H4sI')],
  ['inflate', (s) => /^eJ|^eN|^eF/.test(s) && s.length >= 12],
  ['hex-decode', (s) => s.length >= 8 && /^(?:[0-9a-f]{2})+$/i.test(s) && !/^\d+$/.test(s)],
  ['b64-decode', (s) => s.length >= 8 && s.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(s) && !/^[a-z]+$|^\d+$/i.test(s)],
  ['b64url-decode', (s) => s.length >= 8 && /^[A-Za-z0-9_-]+$/.test(s) && /[-_]|^(?:.{4})*.{2,3}$/.test(s) && !/^[a-z_-]+$/i.test(s)],
]

export interface Step {
  op: Op
  output: string
}

/** Decodings of s that succeed and give readable text, best guess first. */
export async function detect(s: string): Promise<Step[]> {
  const t = s.trim()
  const out: Step[] = []
  for (const [id, pre] of CANDIDATES) {
    if (!pre(t)) continue
    const op = opById(id)!
    try {
      const output = await op.run(t, {})
      if (output !== t && (readable(output) || id === 'gunzip' || id === 'inflate')) out.push({ op, output })
    } catch {
      /* not this format */
    }
  }
  return out
}

/** Repeatedly applies the best decoding (e.g. URL → Base64 → JSON), at most `max` steps. */
export async function autoDecode(s: string, max = 6): Promise<Step[]> {
  const steps: Step[] = []
  let cur = s
  for (let i = 0; i < max; i++) {
    const best = (await detect(cur))[0]
    if (!best) break
    steps.push(best)
    cur = best.output
    if (best.op.id === 'jwt-decode') break // its output is our JSON wrapper, not the token's own data
  }
  return steps
}
