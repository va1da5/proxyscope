// Self-check for codecs.ts: run with `node src/decoder/codecs.check.ts`.
import { autoDecode, opById } from './codecs.ts'

let failed = 0
const eq = (name: string, got: unknown, want: unknown) => {
  if (got !== want) {
    failed++
    console.error(`FAIL ${name}: got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`)
  }
}
const run = async (id: string, s: string, o: Record<string, string> = {}) => opById(id)!.run(s, o)

eq('md5 empty', await run('md5', ''), 'd41d8cd98f00b204e9800998ecf8427e')
eq('md5 fox', await run('md5', 'The quick brown fox jumps over the lazy dog'), '9e107d9d372bb6826bd81d3542a419d6')
eq('md5 64 bytes', await run('md5', 'a'.repeat(64)), '014842d480b571495a4a0363793f7367')
eq('sha256', await run('sha256', 'abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
eq('b64 utf8', await run('b64-decode', await run('b64-encode', 'žalia ✓')), 'žalia ✓')
eq('b64url', await run('b64url-encode', 'ÿþ?'), 'w7_Dvj8')
eq('hex', await run('hex-decode', await run('hex-encode', 'hi ✓')), 'hi ✓')
eq('url', await run('url-decode', 'a%20b+c%26'), 'a b c&')
eq('html', await run('html-decode', '&lt;a&gt; &#x41;&#66; &amp;'), '<a> AB &')
eq('unicode', await run('unicode-decode', '\\u0041\\x42\\u{1F600}'), 'AB😀')
eq('json str', await run('json-unescape', '"a\\n\\"b\\""'), 'a\n"b"')
eq('gzip round trip', await run('gunzip', await run('gzip', 'hello hello hello')), 'hello hello hello')
eq('deflate round trip', await run('inflate', await run('deflate', 'hello hello')), 'hello hello')
// binary through a chain: base64 → (binary string) → gunzip
eq('b64 → gunzip', await run('gunzip', await run('b64-decode', await run('gzip', 'chain'))), 'chain')

// RFC 7519 example key "secret", HS256
const jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'
const decoded = await run('jwt-decode', jwt)
eq('jwt decode', JSON.parse(decoded).payload.name, 'John Doe')
eq('jwt re-sign', await run('jwt-encode', decoded, { secret: 'your-256-bit-secret' }), jwt)
const none = JSON.stringify({ header: { alg: 'none', typ: 'JWT' }, payload: { a: 1 } })
eq('jwt none', await run('jwt-encode', none), 'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJhIjoxfQ.')

const chain = async (s: string) => (await autoDecode(s)).map((x) => x.op.id).join(' > ')
eq('auto url>b64', await chain(encodeURIComponent(btoa('{"user":"bob","role":"admin"}'))), 'url-decode > b64-decode')
eq('auto jwt', await chain(jwt), 'jwt-decode')
eq('auto plain word', await chain('password'), '')
eq('auto random b64-ish', await chain('abcd1234'), '')
eq('auto gzip', await chain(await run('gzip', 'zipped text')), 'gunzip')

if (failed) {
  console.error(`${failed} failed`)
  throw new Error('codecs check failed')
}
console.log('codecs ok')
