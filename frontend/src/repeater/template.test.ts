/// <reference types="node" />
// Run: pnpm test (node --test; Node strips the types, no extra dependencies).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import type { Detail } from '../api'
import { scriptFromDetail } from './template.ts'

function script(url: string, contentType = '', body = ''): string {
  const d = {
    id: 1,
    startedAt: 0,
    response: { status: 200 },
    request: {
      method: 'POST',
      url,
      headers: contentType ? [{ name: 'Content-Type', value: contentType }] : [],
      body: { captured: body.length, isText: true, text: body, truncated: false, skipped: false },
    },
  }
  return scriptFromDetail(d as unknown as Detail)
}

test('query string becomes a decoded query object, repeated keys as arrays', () => {
  const s = script('https://x.test/a?q=hello%20world&tag=a&tag=b&e=#frag')
  assert.match(s, /url: "https:\/\/x\.test\/a#frag",/)
  assert.match(s, /q: "hello world",/)
  assert.match(s, /tag: \["a","b"\],/)
  assert.match(s, /e: "",/)
  assert.match(s, /re-encoded when sent; original: "\?q=hello%20world&tag=a&tag=b&e="/)
})

test('query that round-trips exactly gets no re-encoding note', () => {
  const s = script('https://x.test/s?a=1&b=two')
  assert.match(s, /a: "1",/)
  assert.doesNotMatch(s, /re-encoded/)
})

test('query with bytes that do not decode stays in the url', () => {
  for (const url of ['https://x.test/f?f=%C0%AE%C0%AE/x', 'https://x.test/f?p=%zz']) {
    const s = script(url)
    assert.ok(s.includes(`url: ${JSON.stringify(url)},`), url)
    assert.doesNotMatch(s, /^ {2}query: \{/m)
  }
})

test('form body with repeated keys becomes arrays', () => {
  const s = script('https://x.test/p', 'application/x-www-form-urlencoded', 'u=al%2Bice&r=1&r=2')
  assert.match(s, /form: \{\n {4}u: "al\+ice",\n {4}r: \["1","2"\],/)
})

test('form body with bytes that do not decode is sent raw', () => {
  const s = script('https://x.test/p', 'application/x-www-form-urlencoded', 'a=%FF&a=1')
  assert.match(s, /body: "a=%FF&a=1",/)
  assert.doesNotMatch(s, /^ {2}form: \{/m)
})
