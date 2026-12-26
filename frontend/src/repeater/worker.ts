/// <reference lib="webworker" />
// Repeater script runtime. Runs user scripts in a dedicated worker, isolated
// from the UI. Network access is only possible through send(), which the main
// thread forwards to the ProxyScope backend.
import { evaluateRule } from './assertions'
import { preview } from './data'
import type {
  AssertionOutcome,
  AssertionRule,
  FromWorker,
  LogLine,
  ResultRow,
  RunOptions,
  SendRequest,
  SendResult,
  SentExchange,
  ToWorker,
} from './types'

const scope = self as unknown as {
  postMessage(m: FromWorker): void
  onmessage: ((e: MessageEvent<ToWorker>) => void) | null
}
const post = (m: FromWorker) => scope.postMessage(m)

const MAX_ITEMS = 5_000_000

class StopError extends Error {}

let stopped = false
let paused = false
let resumeWaiters: (() => void)[] = []
let nextSendId = 1
const pendingSends = new Map<number, (r: SendResult) => void>()

function waitIfPaused(): Promise<void> {
  if (!paused) return Promise.resolve()
  return new Promise((resolve) => resumeWaiters.push(resolve))
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, Math.max(0, ms)))

// ---------- formatting ----------

function fmt(v: unknown): string {
  if (typeof v === 'string') return JSON.stringify(v.length > 60 ? v.slice(0, 60) + '…' : v)
  if (v instanceof RegExp) return String(v)
  if (typeof v === 'function') return 'fn'
  try {
    const s = JSON.stringify(v)
    if (s === undefined) return String(v)
    return s.length > 60 ? s.slice(0, 60) + '…' : s
  } catch {
    return String(v)
  }
}

function logText(args: unknown[]): string {
  return args
    .map((a) => {
      if (typeof a === 'string') return a
      if (a instanceof Error) return a.message
      if (isResponse(a)) return `[response ${a.status} ${a.request.method} ${a.request.url}]`
      try {
        return JSON.stringify(a, null, 2)
      } catch {
        return String(a)
      }
    })
    .join(' ')
}

function errMsg(e: unknown): string {
  if (e instanceof Error) {
    // Best effort: point at the script line (the Function wrapper adds 3 lines).
    const m = /<anonymous>:(\d+):(\d+)/.exec(e.stack ?? '') ?? /Function:(\d+):(\d+)/.exec(e.stack ?? '')
    const where = m ? ` (line ${Math.max(1, Number(m[1]) - 3)})` : ''
    return `${e.name === 'Error' ? '' : e.name + ': '}${e.message}${where}`
  }
  return String(e)
}

// ---------- requests ----------

type HeaderInput = Record<string, unknown> | [string, unknown][] | { name: string; value: unknown }[]

interface SendInput {
  method?: string
  url?: string
  query?: Record<string, unknown>
  headers?: HeaderInput
  json?: unknown
  form?: Record<string, unknown> | URLSearchParams
  body?: unknown
  bodyBase64?: string
  timeout?: number
  followRedirects?: boolean
  record?: boolean
  tags?: string[]
  from?: number
}

function toBase64(bytes: Uint8Array): string {
  let s = ''
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  return btoa(s)
}

function normalizeHeaders(input: HeaderInput | undefined): { name: string; value: string }[] {
  if (!input) return []
  if (Array.isArray(input)) {
    return input.map((h) =>
      Array.isArray(h) ? { name: String(h[0]), value: String(h[1]) } : { name: String(h.name), value: String(h.value) },
    )
  }
  const out: { name: string; value: string }[] = []
  for (const [k, v] of Object.entries(input)) {
    if (v === undefined || v === null) continue
    if (Array.isArray(v)) v.forEach((x) => out.push({ name: k, value: String(x) }))
    else out.push({ name: k, value: String(v) })
  }
  return out
}

function hasHeader(hs: { name: string }[], name: string): boolean {
  return hs.some((h) => h.name.toLowerCase() === name.toLowerCase())
}

function normalizeRequest(raw: string | SendInput, opts: RunOptions, runId: string): SendRequest {
  const input: SendInput = typeof raw === 'string' ? { url: raw } : (raw ?? {})
  if (!input.url && !input.from) throw new Error('send(): url is required')
  let url = String(input.url ?? '')
  if (input.query && typeof input.query === 'object') {
    let u: URL
    try {
      u = new URL(url)
    } catch {
      throw new Error(`send(): invalid url ${JSON.stringify(url)}`)
    }
    for (const [k, v] of Object.entries(input.query)) {
      if (v === undefined || v === null) u.searchParams.delete(k)
      else if (Array.isArray(v)) {
        u.searchParams.delete(k)
        v.forEach((x) => u.searchParams.append(k, String(x)))
      } else u.searchParams.set(k, String(v))
    }
    url = u.toString()
  }
  const headers = normalizeHeaders(input.headers)
  const req: SendRequest = {
    method: '',
    url,
    headers,
    timeoutMs: input.timeout ?? opts.timeoutMs,
    followRedirects: input.followRedirects ?? opts.followRedirects,
    record: input.record ?? opts.record,
    runId,
    tags: input.tags,
    from: input.from,
  }
  const setDefault = (name: string, value: string) => {
    if (!hasHeader(headers, name)) headers.push({ name, value })
  }
  if (input.json !== undefined) {
    req.body = JSON.stringify(input.json)
    setDefault('Content-Type', 'application/json')
  } else if (input.form !== undefined) {
    const params =
      input.form instanceof URLSearchParams
        ? input.form
        : new URLSearchParams(
            Object.entries(input.form).flatMap(([k, v]) =>
              Array.isArray(v) ? v.map((x) => [k, String(x)]) : [[k, String(v ?? '')]],
            ),
          )
    req.body = params.toString()
    setDefault('Content-Type', 'application/x-www-form-urlencoded')
  } else if (input.bodyBase64 !== undefined) {
    req.bodyBase64 = String(input.bodyBase64)
  } else if (input.body !== undefined && input.body !== null) {
    const b = input.body
    if (typeof b === 'string') req.body = b
    else if (b instanceof URLSearchParams) {
      req.body = b.toString()
      setDefault('Content-Type', 'application/x-www-form-urlencoded')
    } else if (b instanceof ArrayBuffer) req.bodyBase64 = toBase64(new Uint8Array(b))
    else if (ArrayBuffer.isView(b)) req.bodyBase64 = toBase64(new Uint8Array(b.buffer, b.byteOffset, b.byteLength))
    else {
      req.body = JSON.stringify(b)
      setDefault('Content-Type', 'application/json')
    }
  }
  const hasBody = !!(req.body || req.bodyBase64)
  req.method = String(input.method ?? (input.from ? '' : hasBody ? 'POST' : 'GET')).toUpperCase()
  return req
}

interface ScriptResponse {
  __response: true
  status: number
  statusText: string
  ok: boolean
  headers: Record<string, string>
  headerList: { name: string; value: string }[]
  header(name: string): string | undefined
  body: string
  bodyBase64?: string
  size: number
  truncated: boolean
  time: number
  firstByteMs: number
  error?: string
  exchangeId?: number
  request: SendRequest
  json(): unknown
  text(): string
  raw: SendResult
}

function isResponse(v: unknown): v is ScriptResponse {
  return typeof v === 'object' && v !== null && (v as { __response?: boolean }).__response === true
}

function wrapResponse(r: SendResult, req: SendRequest): ScriptResponse {
  const headers: Record<string, string> = {}
  for (const h of r.headers) {
    const k = h.name.toLowerCase()
    headers[k] = headers[k] !== undefined ? `${headers[k]}, ${h.value}` : h.value
  }
  const body = r.body ?? ''
  return {
    __response: true,
    status: r.status,
    statusText: r.statusText ?? '',
    ok: r.status >= 200 && r.status < 300,
    headers,
    headerList: r.headers,
    header: (name: string) => headers[name.toLowerCase()],
    body,
    bodyBase64: r.bodyBase64,
    size: r.size,
    truncated: !!r.truncated,
    time: r.timeMs,
    firstByteMs: r.firstByteMs,
    error: r.error,
    exchangeId: r.exchangeId,
    request: req,
    json() {
      try {
        return JSON.parse(body)
      } catch (e) {
        throw new Error(`response body is not JSON: ${(e as Error).message}`, { cause: e })
      }
    },
    text: () => body,
    raw: r,
  }
}

// ---------- expect ----------

function deepEqual(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true
  if (typeof a !== 'object' || typeof b !== 'object' || a === null || b === null) return false
  if (Array.isArray(a) !== Array.isArray(b)) return false
  const ka = Object.keys(a as object)
  const kb = Object.keys(b as object)
  if (ka.length !== kb.length) return false
  return ka.every((k) => deepEqual((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k]))
}

function getPath(obj: unknown, path: string): { found: boolean; value: unknown } {
  let cur: unknown = obj
  for (const part of path.split('.')) {
    if (cur === null || typeof cur !== 'object' || !(part in (cur as object))) return { found: false, value: undefined }
    cur = (cur as Record<string, unknown>)[part]
  }
  return { found: true, value: cur }
}

function matchText(text: string, expected: string | RegExp): boolean {
  return expected instanceof RegExp ? expected.test(text) : text.includes(expected)
}

function makeExpect(record: (o: AssertionOutcome) => void) {
  return function expect(actual: unknown, label?: string) {
    const desc = label ?? (isResponse(actual) ? 'res' : fmt(actual))
    const subject = isResponse(actual) ? actual.body : actual
    const build = (negate: boolean) => {
      const check = (name: string, pass: boolean, received?: string) => {
        const ok = negate ? !pass : pass
        record({
          name: `expect(${desc})${negate ? '.not' : ''}.${name}`,
          pass: ok,
          message: ok ? undefined : received,
          source: 'script',
        })
        return ok
      }
      const recv = () => `received ${fmt(subject)}`
      return {
        toBe: (v: unknown) => check(`toBe(${fmt(v)})`, Object.is(subject, v), recv()),
        toEqual: (v: unknown) => check(`toEqual(${fmt(v)})`, deepEqual(subject, v), recv()),
        toContain: (v: unknown) =>
          check(
            `toContain(${fmt(v)})`,
            typeof subject === 'string'
              ? subject.includes(String(v))
              : Array.isArray(subject)
                ? subject.some((x) => deepEqual(x, v))
                : false,
            recv(),
          ),
        toMatch: (re: RegExp | string) =>
          check(`toMatch(${fmt(re)})`, (re instanceof RegExp ? re : new RegExp(re)).test(String(subject)), recv()),
        toBeLessThan: (n: number) => check(`toBeLessThan(${n})`, Number(subject) < n, recv()),
        toBeLessThanOrEqual: (n: number) => check(`toBeLessThanOrEqual(${n})`, Number(subject) <= n, recv()),
        toBeGreaterThan: (n: number) => check(`toBeGreaterThan(${n})`, Number(subject) > n, recv()),
        toBeGreaterThanOrEqual: (n: number) => check(`toBeGreaterThanOrEqual(${n})`, Number(subject) >= n, recv()),
        toBeTruthy: () => check('toBeTruthy()', !!subject, recv()),
        toBeFalsy: () => check('toBeFalsy()', !subject, recv()),
        toBeDefined: () => check('toBeDefined()', subject !== undefined, recv()),
        toHaveLength: (n: number) =>
          check(`toHaveLength(${n})`, (subject as { length?: number } | null)?.length === n, recv()),
        toHaveProperty: (path: string, ...value: unknown[]) => {
          const { found, value: v } = getPath(subject, path)
          return check(
            `toHaveProperty(${fmt(path)}${value.length ? ', ' + fmt(value[0]) : ''})`,
            found && (value.length === 0 || deepEqual(v, value[0])),
            found ? `received ${fmt(v)}` : 'property missing',
          )
        },
        toHaveStatus: (code: number) =>
          check(`toHaveStatus(${code})`, isResponse(actual) && actual.status === code, isResponse(actual) ? `received ${actual.status}` : 'not a response'),
        toHaveHeader: (name: string, expected?: string | RegExp) => {
          const v = isResponse(actual) ? actual.header(name) : undefined
          const pass = v !== undefined && (expected === undefined || matchText(v, expected))
          return check(
            `toHaveHeader(${fmt(name)}${expected !== undefined ? ', ' + fmt(expected) : ''})`,
            pass,
            v === undefined ? 'header missing' : `received ${fmt(v)}`,
          )
        },
      }
    }
    return Object.assign(build(false), { not: build(true) })
  }
}

// ---------- generators ----------

function range(a: number, b?: number, step = 1): number[] {
  let start = a
  let end = b
  if (end === undefined) {
    start = 0
    end = a - 1
  }
  if (step === 0) throw new Error('range(): step must not be 0')
  const out: number[] = []
  if (step > 0) for (let i = start; i <= end && out.length < MAX_ITEMS; i += step) out.push(i)
  else for (let i = start; i >= end && out.length < MAX_ITEMS; i += step) out.push(i)
  return out
}

const randomInt = (min: number, max: number) => Math.floor(Math.random() * (max - min + 1)) + min
const ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
function randomString(len = 8, alphabet = ALNUM): string {
  const bytes = crypto.getRandomValues(new Uint32Array(len))
  let s = ''
  for (const b of bytes) s += alphabet[b % alphabet.length]
  return s
}
const uuid = () => crypto.randomUUID()
function pick<T>(arr: T[]): T {
  return arr[Math.floor(Math.random() * arr.length)]
}

// ---------- script loading ----------

const HELPERS = ['send', 'expect', 'log', 'sleep', 'range', 'randomInt', 'randomString', 'uuid', 'pick']
// Shadowed so scripts get a clear error. What really keeps them off the network is the
// Content-Security-Policy that the server sends with this file (internal/webui).
const BLOCKED = ['fetch', 'XMLHttpRequest', 'importScripts', 'WebSocket', 'EventSource', 'postMessage', 'self', 'close', 'indexedDB', 'caches']

interface ScriptModule {
  run?: (item: unknown, ctx: unknown) => unknown
  setup?: (ctx: unknown) => unknown
  data?: () => unknown
}

type Factory = (...args: unknown[]) => ScriptModule

function compile(script: string): Factory {
  const body = `"use strict";\n${script}\n;return { run: typeof run === "function" ? run : undefined, setup: typeof setup === "function" ? setup : undefined, data: typeof data === "function" ? data : undefined };`
  return new Function(...HELPERS, ...BLOCKED, body) as Factory
}

interface Scope {
  sent: SentExchange[]
  lastResponse?: ScriptResponse
  outcomes: AssertionOutcome[]
  logs: string[]
}

let runOptions: RunOptions
let runId = ''

function instantiate(factory: Factory, sc: Scope, onLog: (s: string) => void): ScriptModule {
  const send = async (input: string | SendInput) => {
    if (stopped) throw new StopError('stopped')
    await waitIfPaused()
    const req = normalizeRequest(input, runOptions, runId)
    const id = nextSendId++
    const result = await new Promise<SendResult>((resolve) => {
      pendingSends.set(id, resolve)
      post({ type: 'send', id, request: req })
    })
    if (stopped) throw new StopError('stopped')
    const res = wrapResponse(result, req)
    sc.sent.push({ request: req, response: result })
    sc.lastResponse = res
    return res
  }
  const expect = makeExpect((o) => sc.outcomes.push(o))
  const log = (...args: unknown[]) => {
    const t = logText(args)
    sc.logs.push(t)
    onLog(t)
  }
  return factory(send, expect, log, sleep, range, randomInt, randomString, uuid, pick, ...BLOCKED.map(() => undefined))
}

// ---------- run ----------

let rowBuffer: ResultRow[] = []
let flushTimer: ReturnType<typeof setTimeout> | null = null

function flushRows() {
  flushTimer = null
  if (rowBuffer.length) {
    post({ type: 'rows', rows: rowBuffer })
    rowBuffer = []
  }
}

function pushRow(row: ResultRow) {
  rowBuffer.push(row)
  if (rowBuffer.length >= 200) flushRows()
  else if (!flushTimer) flushTimer = setTimeout(flushRows, 100)
}

function logLine(text: string, level: LogLine['level'] = 'info') {
  post({ type: 'log', line: { time: Date.now(), text, level } })
}

async function collectData(mod: ScriptModule): Promise<unknown[]> {
  if (!mod.data) throw new Error('Data source is "Script data()", but the script defines no data() function')
  let v = mod.data() as unknown
  if (v instanceof Promise) v = await v
  if (Array.isArray(v)) return v.slice(0, MAX_ITEMS)
  const out: unknown[] = []
  if (v && typeof (v as AsyncIterable<unknown>)[Symbol.asyncIterator] === 'function') {
    for await (const x of v as AsyncIterable<unknown>) {
      out.push(x)
      if (out.length >= MAX_ITEMS || stopped) break
    }
    return out
  }
  if (v && typeof (v as Iterable<unknown>)[Symbol.iterator] === 'function') {
    for (const x of v as Iterable<unknown>) {
      out.push(x)
      if (out.length >= MAX_ITEMS || stopped) break
    }
    return out
  }
  throw new Error('data() must return an array, an iterable or an async iterable')
}

async function start(msg: Extract<ToWorker, { type: 'start' }>) {
  runOptions = msg.options
  runId = msg.runId
  const rules: AssertionRule[] = msg.rules.filter((r) => r.enabled)
  let factory: Factory
  try {
    factory = compile(msg.script)
  } catch (e) {
    post({ type: 'fatal', message: `Script error: ${errMsg(e)}` })
    return
  }
  const globalLog = (s: string) => logLine(s)
  let state: unknown = {}
  let items: unknown[]
  try {
    const setupScope: Scope = { sent: [], outcomes: [], logs: [] }
    const mod = instantiate(factory, setupScope, globalLog)
    if (!mod.run) throw new Error('The script must define a function run(item, ctx)')
    // null means "use the script's data() function"; anything else is the item list.
    items = msg.items === null ? await collectData(mod) : (msg.items ?? [])
    if (mod.setup) {
      logLine('setup() running…')
      const s = await mod.setup({ runId, state, total: items.length })
      if (s !== undefined) state = s
      logLine(`setup() finished (${setupScope.sent.length} request${setupScope.sent.length === 1 ? '' : 's'})`)
      for (const o of setupScope.outcomes.filter((o) => !o.pass)) logLine(`setup assertion failed: ${o.name}`, 'error')
    }
  } catch (e) {
    if (e instanceof StopError) {
      post({ type: 'done', stopped: true })
    } else {
      post({ type: 'fatal', message: errMsg(e) })
    }
    return
  }

  // No data: run once with item = undefined.
  const list = items.length ? items : [undefined]
  const total = list.length
  post({ type: 'total', total })

  let next = 0
  const slots = Math.max(1, Math.min(runOptions.concurrency, total))
  const worker = async () => {
    let first = true
    while (!stopped) {
      const i = next++
      if (i >= total) return
      await waitIfPaused()
      if (!first && runOptions.delayMs > 0) await sleep(runOptions.delayMs)
      first = false
      if (stopped) return
      await runItem(factory, i, list[i], total, state, rules)
    }
  }
  await Promise.all(Array.from({ length: slots }, worker))
  flushRows()
  post({ type: 'done', stopped })
}

async function runItem(factory: Factory, index: number, item: unknown, total: number, state: unknown, rules: AssertionRule[]) {
  const sc: Scope = { sent: [], outcomes: [], logs: [] }
  let error: string | undefined
  let returned: unknown
  try {
    const mod = instantiate(factory, sc, () => {})
    returned = await mod.run!(item, { index, total, state, runId, item })
  } catch (e) {
    if (e instanceof StopError) return
    error = errMsg(e)
  }
  const primary = isResponse(returned) ? returned : sc.lastResponse
  if (primary) for (const r of rules) sc.outcomes.push(evaluateRule(r, primary.raw))
  if (!error && primary?.error) error = primary.error
  const failed = sc.outcomes.filter((o) => !o.pass).length
  pushRow({
    index,
    itemPreview: preview(item),
    status: primary?.status ?? 0,
    timeMs: primary?.time ?? 0,
    size: primary?.size ?? 0,
    pass: !error && failed === 0,
    failed,
    assertions: sc.outcomes,
    error,
    exchangeId: primary?.exchangeId,
    method: primary?.request.method,
    url: primary?.request.url,
    logs: sc.logs,
    sent: sc.sent,
    returned: returned !== undefined && !isResponse(returned) ? preview(returned, 4000) : undefined,
  })
}

scope.onmessage = (e: MessageEvent<ToWorker>) => {
  const msg = e.data
  switch (msg.type) {
    case 'start':
      start(msg).catch((err) => post({ type: 'fatal', message: errMsg(err) }))
      break
    case 'sendResult':
      pendingSends.get(msg.id)?.(msg.result)
      pendingSends.delete(msg.id)
      break
    case 'pause':
      paused = true
      break
    case 'resume':
      paused = false
      resumeWaiters.forEach((r) => r())
      resumeWaiters = []
      break
    case 'stop':
      stopped = true
      paused = false
      resumeWaiters.forEach((r) => r())
      resumeWaiters = []
      // Unblock scripts awaiting responses.
      for (const [id, resolve] of pendingSends) {
        resolve({ status: 0, headers: [], size: 0, timeMs: 0, firstByteMs: 0, error: 'stopped' })
        pendingSends.delete(id)
      }
      break
  }
}
