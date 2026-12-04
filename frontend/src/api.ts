import { matchesHighlight } from './highlight'
import type { MarkPatch } from './highlight'

export type Kind = 'http' | 'websocket' | 'tunnel'

export interface Summary {
  id: number
  kind: Kind
  startedAt: number
  method: string
  url: string
  host: string
  path: string
  status: number
  reqSize: number
  respSize: number
  contentType: string
  durationUs: number
  tags?: string[]
  error?: string
  intercepted: boolean
  frames?: number
  highlight?: string
  note?: string
}

export interface Header {
  name: string
  value: string
}

export interface BodyView {
  size: number
  captured: number
  truncated: boolean
  contentType: string
  contentEncoding?: string
  decoded: boolean
  skipped?: boolean
  decodeError?: string
  isText: boolean
  text?: string
  base64?: string
  tooLarge?: boolean
}

export interface Detail {
  session: string
  id: number
  kind: Kind
  startedAt: number
  clientAddr: string
  error: string
  tags: string[]
  highlight: string
  note: string
  tls: { intercepted: boolean; serverName: string; alpn: string }
  timing: { requestSentUs: number; firstByteUs: number; completedUs: number }
  bytesIn: number
  bytesOut: number
  request: { method: string; url: string; proto: string; headers: Header[]; body: BodyView }
  response: null | {
    status: number
    statusText: string
    proto: string
    headers: Header[]
    body: BodyView
  }
}

export interface Frame {
  time: number // unix micros
  dir: 'send' | 'receive'
  opcode: number
  fin: boolean
  size: number
  truncated: boolean
  text?: string
  base64?: string
}

export interface SessionInfo {
  id: string
  live: boolean
  size: number
  modified: number
  count: number
}

export interface ModuleStatus {
  name: string
  file: string
  version: string
  description: string
  priority: number
  flags: string[]
  enabled: boolean
  error?: string
  instances: number
  calls: number
  errors: number
  avgMicros: number
}

export interface RecorderStats {
  recorded: number
  dropped: number
  frames: number
  queue: number
}

export interface Status {
  version: string
  proxy: string
  ui: string
  mitm: boolean
  maxBody: number
  modulesDir: string
  captureDir: string
  scriptsDir?: string
  recorder: RecorderStats
  live?: string
  liveCount?: number
  liveSize?: number
  ignored?: number
  outOfScope?: number
}

export interface Scope {
  include: string[]
  exclude: string[]
  outOfScope?: number
}

export interface InterceptSettings {
  enabled: boolean
  interceptResponses: boolean
  urlMatch: string
  methods: string[]
  skipStatic: boolean
  timeoutSec: number
}

export interface InterceptMessage {
  head: string
  body?: string
  bodyBase64?: string
  binary: boolean
  decodedFrom?: string
}

export interface InterceptItem {
  id: number
  exchangeId: number
  phase: 'request' | 'response'
  method: string
  url: string
  status?: number
  createdAt: number
  deadline: number
  message?: InterceptMessage
}

export interface InterceptState {
  settings: InterceptSettings
  items: InterceptItem[]
}

export interface InterceptDecision {
  action: 'forward' | 'drop'
  head?: string
  body?: string
  keepBody?: boolean
  interceptResponse?: boolean
  response?: { head: string; body: string }
}

export type IgnoreMode = 'metadata' | 'drop'

export interface CaptureRules {
  ignoreMime: string[]
  mode: IgnoreMode
  ignored?: number
}

export interface Filter {
  q: string
  method: string
  status: string
  type: string
  host: string
  body: boolean
  /** q is a case-insensitive regular expression (RE2 on the server). */
  regex: boolean
  scope: boolean
  /** '' (all), 'any', or comma-separated highlight colors. */
  highlight: string
}

export interface AnalyticsCount {
  name: string
  count: number
}

export interface AnalyticsParam extends AnalyticsCount {
  /** Distinct values seen, capped at 1000 by the server. */
  distinct: number
  values: AnalyticsCount[]
}

export interface AnalyticsNode extends AnalyticsCount {
  children?: AnalyticsNode[]
}

export interface Analytics {
  domains: (AnalyticsCount & { hosts: AnalyticsCount[] })[]
  total: number
  getParams: AnalyticsParam[]
  postParams: AnalyticsParam[]
  bodyScanned: number
  bodySkipped: number
  mime: { type: string; count: number; bytes: number }[]
  tree: AnalyticsNode[]
  tech: AnalyticsHostTech[]
  /** Sampled responses not fingerprinted because of the server's scan cap. */
  techSkipped: number
  techScanned: number
  /** Scan limit used; 0 = everything. */
  limit: number
  /** Unix millis when the report was built. */
  generatedAt: number
  /** Served from the server's cache (sessions that are no longer live). */
  cached: boolean
}

export interface AnalyticsTech {
  category: string
  name: string
  versions: string[]
  /** Sampled responses showing it directly; 0 when only implied. */
  count: number
  evidence: string
  /** Exchange holding the evidence; 0 when implied. */
  id: number
  implied: boolean
}

export interface AnalyticsHostTech {
  host: string
  /** Responses sampled for this host. */
  scanned: number
  tech: AnalyticsTech[]
}

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical'
export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

export interface SecurityRule {
  id: string
  title: string
  severity: Severity
  cwe: number
  owasp: string
  description: string
  fix: string
  perHost: boolean
}

export interface SecurityIssue {
  key: string
  rule: string
  host: string
  method?: string
  path?: string
  where?: string
  evidence: string
  url: string
  count: number
  examples: number[]
  severity: Severity
  title: string
  suppressed?: boolean
}

export type ScanState = 'idle' | 'running' | 'paused' | 'matching' | 'done'
export type ScanAction = 'start' | 'pause' | 'resume' | 'stop' | 'rescan' | 'active' | 'active-rescan'

export interface SecurityReport {
  session: string
  state: ScanState
  error?: string
  stale: boolean
  scanned: number
  total: number
  /** Exchanges excluding recorded probe traffic. */
  captured: number
  /** Captured exchanges not scanned yet. */
  pending: number
  counts: Partial<Record<Severity, number>>
  issues: SecurityIssue[]
  rules: Record<string, SecurityRule>
  /** Versioned components detected (checked against vulnerability data when a scan finishes). */
  components: number
  warnings?: string[]
  /** Vulnerability data was unavailable: component checks are incomplete. */
  vulnError?: string
  /** What the current or last scan does. */
  mode?: 'passive' | 'active'
  /** Active targets are configured. */
  activeReady: boolean
  activeDone: number
  activeTotal: number
  activeSent: number
  /** Pages found by discovery. */
  discovered: number
}

export interface ActiveSettings {
  targets: string[] | null
  methods: string[] | null
  rateLimit?: number
  /** Endpoints probed in parallel; default 4. */
  concurrency?: number
  profiles?: Record<string, Record<string, string>>
  primary?: string
  /** OpenAPI/Swagger JSON or GraphQL endpoints: URLs inside the targets, or file paths. */
  schemas?: string[]
  discovery?: DiscoverySettings
}

export type DiscoverySource = 'links' | 'js' | 'robots' | 'wordlist'

export interface DiscoverySettings {
  /** null = all sources; [] = discovery off. */
  sources: DiscoverySource[] | null
  depth?: number
  /** Per host; missing = 2000, 0 = no limit. */
  maxRequests?: number
  concurrency?: number
  delayMs?: number
  wordlist?: string
}

export interface SecuritySettings {
  failOn?: string
  disabled?: string[]
  severity?: Record<string, Severity>
  suppress?: { rule: string; host?: string }[]
  active?: ActiveSettings
  /** Parallel workers of the passive scan; default 1. */
  workers?: number
}

export const emptyFilter: Filter = { q: '', method: '', status: '', type: '', host: '', body: false, regex: false, scope: false, highlight: '' }

async function json<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let msg = `${res.status} ${res.statusText}`
    try {
      const body = await res.json()
      if (body?.error) msg = body.error
    } catch {
      /* not JSON */
    }
    throw new Error(msg)
  }
  return res.json() as Promise<T>
}

export function filterQuery(f: Filter): string {
  const p = new URLSearchParams()
  if (f.q) p.set('q', f.q)
  if (f.method) p.set('method', f.method)
  if (f.status) p.set('status', f.status)
  if (f.type) p.set('type', f.type)
  if (f.host) p.set('host', f.host)
  if (f.body && f.q) p.set('body', '1')
  if (f.regex && f.q) p.set('regex', '1')
  if (f.scope) p.set('scope', '1')
  if (f.highlight) p.set('highlight', f.highlight)
  return p.toString()
}

const enc = encodeURIComponent

/**
 * fetch for state-changing API calls. The server requires the X-ProxyScope
 * header on non-GET requests (a cross-origin page cannot send it without a
 * CORS preflight, which the server never approves).
 */
export function mfetch(url: string, init: RequestInit): Promise<Response> {
  const headers = new Headers(init.headers)
  headers.set('X-ProxyScope', '1')
  return fetch(url, { ...init, headers })
}

export const api = {
  status: () => fetch('/api/status').then((r) => json<Status>(r)),
  sessions: () => fetch('/api/sessions').then((r) => json<SessionInfo[]>(r)),
  exchanges: (sid: string, f: Filter, signal?: AbortSignal) =>
    fetch(`/api/sessions/${enc(sid)}/exchanges?${filterQuery(f)}`, { signal }).then((r) =>
      json<{ session: string; items: Summary[] }>(r),
    ),
  detail: (sid: string, id: number, signal?: AbortSignal) =>
    fetch(`/api/sessions/${enc(sid)}/exchanges/${id}`, { signal }).then((r) => json<Detail>(r)),
  frames: (sid: string, id: number, signal?: AbortSignal) =>
    fetch(`/api/sessions/${enc(sid)}/exchanges/${id}/frames`, { signal }).then((r) => json<Frame[]>(r)),
  bodyURL: (sid: string, id: number, part: 'request' | 'response', decode = true) =>
    `/api/sessions/${enc(sid)}/exchanges/${id}/body/${part}${decode ? '?decode=1' : ''}`,
  setMarks: (sid: string, ids: number[], patch: MarkPatch) =>
    mfetch(`/api/sessions/${enc(sid)}/marks`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids, ...patch }),
    }).then((r) => json<{ session: string; items: Summary[] }>(r)),
  /** scan: max request bodies and responses to read, or 'all'. refresh rebuilds a cached report. */
  analytics: (sid: string, f: Filter, domain: string, scan: string, refresh: boolean, signal?: AbortSignal) =>
    fetch(
      `/api/sessions/${enc(sid)}/analytics?${filterQuery(f)}&domain=${enc(domain)}&scan=${enc(scan)}${refresh ? '&refresh=1' : ''}`,
      { signal },
    ).then((r) =>
      json<Analytics>(r),
    ),
  security: (sid: string) => fetch(`/api/sessions/${enc(sid)}/security`).then((r) => json<SecurityReport>(r)),
  securityAction: (sid: string, action: ScanAction) =>
    mfetch(`/api/sessions/${enc(sid)}/security/${action}`, { method: 'POST' }).then((r) => json<SecurityReport>(r)),
  securitySettings: () => fetch('/api/settings/security').then((r) => json<SecuritySettings>(r)),
  setSecuritySettings: (s: SecuritySettings) =>
    mfetch('/api/settings/security', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(s),
    }).then((r) => json<SecuritySettings>(r)),
  harURL: (sid: string, f: Filter) => `/api/sessions/${enc(sid)}/har?${filterQuery(f)}`,
  rotate: () => mfetch('/api/sessions/live/rotate', { method: 'POST' }).then((r) => json<{ live: string }>(r)),
  deleteSession: async (sid: string) => {
    const r = await mfetch(`/api/sessions/${enc(sid)}`, { method: 'DELETE' })
    if (!r.ok) await json(r)
  },
  importHAR: (file: File) =>
    mfetch('/api/import/har', { method: 'POST', body: file }).then((r) =>
      json<{ session: string; count: number }>(r),
    ),
  captureRules: () => fetch('/api/settings/capture').then((r) => json<CaptureRules>(r)),
  setCaptureRules: (rules: CaptureRules) =>
    mfetch('/api/settings/capture', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ignoreMime: rules.ignoreMime, mode: rules.mode }),
    }).then((r) => json<CaptureRules>(r)),
  scope: () => fetch('/api/settings/scope').then((r) => json<Scope>(r)),
  setScope: (scope: Scope) =>
    mfetch('/api/settings/scope', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ include: scope.include, exclude: scope.exclude }),
    }).then((r) => json<Scope>(r)),
  testScope: (scope: Scope, url: string) =>
    mfetch('/api/settings/scope/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ include: scope.include, exclude: scope.exclude, url }),
    }).then((r) => json<{ inScope: boolean }>(r)),
  intercept: () => fetch('/api/intercept').then((r) => json<InterceptState>(r)),
  setInterceptSettings: (s: InterceptSettings) =>
    mfetch('/api/intercept/settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(s),
    }).then((r) => json<InterceptState>(r)),
  interceptItem: (id: number) => fetch(`/api/intercept/items/${id}`).then((r) => json<InterceptItem>(r)),
  decide: async (id: number, d: InterceptDecision) => {
    const r = await mfetch(`/api/intercept/items/${id}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(d),
    })
    if (!r.ok) await json(r)
  },
  forwardAll: () => mfetch('/api/intercept/forward-all', { method: 'POST' }).then((r) => json<{ released: number }>(r)),
  dropAll: () => mfetch('/api/intercept/drop-all', { method: 'POST' }).then((r) => json<{ released: number }>(r)),
  sendRaw: <T,>(req: unknown) =>
    mfetch('/api/repeat/raw', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(req),
    }).then((r) => json<T>(r)),
  scripts: () => fetch('/api/scripts').then((r) => json<{ name: string; size: number; modified: number }[]>(r)),
  getScript: <T,>(name: string) => fetch(`/api/scripts/${enc(name)}`).then((r) => json<T>(r)),
  putScript: (name: string, doc: unknown) =>
    mfetch(`/api/scripts/${enc(name)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(doc),
    }).then((r) => json<{ name: string }>(r)),
  deleteScript: async (name: string) => {
    const r = await mfetch(`/api/scripts/${enc(name)}`, { method: 'DELETE' })
    if (!r.ok) await json(r)
  },
  modules: () => fetch('/api/modules').then((r) => json<{ dir: string; modules: ModuleStatus[] }>(r)),
  setModuleEnabled: async (name: string, enabled: boolean) => {
    const r = await mfetch(`/api/modules/${enc(name)}/enabled`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled }),
    })
    if (!r.ok) await json(r)
  },
}

/** Client-side mirror of the server filter, used for live updates. */
/**
 * The search box as a case-insensitive RegExp (plain text is escaped), or null when empty or not a valid pattern.
 * Pass flags 'gi' to find every match (highlighting).
 */
export function searchRegExp(f: Pick<Filter, 'q' | 'regex'>, flags = 'i'): RegExp | null {
  if (!f.q) return null
  try {
    return new RegExp(f.regex ? f.q : f.q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), flags)
  } catch {
    return null
  }
}

export function matches(s: Summary, f: Filter): boolean {
  if (!matchesHighlight(s.highlight, f.highlight)) return false
  if (f.method && f.method.toUpperCase() !== s.method.toUpperCase()) return false
  if (f.host && !s.host.toLowerCase().includes(f.host.toLowerCase())) return false
  if (f.status) {
    if (f.status === 'error') {
      if (!s.error) return false
    } else if (Math.floor(s.status / 100) !== Number(f.status[0])) return false
  }
  if (f.type) {
    const t = f.type.toLowerCase()
    if (t !== s.kind && !s.contentType.toLowerCase().includes(t)) return false
  }
  if (f.q) {
    const re = searchRegExp(f)
    if (!re || (!re.test(s.url) && !(s.tags ?? []).some((t) => re.test(t)) && !re.test(s.note ?? ''))) {
      // Body matches can only be decided by the server.
      return false
    }
  }
  return true
}
