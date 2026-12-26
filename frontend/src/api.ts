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
  /** Given by the user. */
  name?: string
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

/** A value from the traffic worth reusing in tests. */
export interface Artifact {
  id: number
  kind: string
  value: string
  names?: string[]
  hosts?: string[]
  /** Pattern name, "You" or "AI". */
  by: string
  secret?: boolean
  last?: number
  count: number
}

export interface Artifacts {
  items: Artifact[]
  /** Exchanges still to be searched. */
  pending: number
}

export interface ArtifactPattern {
  name: string
  kind: string
  regex: string
  off?: boolean
  ai?: boolean
  builtIn?: boolean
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
  /** Referenced URLs at or below this node that were never captured. */
  refs?: number
  /** Referenced URLs at or below this node that don't exist. */
  dead?: number
  /** The node's own link state, when a link needs attention. */
  state?: LinkState
}

export type LinkState = 'unvisited' | 'exists' | 'dead' | 'unreachable'

export interface BrokenLink {
  url: string
  state: 'dead' | 'unreachable'
  status?: number
  error?: string
  kind: string
  /** Found in a form or as a string in a script or JSON, so it may not be a link at all. */
  unsure: boolean
  /** Captured pages mentioning it (at most 50). */
  sources: { id: number; url: string }[]
  /** Responses mentioning it. */
  count: number
}

export interface LinkCheck {
  running: boolean
  done: number
  total: number
  skipped: number
  unclear: number
  error?: string
}

export interface Analytics {
  domains: (AnalyticsCount & { hosts: AnalyticsCount[] })[]
  total: number
  getParams: AnalyticsParam[]
  postParams: AnalyticsParam[]
  mime: { type: string; count: number; bytes: number }[]
  tree: AnalyticsNode[]
  tech: AnalyticsHostTech[]
  links: {
    unvisited: number
    exists: number
    /** Links to hosts outside the capture and scope: only counted. */
    external: number
    broken: BrokenLink[]
  }
  /** Exchanges not indexed yet; everything read from bodies is incomplete until 0. */
  pending: number
  check: LinkCheck
  /** Where a link check sends requests: URLs never checked, and all when checking again. */
  linkHosts: { name: string; new: number; all: number }[]
}

export interface AnalyticsTech {
  category: string
  name: string
  versions: string[]
  /** Responses showing it directly; 0 when only implied. */
  count: number
  evidence: string
  /** Exchange holding the evidence; 0 when implied. */
  id: number
  implied: boolean
}

export interface AnalyticsHostTech {
  host: string
  /** Responses examined for this host. */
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

export interface AIEntry {
  role: 'user' | 'assistant' | 'tool' | 'context' | 'error'
  text?: string
  /** The capture that #numbers in text belong to. */
  session?: string
  tool?: string
  args?: string
  status?: 'running' | 'waiting' | 'done' | 'failed' | 'denied' | 'changed' | 'stopped'
  /** Number of the user's message it belongs to. */
  question: number
}

export interface AISettings {
  baseUrl: string
  model: string
  tools?: Record<string, boolean>
  sendSecrets?: boolean
  /** Tokens per chat; negative = no limit. */
  tokenLimit: number
  /** Tokens the model can take at once; missing or 0 = ask the provider. */
  contextWindow?: number
  /** Tokens of the window an agent works with; missing or 0 = 16,000. */
  contextBudget?: number
  /** Tokens all agents may use for one question; negative = no limit. */
  questionLimit: number
  /** What the assistant is for; added to its built-in rules. */
  instructions?: string
}

export interface AITool {
  name: string
  label: string
  risk?: string
  risky: boolean
  on: boolean
}

/** A specialist the coordinator can ask. */
export interface AIRole {
  name: string
  label: string
  about: string
  tools: string[]
}

/** One agent that was put to work in this chat; the first is the coordinator. */
export interface AIAgent {
  id: number
  /** Empty for the coordinator. */
  role: string
  name: string
  task?: string
  status: 'queued' | 'working' | 'waiting' | 'done' | 'failed' | 'stopped'
  /** Number of the user's message it worked on. */
  question: number
  tokens: number
  steps: number
  /** Important case notes it raised. */
  important: number
  ms: number
}

export interface AIApproval {
  n: number
  agent: number
  name: string
  tool: string
  args: string
  text: string
  eachTime: boolean
  /** Answers the AI suggests to its question. */
  options?: string[]
}

/** Work the team carries out by itself. */
export interface AITask {
  /** Tokens; when they are used up, the user is asked for more. */
  budget: number
  /** Risky tools that run without asking. */
  grants: string[]
}

/** A saved chat. */
export interface AIChatInfo {
  id: string
  title: string
  updated: number
  session: string
  question: number
  tokens: number
}

/** A fact recorded about a capture session. */
export interface CaseNote {
  id: number
  text: string
  ai: boolean
  time: number
  /** Somebody must act on it; the coordinator is held to that. */
  important?: boolean
}

export interface AIState {
  chat: {
    entries: AIEntry[]
    busy: boolean
    waiting: number
    approval: AIApproval | null
    agents: AIAgent[]
    /** Counts the user's messages. */
    question: number
    /** What each question, with the work on it, takes of the coordinator's context; 0 = nothing is left of it. */
    questions: { tokens: number; leftOut: boolean }[]
    /** Empty for a new chat. */
    id: string
    /** Set when the chat can't be saved. */
    problem?: string
    tokens: number
    tokenLimit: number
    /** Tokens the model works with, of window (0 = not known yet). */
    context: number
    window: number
    windowFrom: '' | 'set' | 'reported' | 'assumed' | 'budget'
    /** Null unless the team works on its own. */
    task: (AITask & { spent: number }) | null
    /** The AI's record of its latest task. */
    progress?: string
  }
  settings: AISettings & { hasKey: boolean }
  tools: AITool[]
  roles: AIRole[]
  /** Built-in instructions every chat starts with. */
  rules: string
}

/** A scratchpad script: a program that runs on the user's machine. */
export interface Scratch {
  name: string
  description?: string
  code: string
  params?: { name: string; description?: string; required?: boolean }[]
  /** Offered to the AI as a tool of its own. */
  tool?: boolean
  /** Seconds; missing or 0 = 600. */
  timeout?: number
  trigger?: { on: boolean; every?: string; match?: { url?: string; host?: string; method?: string; status?: string; type?: string } }
  /** Version: saving is refused when it is no longer the current one. */
  modified: number
  ai?: boolean
}

export interface ScratchRun {
  id: number
  script: string
  by: string
  params?: Record<string, string>
  status: 'running' | 'done' | 'failed' | 'stopped' | 'timed out'
  exit: number
  error?: string
  started: number
  ms: number
}

export interface ScratchFile {
  path: string
  size: number
  modified: number
  dir?: boolean
  /** The script itself: changed only by saving the script. */
  main?: boolean
}

export type AIAction = 'send' | 'stop' | 'reset' | 'decide' | 'open' | 'delete' | 'branch' | 'leave-out' | 'put-back'

export type AuditType = 'system' | 'user' | 'task' | 'tool_result' | 'assistant' | 'request' | 'decision' | 'context' | 'settings'

/** One record of the AI audit log. In lists text and arguments are shortened. */
export interface AuditRecord {
  id: number
  time: number
  type: AuditType
  chat?: string
  agent?: string
  session?: string
  model?: string
  url?: string
  tool?: string
  status?: string
  text?: string
  calls?: { tool: string; args: string }[]
  request?: { messages: number; shortened?: number; tools: string[]; promptTokens: number; completionTokens: number; ms: number }
  /** The provider's message, untouched. */
  raw?: unknown
}

export interface AuditResult {
  records: AuditRecord[]
  total: number
  chats: { id: string; time: number; title: string }[]
  damaged: number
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
    throw Object.assign(new Error(msg), { status: res.status })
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
  analytics: (sid: string, f: Filter, domain: string, signal?: AbortSignal) =>
    fetch(`/api/sessions/${enc(sid)}/analytics?${filterQuery(f)}&domain=${enc(domain)}`, { signal }).then((r) => json<Analytics>(r)),
  checkLinks: (sid: string, action: 'check' | 'stop', f: Filter, domain: string, recheck: boolean) =>
    mfetch(`/api/sessions/${enc(sid)}/links/${action}?${filterQuery(f)}&domain=${enc(domain)}${recheck ? '&recheck=1' : ''}`, { method: 'POST' }).then((r) =>
      json<LinkCheck>(r),
    ),
  ai: () => fetch('/api/ai').then((r) => json<AIState>(r)),
  aiAgent: (id: number) => fetch(`/api/ai/agents/${id}`).then((r) => json<AIEntry[]>(r)),
  notes: (sid: string) => fetch(`/api/sessions/${enc(sid)}/notes`).then((r) => json<CaseNote[]>(r)),
  /** Adds a note (id 0), changes one, or removes it when the text is empty. */
  setNote: (sid: string, note: { id: number; text: string; important?: boolean }) =>
    mfetch(`/api/sessions/${enc(sid)}/notes`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(note),
    }).then((r) => json<CaseNote[]>(r)),
  aiModels: () => fetch('/api/ai/models').then((r) => json<string[]>(r)),
  aiAudit: (f: { q: string; type: string; chat: string; limit: number }, signal?: AbortSignal) =>
    fetch(`/api/ai/audit?q=${enc(f.q)}&type=${f.type}&chat=${enc(f.chat)}&limit=${f.limit}`, { signal }).then((r) => json<AuditResult>(r)),
  aiAuditRecord: (id: number) => fetch(`/api/ai/audit/${id}`).then((r) => json<AuditRecord>(r)),
  setAISettings: (s: AISettings & { apiKey?: string }) =>
    mfetch('/api/ai/settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(s),
    }).then((r) => json<AIState>(r)),
  aiChats: () => fetch('/api/ai/chats').then((r) => json<AIChatInfo[]>(r)),
  aiAction: (action: AIAction, body: unknown = {}) =>
    mfetch(`/api/ai/${action}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }).then((r) => json<AIState['chat']>(r)),
  artifacts: (sid: string, signal?: AbortSignal) => fetch(`/api/sessions/${enc(sid)}/artifacts`, { signal }).then((r) => json<Artifacts>(r)),
  /** Adds a value, or removes the one with an ID. */
  setArtifact: (sid: string, a: { remove: number } | { kind: string; name: string; value: string }) =>
    mfetch(`/api/sessions/${enc(sid)}/artifacts`, { method: 'POST', body: JSON.stringify(a) }).then((r) => json<Artifacts>(r)),
  patterns: () => fetch('/api/settings/artifacts').then((r) => json<ArtifactPattern[]>(r)),
  setPattern: (p: ArtifactPattern & { remove?: boolean }) =>
    mfetch('/api/settings/artifacts', { method: 'POST', body: JSON.stringify(p) }).then((r) => json<ArtifactPattern[]>(r)),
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
  resumeSession: (sid: string) => mfetch(`/api/sessions/${enc(sid)}/resume`, { method: 'POST' }).then((r) => json<{ live: string }>(r)),
  renameSession: async (sid: string, name: string) => {
    const r = await mfetch(`/api/sessions/${enc(sid)}/name`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name }),
    })
    if (!r.ok) await json(r)
  },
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
  /** off: why scripts can't run; empty when they can. */
  scratchpad: () => fetch('/api/scratchpad').then((r) => json<{ off: string; scripts: Scratch[]; runs: ScratchRun[] }>(r)),
  scratchManual: () => fetch('/api/scratchpad/manual').then((r) => (r.ok ? r.text() : json<string>(r))),
  scratch: (name: string) =>
    fetch(`/api/scratchpad/scripts/${enc(name)}`).then((r) => json<{ script: Scratch; workspace: string; files: ScratchFile[] }>(r)),
  saveScratch: (s: Scratch) =>
    mfetch(`/api/scratchpad/scripts/${enc(s.name)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(s),
    }).then((r) => json<Scratch>(r)),
  deleteScratch: async (name: string) => {
    const r = await mfetch(`/api/scratchpad/scripts/${enc(name)}`, { method: 'DELETE' })
    if (!r.ok) await json(r)
  },
  runScratch: (name: string, params: Record<string, string>) =>
    mfetch(`/api/scratchpad/scripts/${enc(name)}/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ params }),
    }).then((r) => json<{ id: number }>(r)),
  scratchRun: (id: number) => fetch(`/api/scratchpad/runs/${id}`).then((r) => json<{ run: ScratchRun; output: string }>(r)),
  stopScratch: async (id: number) => {
    const r = await mfetch(`/api/scratchpad/runs/${id}/stop`, { method: 'POST' })
    if (!r.ok) await json(r)
  },
  scratchFileURL: (name: string, path: string): string => `/api/scratchpad/scripts/${enc(name)}/files/${path.split('/').map(enc).join('/')}`,
  /** The bytes of a workspace file, and its version for saving it again. */
  scratchFile: async (name: string, path: string) => {
    const r = await fetch(api.scratchFileURL(name, path))
    if (!r.ok) await json(r)
    return { data: await r.arrayBuffer(), modified: Number(r.headers.get('X-Modified')) }
  },
  /** modified: the version it replaces; 0 for a new file. */
  saveScratchFile: (name: string, path: string, data: BodyInit, modified: number) =>
    mfetch(`${api.scratchFileURL(name, path)}?modified=${modified}`, { method: 'PUT', headers: { 'Content-Type': 'application/octet-stream' }, body: data }).then((r) => json<ScratchFile>(r)),
  /** dir: path is a folder, deleted with everything in it. */
  deleteScratchFile: async (name: string, path: string, dir = false) => {
    const r = await mfetch(api.scratchFileURL(name, path) + (dir ? '?dir=1' : ''), { method: 'DELETE' })
    if (!r.ok) await json(r)
  },
  makeScratchFolder: async (name: string, path: string) => {
    const r = await mfetch(`/api/scratchpad/scripts/${enc(name)}/folder`, { method: 'POST', body: JSON.stringify({ path }) })
    if (!r.ok) await json(r)
  },
  moveScratchFile: async (name: string, path: string, to: string) => {
    const r = await mfetch(`/api/scratchpad/scripts/${enc(name)}/move`, { method: 'POST', body: JSON.stringify({ path, to }) })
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
