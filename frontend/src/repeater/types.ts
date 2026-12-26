import type { Header } from '../api'

/** A request as sent to /api/repeat/send. */
export interface SendRequest {
  method: string
  url: string
  headers: Header[]
  body?: string
  bodyBase64?: string
  timeoutMs?: number
  followRedirects?: boolean
  record?: boolean
  runId?: string
  tags?: string[]
  /** Exchange whose captured headers are reused; only in scripts launched by the assistant. */
  from?: number
}

/** A response from /api/repeat/send. */
export interface SendResult {
  status: number
  statusText?: string
  proto?: string
  headers: Header[]
  body?: string
  bodyBase64?: string
  size: number
  truncated?: boolean
  timeMs: number
  firstByteMs: number
  error?: string
  exchangeId?: number
}

export type AssertTarget = 'status' | 'body' | 'header' | 'headers' | 'size' | 'time'
export type AssertOp =
  | 'equals'
  | 'not-equals'
  | 'contains'
  | 'not-contains'
  | 'matches'
  | 'not-matches'
  | 'lt'
  | 'lte'
  | 'gt'
  | 'gte'
  | 'exists'
  | 'not-exists'

/** A no-code assertion applied to the primary response of every item. */
export interface AssertionRule {
  id: string
  enabled: boolean
  target: AssertTarget
  header?: string
  op: AssertOp
  value: string
}

export interface AssertionOutcome {
  name: string
  pass: boolean
  message?: string
  source: 'script' | 'rule'
}

export interface RunOptions {
  concurrency: number
  delayMs: number
  timeoutMs: number
  followRedirects: boolean
  record: boolean
}

export const defaultOptions: RunOptions = {
  concurrency: 4,
  delayMs: 0,
  timeoutMs: 30000,
  followRedirects: false,
  record: true,
}

export type DataSource = 'none' | 'json' | 'csv' | 'wordlist' | 'script'

export interface DataConfig {
  source: DataSource
  /** Pasted text (JSON / CSV / wordlist). */
  text: string
  /** CSV: first row holds column names. */
  csvHeader: boolean
  /** Wordlist/CSV loaded from a file: kept in memory, not in the textarea. */
  fileName?: string
  fileText?: string
}

export const defaultData: DataConfig = { source: 'none', text: '', csvHeader: true }

/** One sent request inside an item (scripts may send several). */
export interface SentExchange {
  request: SendRequest
  response: SendResult
}

/** One result row: the outcome of run(item). */
export interface ResultRow {
  index: number
  itemPreview: string
  status: number
  timeMs: number
  size: number
  pass: boolean
  failed: number
  assertions: AssertionOutcome[]
  error?: string
  exchangeId?: number
  method?: string
  url?: string
  logs: string[]
  /** Full request/response details (kept only for recent rows to bound memory). */
  sent?: SentExchange[]
  returned?: string
}

export interface LogLine {
  time: number
  text: string
  level: 'info' | 'error'
}

/** Messages main thread -> worker. */
export type ToWorker =
  | {
      type: 'start'
      runId: string
      script: string
      items: unknown[] | null // null: use the script's data() function
      options: RunOptions
      rules: AssertionRule[]
    }
  | { type: 'pause' }
  | { type: 'resume' }
  | { type: 'stop' }
  | { type: 'sendResult'; id: number; result: SendResult }

/** Messages worker -> main thread. */
export type FromWorker =
  | { type: 'send'; id: number; request: SendRequest }
  | { type: 'total'; total: number }
  | { type: 'rows'; rows: ResultRow[] }
  | { type: 'log'; line: LogLine }
  | { type: 'done'; stopped: boolean }
  | { type: 'fatal'; message: string }

// ---------------------------------------------------------------- raw mode

export type RepeaterMode = 'raw' | 'script'

/** Raw (byte-exact HTTP/1.x) request settings for a tab. */
export interface RawConfig {
  /** Where to connect: http(s)://host[:port]. */
  target: string
  /** The request as edited (request line, headers, blank line, body). */
  text: string
  updateContentLength: boolean
  normalizeCRLF: boolean
  /** Interpret \r \n \t \0 \\ and \xHH escape sequences in the text. */
  escapes: boolean
  insecure: boolean
  sni: string
  timeoutMs: number
  record: boolean
}

export const defaultRaw: RawConfig = {
  target: 'https://example.com',
  text: 'GET / HTTP/1.1\nHost: example.com\nUser-Agent: ProxyScope\nAccept: */*\nConnection: close\n\n',
  updateContentLength: true,
  normalizeCRLF: true,
  escapes: false,
  insecure: false,
  sni: '',
  timeoutMs: 30000,
  record: true,
}

/** Response of POST /api/repeat/raw. */
export interface RawResult extends SendResult {
  connectMs: number
  sentRaw?: string
  sentRawBase64?: string
  rawResponse?: string
  rawResponseBase64?: string
  rawTruncated?: boolean
  tlsVersion?: string
  remoteAddr?: string
}

/** One raw send kept in the tab's history. */
export interface RawAttempt {
  id: number
  time: number
  target: string
  /** Request text as edited when sent (restorable). */
  text: string
  result: RawResult
}
