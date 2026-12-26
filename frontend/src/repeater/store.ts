import { api } from '../api'
import type { Detail } from '../api'
import { buildItems } from './data'
import { Dispatcher } from './dispatcher'
import { detailFromRaw, encodeRaw, parseRaw, rawFromDetail, rawFromSendRequest } from './raw'
import { blankScript, scriptFromDetail } from './template'
import { defaultData, defaultOptions, defaultRaw } from './types'
import type {
  AssertionRule,
  DataConfig,
  FromWorker,
  LogLine,
  RawAttempt,
  RawConfig,
  RawResult,
  RepeaterMode,
  ResultRow,
  RunOptions,
  SendRequest,
  ToWorker,
} from './types'

/** Rows that keep full request/response details; older rows keep summaries only. */
const DETAIL_ROWS = 500
const STORAGE_KEY = 'ps.repeater.tabs'
const MODE_KEY = 'ps.repeater.mode'
const MAX_HISTORY = 100
const MAX_PERSISTED_TEXT = 1 << 20
/** Files loaded into the data panel larger than this are not stored in saved scripts. */
export const SAVED_FILE_LIMIT = 2 * MAX_PERSISTED_TEXT

export type RunStatus = 'running' | 'paused' | 'done' | 'stopped' | 'error'

export interface RunState {
  runId: string
  status: RunStatus
  total: number | null
  done: number
  passed: number
  failed: number
  errors: number
  timeSum: number
  startedAt: number
  endedAt?: number
  /** Mutable, append-only; `version` changes whenever it does. */
  rows: ResultRow[]
  logs: LogLine[]
  message?: string
  version: number
}

export interface Tab {
  id: string
  name: string
  mode: RepeaterMode
  raw: RawConfig
  /** Raw sends, newest last (kept in memory only). */
  history: RawAttempt[]
  /** Attempt shown in the response pane (index into history). */
  historyIndex: number | null
  rawSending: boolean
  /** Note shown above the raw editor (e.g. body could not be carried over). */
  rawNote?: string
  /** Last generated text, to detect user edits before overwriting. */
  scriptBaseline?: string
  rawBaseline?: string
  script: string
  data: DataConfig
  options: RunOptions
  assertions: AssertionRule[]
  savedName?: string
  run?: RunState
  selectedRow: number | null
}

export interface RepeaterState {
  tabs: Tab[]
  activeId: string | null
}

/** Saved script document (data/scripts/<name>.json). */
export interface ScriptDoc {
  version: 1 | 2
  mode?: RepeaterMode
  raw?: RawConfig
  script: string
  data: DataConfig
  options: RunOptions
  assertions: AssertionRule[]
}

let seq = 0
const newId = () => `${Date.now().toString(36)}-${(seq++).toString(36)}`

function loadTabs(): RepeaterState {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    if (raw) {
      const s = JSON.parse(raw) as RepeaterState
      if (Array.isArray(s.tabs)) {
        const tabs = s.tabs.map((t) => ({
          ...t,
          mode: t.mode ?? 'script',
          raw: { ...defaultRaw, ...t.raw },
          history: [],
          historyIndex: null,
          rawSending: false,
          data: { ...defaultData, ...t.data },
          options: { ...defaultOptions, ...t.options },
          assertions: t.assertions ?? [],
          run: undefined,
          selectedRow: null,
        }))
        return { tabs, activeId: tabs.some((t) => t.id === s.activeId) ? s.activeId : (tabs[0]?.id ?? null) }
      }
    }
  } catch {
    /* storage unavailable or corrupt */
  }
  return { tabs: [], activeId: null }
}

let state: RepeaterState = loadTabs()
const listeners = new Set<() => void>()
let persistTimer: ReturnType<typeof setTimeout> | null = null

function persist() {
  if (persistTimer) clearTimeout(persistTimer)
  persistTimer = setTimeout(() => {
    try {
      const tabs = state.tabs.map((t) => ({
        id: t.id,
        name: t.name,
        mode: t.mode,
        raw: t.raw.text.length > MAX_PERSISTED_TEXT ? { ...t.raw, text: '' } : t.raw,
        rawNote: t.rawNote,
        scriptBaseline: t.scriptBaseline,
        rawBaseline: t.rawBaseline,
        script: t.script,
        savedName: t.savedName,
        options: t.options,
        assertions: t.assertions,
        data: {
          ...t.data,
          text: t.data.text.length > MAX_PERSISTED_TEXT ? '' : t.data.text,
          fileText: undefined,
        },
      }))
      localStorage.setItem(STORAGE_KEY, JSON.stringify({ tabs, activeId: state.activeId }))
    } catch {
      /* ignore quota / unavailable storage */
    }
  }, 400)
}

function set(next: RepeaterState, save = true) {
  state = next
  listeners.forEach((l) => l())
  if (save) persist()
}

/** Tabs opened for the assistant that the user hasn't changed: only these may be replaced. */
const untouchedAITabs = new Set<string>()

function updateTab(id: string, fn: (t: Tab) => Tab, save = true) {
  if (save) untouchedAITabs.delete(id) // everything the user edits is saved, progress of runs is not
  set({ ...state, tabs: state.tabs.map((t) => (t.id === id ? fn(t) : t)) }, save)
}

function preferredMode(): RepeaterMode {
  try {
    return localStorage.getItem(MODE_KEY) === 'script' ? 'script' : 'raw'
  } catch {
    return 'raw'
  }
}

function rememberMode(m: RepeaterMode) {
  try {
    localStorage.setItem(MODE_KEY, m)
  } catch {
    /* ignore */
  }
}

/** Fields every new tab starts with. */
function tabDefaults(): Pick<Tab, 'mode' | 'raw' | 'history' | 'historyIndex' | 'rawSending' | 'selectedRow'> {
  return { mode: preferredMode(), raw: { ...defaultRaw }, history: [], historyIndex: null, rawSending: false, selectedRow: null }
}

let attemptSeq = 1

/** The last request a script run actually sent (for Script → Raw). */
export function lastSentRequest(t: Tab): SendRequest | undefined {
  const rows = t.run?.rows ?? []
  for (let i = rows.length - 1; i >= 0; i--) {
    const sent = rows[i].sent
    if (sent?.length) return sent[sent.length - 1].request
  }
  return undefined
}

export const repeaterStore = {
  subscribe(l: () => void) {
    listeners.add(l)
    return () => listeners.delete(l)
  },
  getState: () => state,

  openBlank() {
    const tab: Tab = {
      ...tabDefaults(),
      id: newId(),
      name: 'New request',
      script: blankScript,
      scriptBaseline: blankScript,
      rawBaseline: defaultRaw.text,
      data: { ...defaultData, source: 'wordlist', text: 'alpha\nbeta\ngamma' },
      options: { ...defaultOptions },
      assertions: [],
    }
    set({ tabs: [...state.tabs, tab], activeId: tab.id })
  },

  openFromDetail(d: Detail) {
    let path = d.request.url
    try {
      const u = new URL(d.request.url)
      path = u.pathname
    } catch {
      /* keep url */
    }
    const name = `${d.request.method} ${path}`.slice(0, 40)
    const script = scriptFromDetail(d)
    const r = rawFromDetail(d)
    const tab: Tab = {
      ...tabDefaults(),
      id: newId(),
      name,
      script,
      scriptBaseline: script,
      raw: { ...defaultRaw, target: r.target, text: r.text },
      rawBaseline: r.text,
      rawNote: r.note,
      data: { ...defaultData },
      options: { ...defaultOptions },
      assertions: [],
    }
    set({ tabs: [...state.tabs, tab], activeId: tab.id })
  },

  openDoc(name: string, doc: ScriptDoc) {
    const tab: Tab = {
      ...tabDefaults(),
      id: newId(),
      name,
      savedName: name,
      mode: doc.mode ?? 'script',
      raw: { ...defaultRaw, ...doc.raw },
      script: doc.script ?? '',
      scriptBaseline: doc.script ?? '',
      rawBaseline: doc.raw?.text,
      data: { ...defaultData, ...doc.data },
      options: { ...defaultOptions, ...doc.options },
      assertions: doc.assertions ?? [],
    }
    set({ tabs: [...state.tabs, tab], activeId: tab.id })
  },

  /** Runs a script launched by the assistant in a tab of its own, so the user can watch and stop it. */
  runForAI(name: string, doc: ScriptDoc, script: string, onEnd: (run?: RunState) => void): string {
    const tab: Tab = {
      ...tabDefaults(),
      id: newId(),
      name: `AI: ${name}`,
      mode: 'script',
      script: doc.script ?? '',
      data: { ...defaultData, ...doc.data },
      options: { ...defaultOptions, ...doc.options },
      assertions: doc.assertions ?? [],
    }
    // The last run of the same name makes room, unless it still runs or the user edited it.
    const tabs = state.tabs.filter((t) => t.name !== tab.name || runs.has(t.id) || !untouchedAITabs.has(t.id))
    untouchedAITabs.add(tab.id)
    set({ tabs: [...tabs, tab], activeId: tabs.some((t) => t.id === state.activeId) ? state.activeId : tab.id })
    try {
      runs.set(tab.id, new Run(tab.id, tab, buildItems(tab.data), script, onEnd))
    } catch (e) {
      onEnd(failedRun((e as Error).message))
    }
    return tab.id
  },

  /** Copy a tab's editable state into a new, unsaved tab right after it (results and history are not copied). */
  duplicate(id: string) {
    const idx = state.tabs.findIndex((t) => t.id === id)
    const src = state.tabs[idx]
    if (!src) return
    // No savedName: Save on the copy must never overwrite the original's saved script.
    const tab: Tab = { ...src, ...tabDefaults(), mode: src.mode, raw: src.raw, id: newId(), name: `${src.name} copy`, savedName: undefined, run: undefined }
    const tabs = [...state.tabs]
    tabs.splice(idx + 1, 0, tab)
    set({ tabs, activeId: tab.id })
  },

  close(id: string) {
    runs.get(id)?.stop()
    const idx = state.tabs.findIndex((t) => t.id === id)
    const tabs = state.tabs.filter((t) => t.id !== id)
    const activeId = state.activeId === id ? (tabs[Math.min(idx, tabs.length - 1)]?.id ?? null) : state.activeId
    set({ tabs, activeId })
  },
  /** Puts a closed tab back where it was; a run it had is gone. */
  reopen(tab: Tab, index: number) {
    const tabs = [...state.tabs]
    tabs.splice(index, 0, { ...tab, run: undefined, selectedRow: null, rawSending: false })
    set({ tabs, activeId: tab.id })
  },

  activate(id: string) {
    set({ ...state, activeId: id })
  },

  patch(id: string, patch: Partial<Omit<Tab, 'id' | 'run'>>) {
    updateTab(id, (t) => ({ ...t, ...patch }))
  },

  selectRow(id: string, index: number | null) {
    updateTab(id, (t) => ({ ...t, selectedRow: index }), false)
  },

  clearResults(id: string) {
    if (runs.has(id)) return
    updateTab(id, (t) => ({ ...t, run: undefined, selectedRow: null }), false)
  },

  toDoc(t: Tab): ScriptDoc {
    const data = { ...t.data }
    if (data.fileText && data.fileText.length > SAVED_FILE_LIMIT) data.fileText = undefined
    return { version: 2, mode: t.mode, raw: t.raw, script: t.script, data, options: t.options, assertions: t.assertions }
  },

  setMode(id: string, mode: RepeaterMode) {
    rememberMode(mode)
    updateTab(id, (t) => ({ ...t, mode }))
  },

  patchRaw(id: string, patch: Partial<RawConfig>) {
    updateTab(id, (t) => ({ ...t, raw: { ...t.raw, ...patch } }))
  },

  dismissRawNote(id: string) {
    updateTab(id, (t) => ({ ...t, rawNote: undefined }))
  },

  /** True when the script differs from what was last generated or saved. */
  scriptEdited: (t: Tab) => t.scriptBaseline === undefined || t.script !== t.scriptBaseline,
  rawEdited: (t: Tab) => t.rawBaseline === undefined || t.raw.text !== t.rawBaseline,

  /** Raw → Script: regenerate the script from the current raw request. */
  rawToScript(id: string) {
    const t = state.tabs.find((x) => x.id === id)
    if (!t) return
    const script = scriptFromDetail(detailFromRaw(parseRaw(t.raw.text, t.raw.target)))
    rememberMode('script')
    updateTab(id, (x) => ({ ...x, script, scriptBaseline: script, mode: 'script' }))
  },

  /** Script → Raw: use the last request the script sent. */
  scriptToRaw(id: string) {
    const t = state.tabs.find((x) => x.id === id)
    const req = t && lastSentRequest(t)
    if (!t || !req) return
    const r = rawFromSendRequest(req)
    rememberMode('raw')
    updateTab(id, (x) => ({
      ...x,
      raw: { ...x.raw, target: r.target, text: r.text },
      rawBaseline: r.text,
      rawNote: r.note,
      mode: 'raw',
    }))
  },

  async sendRaw(id: string) {
    const t = state.tabs.find((x) => x.id === id)
    if (!t || t.rawSending) return
    const cfg = t.raw
    updateTab(id, (x) => ({ ...x, rawSending: true }), false)
    let result: RawResult
    try {
      result = await api.sendRaw<RawResult>({
        target: cfg.target,
        rawBase64: encodeRaw(cfg.text, cfg.escapes),
        updateContentLength: cfg.updateContentLength,
        normalizeCRLF: cfg.normalizeCRLF,
        insecure: cfg.insecure,
        sni: cfg.sni || undefined,
        timeoutMs: cfg.timeoutMs,
        record: cfg.record,
      })
    } catch (e) {
      result = { status: 0, headers: [], size: 0, timeMs: 0, firstByteMs: 0, connectMs: 0, error: (e as Error).message }
    }
    const attempt: RawAttempt = { id: attemptSeq++, time: Date.now(), target: cfg.target, text: cfg.text, result }
    updateTab(
      id,
      (x) => {
        const history = [...x.history, attempt].slice(-MAX_HISTORY)
        return { ...x, rawSending: false, history, historyIndex: history.length - 1 }
      },
      false,
    )
  },

  showAttempt(id: string, index: number) {
    updateTab(id, (t) => ({ ...t, historyIndex: Math.max(0, Math.min(t.history.length - 1, index)) }), false)
  },

  /** Loads an attempt's request back into the raw editor. */
  restoreAttempt(id: string, index: number) {
    updateTab(id, (t) => {
      const a = t.history[index]
      return a ? { ...t, raw: { ...t.raw, text: a.text, target: a.target } } : t
    })
  },

  clearHistory(id: string) {
    updateTab(id, (t) => ({ ...t, history: [], historyIndex: null }), false)
  },

  start(id: string) {
    const tab = state.tabs.find((t) => t.id === id)
    if (!tab || runs.has(id)) return
    let items: unknown[] | null
    try {
      items = buildItems(tab.data)
    } catch (e) {
      updateTab(id, (t) => ({ ...t, run: failedRun((e as Error).message) }), false)
      return
    }
    runs.set(id, new Run(id, tab, items))
  },
  pause: (id: string) => runs.get(id)?.pause(),
  resume: (id: string) => runs.get(id)?.resume(),
  stop: (id: string) => runs.get(id)?.stop(),
}

function failedRun(message: string): RunState {
  return {
    runId: '',
    status: 'error',
    total: 0,
    done: 0,
    passed: 0,
    failed: 0,
    errors: 0,
    timeSum: 0,
    startedAt: Date.now(),
    endedAt: Date.now(),
    rows: [],
    logs: [{ time: Date.now(), text: message, level: 'error' }],
    message,
    version: 0,
  }
}

const runs = new Map<string, Run>()

/** One execution of a tab's script: owns the worker and the dispatcher. */
class Run {
  private worker: Worker
  private dispatcher: Dispatcher
  private onEnd?: (run?: RunState) => void
  private runId = Math.random().toString(36).slice(2, 10)
  private tabId: string

  constructor(tabId: string, tab: Tab, items: unknown[] | null, aiScript?: string, onEnd?: (run?: RunState) => void) {
    this.tabId = tabId
    this.dispatcher = new Dispatcher(aiScript)
    this.onEnd = onEnd
    const run: RunState = {
      runId: this.runId,
      status: 'running',
      total: items ? Math.max(items.length, 1) : null,
      done: 0,
      passed: 0,
      failed: 0,
      errors: 0,
      timeSum: 0,
      startedAt: Date.now(),
      rows: [],
      logs: [],
      version: 0,
    }
    updateTab(tabId, (t) => ({ ...t, run, selectedRow: null }), false)
    this.worker = new Worker(new URL('./worker.ts', import.meta.url), { type: 'module' })
    this.worker.onmessage = (e: MessageEvent<FromWorker>) => this.onMessage(e.data)
    this.worker.onerror = (e) => this.finish('error', `Worker error: ${e.message}`)
    const msg: ToWorker = {
      type: 'start',
      runId: this.runId,
      script: tab.script,
      items,
      options: tab.options,
      rules: tab.assertions,
    }
    this.worker.postMessage(msg)
  }

  private mutate(fn: (r: RunState) => RunState) {
    updateTab(this.tabId, (t) => (t.run && t.run.runId === this.runId ? { ...t, run: fn(t.run) } : t), false)
  }

  private onMessage(m: FromWorker) {
    switch (m.type) {
      case 'send':
        this.dispatcher.send(m.request).then((result) => {
          this.worker.postMessage({ type: 'sendResult', id: m.id, result } satisfies ToWorker)
        })
        break
      case 'total':
        this.mutate((r) => ({ ...r, total: m.total }))
        break
      case 'rows':
        this.mutate((r) => {
          let { passed, failed, errors, timeSum } = r
          for (const row of m.rows) {
            r.rows.push(row)
            if (row.error) errors++
            else if (row.pass) passed++
            else failed++
            timeSum += row.timeMs
          }
          // Bound memory: drop full details from older rows.
          for (let i = Math.max(0, r.rows.length - DETAIL_ROWS - m.rows.length); i < r.rows.length - DETAIL_ROWS; i++) {
            r.rows[i].sent = undefined
          }
          return { ...r, done: r.rows.length, passed, failed, errors, timeSum, version: r.version + 1 }
        })
        break
      case 'log':
        this.mutate((r) => {
          r.logs.push(m.line)
          if (r.logs.length > 2000) r.logs.splice(0, r.logs.length - 2000)
          return { ...r, version: r.version + 1 }
        })
        break
      case 'done':
        this.finish(m.stopped ? 'stopped' : 'done')
        break
      case 'fatal':
        this.finish('error', m.message)
        break
    }
  }

  pause() {
    this.worker.postMessage({ type: 'pause' } satisfies ToWorker)
    this.mutate((r) => ({ ...r, status: 'paused' }))
  }

  resume() {
    this.worker.postMessage({ type: 'resume' } satisfies ToWorker)
    this.mutate((r) => ({ ...r, status: 'running' }))
  }

  stop() {
    this.worker.postMessage({ type: 'stop' } satisfies ToWorker)
    this.dispatcher.close()
    // Give the worker a moment to flush rows, then terminate regardless.
    setTimeout(() => this.finish('stopped'), 300)
  }

  private finish(status: RunStatus, message?: string) {
    if (!runs.has(this.tabId) || runs.get(this.tabId) !== this) return
    runs.delete(this.tabId)
    this.dispatcher.close()
    this.worker.terminate()
    this.mutate((r) => ({
      ...r,
      status,
      endedAt: Date.now(),
      message,
      logs: message ? [...r.logs, { time: Date.now(), text: message, level: 'error' }] : r.logs,
      version: r.version + 1,
    }))
    this.onEnd?.(state.tabs.find((t) => t.id === this.tabId)?.run)
  }
}
