import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { api, emptyFilter, matches, searchRegExp } from './api'
import type { Filter, InterceptState, Scope, SessionInfo, Status, Summary, RecorderStats } from './api'
import { ExchangeList } from './components/ExchangeList'
import type { SelectMods } from './components/ExchangeList'
import { HighlightFilter, NoteDialog } from './components/Highlight'
import type { HighlightColor, MarkPatch } from './highlight'
import { DetailPane } from './components/DetailPane'
import { ModulesPanel, SetupPanel } from './components/Panels'
import { CaptureRulesPanel } from './components/CaptureRulesPanel'
import { ScopePanel } from './components/ScopePanel'
import { ContextMenu } from './components/ContextMenu'
import { SessionsDialog } from './components/SessionsDialog'
import { ServerDownDialog } from './components/ServerDown'
import { ConfirmDialog } from './components/ConfirmDialog'
import { SplitHandle } from './components/SplitHandle'
import { Toast } from './components/Toast'
import { tabKeys } from './components/tabKeys'
import type { MenuEntry } from './components/ContextMenu'
import { scopeActionsFor, scopeActive, withPattern } from './scope'
import { repeaterStore } from './repeater/store'
import type { Tab } from './repeater/store'

const RepeaterView = lazy(() => import('./repeater/RepeaterView'))
const InterceptView = lazy(() => import('./intercept/InterceptView'))
const AnalyticsView = lazy(() => import('./analytics/AnalyticsView'))
const ArtifactsView = lazy(() => import('./artifacts/ArtifactsView'))
const DecoderView = lazy(() => import('./decoder/DecoderView'))
const SecurityView = lazy(() => import('./security/SecurityView'))
const ScratchView = lazy(() => import('./scratch/ScratchView'))
const AIView = lazy(() => import('./ai/AIView'))
import type { AIAttachment } from './ai/AIView'
import type { ScopeAction, ScopeTarget } from './scope'
import { formatBytes } from './format'
import { useDebounced } from './useDebounced'
import { SelectionDecoder } from './decoder/SelectionDecoder'
import type { DecoderStep } from './decoder/SelectionDecoder'
import { loadSort, nextSort, saveSort, sortItems } from './sort'
import type { Sort, SortKey } from './sort'
import { loadTheme, setTheme } from './theme'
import type { Theme } from './theme'

const LIVE = 'live'

const MODES = ['traffic', 'intercept', 'repeater', 'analytics', 'security', 'artifacts', 'ai', 'scratchpad', 'decoder'] as const
type Mode = (typeof MODES)[number]
const MODE_LABELS: Record<Mode, string> = {
  traffic: 'Traffic',
  intercept: 'Intercept',
  repeater: 'Repeater',
  analytics: 'Analytics',
  security: 'Security',
  artifacts: 'Artifacts',
  ai: 'AI',
  scratchpad: 'Scratchpad',
  decoder: 'Decoder',
}
const SPLIT = { min: 0.15, max: 0.85 }

function loadMode(): Mode {
  const h = location.hash.slice(1)
  return (MODES as readonly string[]).includes(h) ? (h as Mode) : 'traffic'
}

function loadSplit(): number {
  try {
    const v = Number(localStorage.getItem('ps.split'))
    if (v >= SPLIT.min && v <= SPLIT.max) return v
  } catch {
    /* storage unavailable */
  }
  return 0.5
}

export default function App() {
  const [status, setStatus] = useState<Status | null>(null)
  const [stats, setStats] = useState<{
    recorder?: RecorderStats
    liveCount?: number
    liveSize?: number
    ignored?: number
    outOfScope?: number
  }>({})
  const [scope, setScope] = useState<Scope | null>(null)
  const [mode, setMode] = useState<Mode>(loadMode)
  // replaceState: switching views shouldn't fill the back-button history.
  useEffect(() => history.replaceState(null, '', `#${mode}`), [mode])
  const [decoderSeed, setDecoderSeed] = useState<{ input: string; steps: DecoderStep[]; n: number }>()
  const [icpt, setIcpt] = useState<InterceptState | null>(null)
  const [menu, setMenu] = useState<{
    x: number
    y: number
    target: ScopeTarget & { id?: number }
    /** Set for the traffic list's row menu: the entries highlight actions apply to. */
    marks?: { ids: number[]; current?: string; note: string }
  } | null>(null)
  const [theme, setThemeState] = useState<Theme>(loadTheme)
  const [toolMenu, setToolMenu] = useState<{ x: number; y: number; kind: 'capture' | 'settings'; anchor: HTMLElement } | null>(null)
  const [noteEdit, setNoteEdit] = useState<{ ids: number[]; initial: string } | null>(null)
  const [toast, setToast] = useState<{ n: number; message: string; undo?: Scope } | null>(null)
  const showToast = useCallback((message: string, undo?: Scope) => setToast({ n: Date.now(), message, undo }), [])
  // Closed repeater tabs that can still be reopened, newest last.
  const [closedTabs, setClosedTabs] = useState<{ tab: Tab; index: number }[]>([])
  const lastClosed = closedTabs.at(-1)
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [liveId, setLiveId] = useState<string>('')
  const [sessions, setSessions] = useState<SessionInfo[]>([])
  const [view, setView] = useState<string>(LIVE)
  const [filter, setFilter] = useState<Filter>(emptyFilter)
  const debFilter = useDebounced(filter, 250)
  const badRegex = filter.regex && !!filter.q && !searchRegExp(filter)
  const searchHL = useMemo(() => searchRegExp(debFilter, 'gi'), [debFilter])
  const [items, setItems] = useState<Summary[]>([])
  const [loaded, setLoaded] = useState<{ key: string; error: string }>({ key: '', error: '' })
  const [error, setError] = useState('')
  const [selected, setSelected] = useState<number | null>(null)
  // Multi-selection for highlighting; always contains `selected` when set.
  const [selectedIds, setSelectedIds] = useState<ReadonlySet<number>>(() => new Set())
  const anchorRef = useRef<number | null>(null)
  const selectOnly = useCallback((id: number | null) => {
    setSelected(id)
    setSelectedIds(id === null ? new Set() : new Set([id]))
    anchorRef.current = id
  }, [])
  const [framesVersion, setFramesVersion] = useState(0)
  const [paused, setPaused] = useState(false)
  const [missed, setMissed] = useState(0)
  const [autoScroll, setAutoScroll] = useState(true)
  const [connected, setConnected] = useState(false)
  const [serverDown, setServerDown] = useState(false)
  const [panel, setPanel] = useState<'' | 'modules' | 'setup' | 'capture' | 'scope' | 'sessions'>('')
  const [ignoreSeed, setIgnoreSeed] = useState<string | undefined>()
  const openCaptureRules = useCallback((seed?: string) => {
    setIgnoreSeed(seed)
    setPanel('capture')
  }, [])
  const [modulesVersion, setModulesVersion] = useState(0)
  const [aiVersion, setAIVersion] = useState(0)
  const [scratchVersion, setScratchVersion] = useState(0)
  const [aiAttached, setAIAttached] = useState<AIAttachment | null>(null)
  const askAI = useCallback((a: AIAttachment) => {
    setAIAttached(a)
    setMode('ai')
  }, [])
  const [split, setSplit] = useState(loadSplit)
  const savedSplit = useDebounced(split, 200)
  useEffect(() => {
    try {
      localStorage.setItem('ps.split', String(savedSplit))
    } catch {
      /* storage unavailable */
    }
  }, [savedSplit])
  const [reloadKey, setReloadKey] = useState(0)
  const [sort, setSort] = useState<Sort | null>(loadSort)
  const sorted = useMemo(() => sortItems(items, sort), [items, sort])
  const onSort = useCallback((key: SortKey) => {
    setSort((cur) => {
      const next = nextSort(cur, key)
      saveSort(next)
      return next
    })
  }, [])

  const indexRef = useRef(new Map<number, number>())
  const pendingRef = useRef<Summary[]>([])
  const rafRef = useRef(0)
  const stateRef = useRef({ view, filter: debFilter, paused, selected, liveId, selectedIds, items, sorted })
  useEffect(() => {
    stateRef.current = { view, filter: debFilter, paused, selected, liveId, selectedIds, items, sorted }
  }, [view, debFilter, paused, selected, liveId, selectedIds, items, sorted])
  const fileInput = useRef<HTMLInputElement>(null)
  const mainRef = useRef<HTMLDivElement>(null)

  const refreshSessions = useCallback(() => {
    api.sessions().then(setSessions).catch(() => {})
  }, [])

  useEffect(() => {
    api.status().then((s) => {
      setStatus(s)
      if (s.live) setLiveId(s.live)
    }).catch((e) => setError(String(e.message ?? e)))
    refreshSessions()
    api.scope().then(setScope).catch(() => {})
    api.intercept().then(setIcpt).catch(() => {})
  }, [refreshSessions])

  const scopeChanged = useCallback((next: Scope) => {
    setScope(next)
    // Re-evaluate the "in scope only" view against the new rules.
    if (stateRef.current.filter.scope) setReloadKey((k) => k + 1)
  }, [])

  const applyScopeAction = useCallback(
    async (a: ScopeAction) => {
      try {
        const prev = await api.scope()
        if (prev[a.list].includes(a.pattern)) {
          showToast(`${a.pattern} is already in the ${a.list} list.`)
          return
        }
        const next = await api.setScope(withPattern(prev, a.list, a.pattern))
        scopeChanged(next)
        const narrowing = a.list === 'include' && prev.include.length === 0
        showToast(
          a.list === 'include'
            ? narrowing
              ? `Scope now only includes ${a.pattern}. Other traffic is no longer recorded.`
              : `Added ${a.pattern} to the scope.`
            : `Excluded ${a.pattern} from the scope.`,
          { include: prev.include, exclude: prev.exclude },
        )
      } catch (e) {
        setError(String((e as Error).message))
      }
    },
    [scopeChanged, showToast],
  )

  const undoScope = async (prev: Scope) => {
    setToast(null)
    try {
      scopeChanged(await api.setScope(prev))
    } catch (e) {
      setError(String((e as Error).message))
    }
  }

  const openScopeMenu = useCallback(
    (target: ScopeTarget & { id?: number }, x: number, y: number) =>
      setMenu({ x, y, target: { kind: target.kind, url: target.url, id: target.id } }),
    [],
  )

  const openRepeat = useCallback(async (id: number) => {
    try {
      const d = await api.detail(stateRef.current.view, id)
      repeaterStore.openFromDetail(d)
      setMode('repeater')
    } catch (e) {
      setError(`Could not open request in the repeater: ${(e as Error).message}`)
    }
  }, [])

  const openExchange = useCallback(
    (id: number) => {
      setMode('traffic')
      setPaused(false)
      setView(LIVE)
      selectOnly(id)
    },
    [selectOnly],
  )

  const onRowSelect = useCallback(
    (id: number, { range, toggle }: SelectMods) => {
      const st = stateRef.current
      const anchor = anchorRef.current
      if (range && anchor !== null) {
        const a = st.sorted.findIndex((s) => s.id === anchor)
        const b = st.sorted.findIndex((s) => s.id === id)
        if (a >= 0 && b >= 0) {
          const ids = st.sorted.slice(Math.min(a, b), Math.max(a, b) + 1).map((s) => s.id)
          setSelectedIds(toggle ? new Set([...st.selectedIds, ...ids]) : new Set(ids))
          setSelected(id) // the anchor stays put so the range can be adjusted
          return
        }
      }
      if (toggle) {
        const next = new Set(st.selectedIds)
        if (st.selected !== null) next.add(st.selected)
        if (next.has(id)) {
          next.delete(id)
          if (st.selected === id) setSelected([...next].pop() ?? null)
        } else {
          next.add(id)
          setSelected(id)
        }
        setSelectedIds(next)
        anchorRef.current = id
        return
      }
      selectOnly(id)
    },
    [selectOnly],
  )

  const selectAll = useCallback(() => {
    const st = stateRef.current
    setSelectedIds(new Set(st.sorted.map((s) => s.id)))
    if (st.selected === null && st.sorted.length) setSelected(st.sorted[0].id)
  }, [])

  /** Replaces summaries already in the list (never adds rows). */
  const mergeItems = useCallback((updated: Summary[]) => {
    if (!updated.length) return
    setItems((prev) => {
      let next: Summary[] | null = null
      for (const s of updated) {
        const i = indexRef.current.get(s.id)
        if (i === undefined || prev[i]?.id !== s.id) continue
        if (!next) next = prev.slice()
        next[i] = s
      }
      return next ?? prev
    })
  }, [])

  const applyMark = useCallback(
    async (ids: number[], patch: MarkPatch): Promise<Summary[]> => {
      if (!ids.length) return []
      try {
        const res = await api.setMarks(stateRef.current.view, ids, patch)
        mergeItems(res.items)
        return res.items
      } catch (e) {
        setError(`Could not update the highlight: ${(e as Error).message}`)
        return []
      }
    },
    [mergeItems],
  )

  const selectionIds = useCallback((): number[] => {
    const st = stateRef.current
    if (st.selectedIds.size) return [...st.selectedIds]
    return st.selected !== null ? [st.selected] : []
  }, [])

  const onHighlightKey = useCallback(
    (color: HighlightColor | '') => void applyMark(selectionIds(), { color }),
    [applyMark, selectionIds],
  )

  const openRowMenu = useCallback((s: Summary, x: number, y: number) => {
    const st = stateRef.current
    // A right-click outside the selection acts on that row only.
    const ids = st.selectedIds.has(s.id) ? [...st.selectedIds] : [s.id]
    const want = new Set(ids)
    const marked = st.items.filter((it) => want.has(it.id))
    const colors = new Set(marked.map((it) => it.highlight ?? ''))
    const notes = new Set(marked.map((it) => it.note ?? ''))
    setMenu({
      x,
      y,
      target: { kind: s.kind, url: s.url, id: s.id },
      marks: {
        ids,
        current: colors.size === 1 ? [...colors][0] || undefined : undefined,
        note: notes.size === 1 ? [...notes][0] : '',
      },
    })
  }, [])

  const menuActions = menu ? scopeActionsFor(menu.target) : []
  const repeatable = !!menu && menu.target.kind === 'http' && menu.target.id !== undefined
  const marks = menu?.marks
  const menuItems: MenuEntry[] = menu
    ? [
        {
          label: 'Repeat…',
          onSelect: () => openRepeat(menu.target.id!),
          disabled: !repeatable || (marks !== undefined && marks.ids.length > 1),
          title: repeatable ? 'Open this request as a script in the repeater' : 'Only HTTP requests can be repeated',
        },
        ...(menu.target.id !== undefined
          ? [
              {
                label: 'Ask AI…',
                onSelect: () => {
                  const ids = (marks?.ids ?? [menu.target.id!]).slice(0, 5)
                  askAI({ label: ids.map((id) => `#${id}`).join(', '), exchanges: ids })
                },
                title: 'Attach to a chat with the assistant (at most 5 requests)',
              },
            ]
          : []),
        ...(marks
          ? [
              {
                type: 'swatches' as const,
                label: marks.ids.length > 1 ? `Highlight ${marks.ids.length} entries` : 'Highlight',
                current: marks.current,
                onPick: (c: HighlightColor | '') => applyMark(marks.ids, { color: c }),
                separatorBefore: true,
              },
              {
                label: marks.note ? 'Edit note…' : 'Add note…',
                onSelect: () => setNoteEdit({ ids: marks.ids, initial: marks.note }),
              },
            ]
          : []),
        ...menuActions.map((a, i) => ({
          label: a.label,
          onSelect: () => applyScopeAction(a),
          danger: a.list === 'exclude',
          separatorBefore: i === 0 || (a.list === 'exclude' && menuActions[i - 1].list === 'include'),
        })),
        { label: 'Edit scope…', onSelect: () => setPanel('scope'), separatorBefore: menuActions.length > 0 },
        {
          label: 'Copy URL',
          onSelect: async () => {
            try {
              await navigator.clipboard.writeText(menu.target.url)
              showToast('URL copied.')
            } catch {
              setError('The browser did not allow copying.')
            }
          },
        },
      ]
    : []

  // Load the list whenever the session or filter changes.
  const queryKey = JSON.stringify([view, debFilter, reloadKey])
  useEffect(() => {
    const ac = new AbortController()
    pendingRef.current = []
    api
      .exchanges(view, debFilter, ac.signal)
      .then((res) => {
        const idx = new Map<number, number>()
        res.items.forEach((s, i) => idx.set(s.id, i))
        indexRef.current = idx
        setItems(res.items)
        // Drop selected rows the new list no longer shows (keep the focused one).
        setSelectedIds((prev) => {
          const keep = [...prev].filter((id) => idx.has(id) || id === stateRef.current.selected)
          return keep.length === prev.size ? prev : new Set(keep)
        })
        setMissed(0)
        setLoaded({ key: queryKey, error: '' })
      })
      .catch((e) => {
        if (ac.signal.aborted) return
        setItems([])
        setLoaded({ key: queryKey, error: String(e.message ?? e) })
      })
    return () => ac.abort()
  }, [view, debFilter, reloadKey, queryKey])
  const loading = loaded.key !== queryKey
  // Includes the debounce wait, so feedback starts on the first keystroke.
  const searching = loading || filter !== debFilter
  const shownError = error || (loaded.key === queryKey ? loaded.error : '')

  const flush = useCallback(() => {
    rafRef.current = 0
    const batch = pendingRef.current
    pendingRef.current = []
    if (!batch.length) return
    const { filter, selected, view, liveId } = stateRef.current
    // Saved captures never grow; only live views take new rows.
    const canAppend = view === LIVE || view === liveId
    let framesChanged = false
    setItems((prev) => {
      let next: Summary[] | null = null
      const idx = indexRef.current
      for (const s of batch) {
        const i = idx.get(s.id)
        if (i !== undefined) {
          if (!next) next = prev.slice()
          next[i] = s
        } else if (canAppend && matches(s, filter)) {
          if (!next) next = prev.slice()
          idx.set(s.id, next.length)
          next.push(s)
        }
        if (s.id === selected && s.kind === 'websocket') framesChanged = true
      }
      return next ?? prev
    })
    if (framesChanged) setFramesVersion((v) => v + 1)
  }, [])

  // Live event stream.
  useEffect(() => {
    const es = new EventSource('/api/events')
    let down = false
    let probe: ReturnType<typeof setTimeout> | undefined
    es.onopen = () => {
      clearTimeout(probe)
      setConnected(true)
      if (!down) return
      // Back after an outage: everything loaded before may be stale (the server may have restarted).
      down = false
      setServerDown(false)
      api.status().then(setStatus).catch(() => {})
      refreshSessions()
      api.scope().then(setScope).catch(() => {})
      api.intercept().then(setIcpt).catch(() => {})
      setReloadKey((k) => k + 1)
    }
    es.onerror = () => {
      setConnected(false)
      if (down || probe) return
      // A blip (or the stream being recycled) shouldn't raise the dialog: wait, then ask the server directly.
      probe = setTimeout(() => {
        probe = undefined
        fetch('/api/status', { cache: 'no-store' })
          .then((r) => r.ok || Promise.reject())
          .catch(() => {
            if (es.readyState === EventSource.OPEN) return
            down = true
            setServerDown(true)
          })
      }, 1500)
    }
    es.addEventListener('hello', (e) => {
      const d = JSON.parse((e as MessageEvent).data)
      setLiveId(d.live)
    })
    es.addEventListener('stats', (e) => {
      const d = JSON.parse((e as MessageEvent).data)
      setStats(d)
      if (d.live) setLiveId(d.live)
    })
    es.addEventListener('exchanges', (e) => {
      const d = JSON.parse((e as MessageEvent).data) as { session: string; items: Summary[] }
      const st = stateRef.current
      // Highlight changes are broadcast for saved captures too.
      if (st.view === LIVE ? st.liveId !== '' && d.session !== st.liveId : st.view !== d.session) return
      if (st.paused) {
        setMissed((m) => m + d.items.length)
        return
      }
      pendingRef.current.push(...d.items)
      if (!rafRef.current) rafRef.current = requestAnimationFrame(flush)
    })
    es.addEventListener('session', (e) => {
      const d = JSON.parse((e as MessageEvent).data)
      setLiveId(d.live)
      refreshSessions()
      if (stateRef.current.view === LIVE) {
        selectOnly(null)
        setReloadKey((k) => k + 1)
      }
    })
    es.addEventListener('modules', () => setModulesVersion((v) => v + 1))
    es.addEventListener('ai', () => setAIVersion((v) => v + 1))
    es.addEventListener('scratchpad', () => setScratchVersion((v) => v + 1))
    es.addEventListener('ai-notice', (e) => {
      if (document.hasFocus() || !('Notification' in window) || Notification.permission !== 'granted') return
      const { title, text } = JSON.parse((e as MessageEvent).data) as { title: string; text: string }
      // The tag keeps several open tabs from showing it more than once.
      const n = new Notification(title, { body: text, tag: 'proxyscope-ai' })
      n.onclick = () => {
        window.focus()
        setMode('ai')
        n.close()
      }
    })
    es.addEventListener('ai-script', (e) => {
      const { id } = JSON.parse((e as MessageEvent).data) as { id: string }
      void import('./repeater/aiRun').then((m) => m.runAIScript(id)).catch((err: Error) => setError(err.message))
    })
    es.addEventListener('scope', (e) => scopeChanged(JSON.parse((e as MessageEvent).data)))
    es.addEventListener('intercept', (e) => setIcpt(JSON.parse((e as MessageEvent).data)))
    return () => {
      es.close()
      clearTimeout(probe)
      if (rafRef.current) cancelAnimationFrame(rafRef.current)
    }
  }, [flush, refreshSessions, scopeChanged, selectOnly])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const typing = document.activeElement?.matches('input:not([type="checkbox"]), textarea, select, [contenteditable="true"]')
      if (e.defaultPrevented || typing || mode !== 'traffic' || document.querySelector('.modal')) return
      if (e.key === 'Escape') selectOnly(null) // menus and dialogs prevent the default when they take it
      if (e.key === '/') {
        e.preventDefault()
        document.getElementById('filter-q')?.focus()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [mode, selectOnly])

  const selectSession = (id: string) => {
    selectOnly(null)
    setAIAttached(null) // exchange numbers belong to a session
    setPaused(false)
    setAutoScroll(id === LIVE)
    setView(id)
  }

  const togglePause = () => {
    if (paused) {
      setPaused(false)
      setReloadKey((k) => k + 1)
    } else setPaused(true)
  }

  const newCapture = async () => {
    try {
      await api.rotate()
      refreshSessions()
    } catch (e) {
      setError(String((e as Error).message))
    }
  }

  const resumeSession = async (id: string) => {
    try {
      await api.resumeSession(id)
      refreshSessions()
      selectSession(LIVE)
      setPanel('')
      showToast(`Recording continues in ${sessions.find((s) => s.id === id)?.name || id}.`)
    } catch (e) {
      setPanel('')
      setError(`Could not resume the session: ${(e as Error).message}`)
    }
  }

  const pickHAR = useCallback(() => fileInput.current?.click(), [])

  const importHAR = async (file: File) => {
    try {
      const res = await api.importHAR(file)
      refreshSessions()
      selectSession(res.session)
    } catch (e) {
      setError(String((e as Error).message))
    }
  }

  const deleteSession = async () => {
    setConfirmDelete(false)
    if (view === LIVE || view === liveId) return
    try {
      await api.deleteSession(view)
      selectSession(LIVE)
      refreshSessions()
    } catch (e) {
      setError(String((e as Error).message))
    }
  }

  const isLive = view === LIVE || view === liveId

  /** Shows an exchange in the Traffic tab; sid is its session when that may not be the current one. */
  const showExchange = (id: number, sid?: string) => {
    if (sid && sid !== (isLive ? liveId : view)) selectSession(sid === liveId ? LIVE : sid)
    setMode('traffic')
    selectOnly(id)
  }

  const sessionLabel = useMemo(() => {
    const others = sessions.filter((s) => s.id !== liveId)
    return others
  }, [sessions, liveId])
  const activeFilters = Object.entries(filter).filter(([k, v]) => k !== 'body' && v).length

  const fileActions = mode === 'traffic' || mode === 'analytics'
  const captureItems: MenuEntry[] = [
    ...(!fileActions ? [] : [isLive
      ? { label: 'New capture', onSelect: newCapture, title: 'Close the current capture file and start a new one' }
      : { label: 'Resume this session', onSelect: () => resumeSession(view), title: 'Record new traffic into this capture file' }]),
    ...(fileActions && !isLive ? [{ label: 'Delete this capture…', onSelect: () => setConfirmDelete(true), danger: true }] : []),
    {
      label: 'Sessions…',
      onSelect: () => {
        refreshSessions()
        setPanel('sessions')
      },
      title: 'Name, resume and delete captures',
    },
    ...(mode === 'traffic'
      ? [
          { label: 'Import HAR…', onSelect: pickHAR, separatorBefore: true },
          {
            label: 'Export HAR',
            title: 'Export the exchanges shown, with the current filters',
            onSelect: () => {
              const a = document.createElement('a')
              a.href = api.harURL(view, debFilter)
              a.download = ''
              a.click()
            },
          },
        ]
      : []),
    {
      label: 'Capture rules…',
      onSelect: () => openCaptureRules(),
      title: 'Choose MIME types that are not captured',
      separatorBefore: true,
    },
  ]
  const settingsItems: MenuEntry[] = [
    {
      label: `Scope${scope && scopeActive(scope) ? ` (${scope.include.length + scope.exclude.length} rules)` : ''}…`,
      onSelect: () => setPanel('scope'),
      title: 'Choose which URLs are recorded',
    },
    { label: 'Modules…', onSelect: () => setPanel('modules'), separatorBefore: true },
    { label: 'Setup…', onSelect: () => setPanel('setup') },
    {
      type: 'choice' as const,
      label: 'Theme',
      value: theme,
      separatorBefore: true,
      options: [
        { value: 'system', label: '◐ Auto', title: 'Follow the system setting' },
        { value: 'light', label: '☀ Light' },
        { value: 'dark', label: '☾ Dark' },
      ],
      onPick: (v: string) => {
        setTheme(v as Theme)
        setThemeState(v as Theme)
      },
    },
  ]
  const toolMenuButton = (kind: 'capture' | 'settings') => ({
    'aria-haspopup': 'menu' as const,
    'aria-expanded': toolMenu?.kind === kind,
    // Keeps the menu's outside-click handler from closing it, so the click below can toggle it.
    onMouseDown: (e: React.MouseEvent) => {
      if (toolMenu?.kind === kind) e.stopPropagation()
    },
    onClick: (e: React.MouseEvent<HTMLButtonElement>) => {
      const anchor = e.currentTarget
      const r = anchor.getBoundingClientRect()
      setToolMenu((cur) => (cur?.kind === kind ? null : { x: r.left, y: r.bottom + 2, kind, anchor }))
    },
  })

  return (
    <div className="app" inert={serverDown}>
      <header className="toolbar">
        <div className="brand">
          <img src="/favicon.svg" alt="" width={20} height={20} />
          <span>ProxyScope</span>
        </div>
        <div className="seg mode-switch" role="tablist" aria-label="View" onKeyDown={tabKeys}>
          {MODES.map((m) => {
            const intercepting = m === 'intercept' && icpt?.settings.enabled
            return (
              <button
                key={m}
                role="tab"
                aria-selected={mode === m}
                className={`${mode === m ? 'on' : ''}${intercepting ? ' icpt-live' : ''}`}
                onClick={() => setMode(m)}
                title={m !== 'intercept' ? undefined : intercepting ? `Interception is ON (${icpt.items.length} held)` : 'Interception is off'}
              >
                {MODE_LABELS[m]}
                {m === 'intercept' && !!icpt?.items.length && <span className="badge">{icpt.items.length}</span>}
              </button>
            )
          })}
        </div>
        {(mode === 'traffic' || mode === 'analytics' || mode === 'security' || mode === 'artifacts' || mode === 'ai') && (
        <>
        <select
          className="session-select"
          value={view === liveId ? LIVE : view}
          onChange={(e) => selectSession(e.target.value)}
          onFocus={refreshSessions}
          aria-label="Capture session"
        >
          <option value={LIVE}>● Live capture {liveId ? `(${sessions.find((s) => s.id === liveId)?.name || liveId})` : ''}</option>
          {sessionLabel.map((s) => (
            <option key={s.id} value={s.id}>
              {s.name || s.id} · {formatBytes(s.size)}
            </option>
          ))}
        </select>
        {(mode === 'traffic' || mode === 'analytics') && isLive && (
          <>
            <button className={`btn${paused ? ' warn' : ''}`} onClick={togglePause} title="Pause live updates">
              {paused ? `▶ Resume${missed ? ` (${missed} new)` : ''}` : '❚❚ Pause'}
            </button>
            <label
              className="check"
              title={sort ? 'Auto-scroll is off while the list is sorted by a column' : 'Keep the newest exchange in view'}
            >
              <input
                type="checkbox"
                checked={autoScroll && !sort}
                disabled={!!sort}
                onChange={(e) => setAutoScroll(e.target.checked)}
              />
              Auto-scroll
            </label>
          </>
        )}
        </>
        )}
        <button className="btn" {...toolMenuButton('capture')}>
          Capture ▾
        </button>
        <input
          ref={fileInput}
          type="file"
          accept=".har,application/json"
          hidden
          onChange={(e) => {
            const f = e.target.files?.[0]
            if (f) importHAR(f)
            e.target.value = ''
          }}
        />
        <span className="spacer" />
        <button
          className={`btn${scopeActive(scope) ? ' active-scope' : ''}`}
          {...toolMenuButton('settings')}
          title={scopeActive(scope) ? 'A scope is active: only matching URLs are recorded' : undefined}
        >
          ⚙ Settings{scopeActive(scope) ? ' •' : ''} ▾
        </button>
      </header>

      {mode === 'traffic' && (
      <div className="filterbar">
        <span className="filter-q-wrap">
          <input
            id="filter-q"
            type="search"
            aria-label="Filter by URL or tag"
            className="filter-q"
            placeholder={filter.regex ? 'Regex on URL or tag, e.g. /users/\\d+  ( / )' : 'Filter by URL or tag  ( / )'}
            value={filter.q}
            onChange={(e) => setFilter({ ...filter, q: e.target.value })}
            aria-invalid={badRegex}
            title={badRegex ? 'Not a valid regular expression' : undefined}
            aria-busy={searching}
          />
          {searching && <span className="spinner" aria-hidden="true" />}
        </span>
        <button
          className={`btn small regex-toggle${filter.regex ? ' on' : ''}`}
          aria-pressed={filter.regex}
          onClick={() => setFilter({ ...filter, regex: !filter.regex })}
          title="Use a regular expression (case-insensitive, RE2 syntax: no lookarounds or backreferences)"
        >
          .*
        </button>
        <label className="check" title="Also search headers and decoded bodies (server-side)">
          <input type="checkbox" checked={filter.body} onChange={(e) => setFilter({ ...filter, body: e.target.checked })} />
          Search bodies
        </label>
        <label
          className="check"
          title={
            scopeActive(scope)
              ? 'Show only exchanges that match the current scope (useful for saved and imported captures)'
              : 'Define a scope first'
          }
        >
          <input
            type="checkbox"
            checked={filter.scope && scopeActive(scope)}
            disabled={!scopeActive(scope)}
            onChange={(e) => setFilter({ ...filter, scope: e.target.checked })}
          />
          In scope only
        </label>
        <input
          className="filter-host"
          type="search"
          aria-label="Host"
          placeholder="Host"
          value={filter.host}
          onChange={(e) => setFilter({ ...filter, host: e.target.value })}
        />
        <select value={filter.method} onChange={(e) => setFilter({ ...filter, method: e.target.value })} aria-label="Method">
          <option value="">Any method</option>
          {['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'CONNECT'].map((m) => (
            <option key={m}>{m}</option>
          ))}
        </select>
        <select value={filter.status} onChange={(e) => setFilter({ ...filter, status: e.target.value })} aria-label="Status">
          <option value="">Any status</option>
          <option value="2xx">2xx</option>
          <option value="3xx">3xx</option>
          <option value="4xx">4xx</option>
          <option value="5xx">5xx</option>
          <option value="error">Errors</option>
        </select>
        <select value={filter.type} onChange={(e) => setFilter({ ...filter, type: e.target.value })} aria-label="Type">
          <option value="">Any type</option>
          <option value="json">JSON</option>
          <option value="html">HTML</option>
          <option value="javascript">JavaScript</option>
          <option value="css">CSS</option>
          <option value="image">Images</option>
          <option value="xml">XML</option>
          <option value="websocket">WebSocket</option>
          <option value="tunnel">Tunnels</option>
        </select>
        <HighlightFilter value={filter.highlight} onChange={(highlight) => setFilter({ ...filter, highlight })} />
        {activeFilters > 0 && (
          <button className="btn small" onClick={() => setFilter(emptyFilter)}>Clear filters</button>
        )}
        <span className="spacer" />
        {selectedIds.size > 1 && (
          <span className="muted small" title="Ctrl/Cmd+click or Shift+click to change the selection. Keys 1–6 highlight, 0 clears.">
            {selectedIds.size.toLocaleString()} selected
          </span>
        )}
        <span className="muted small" role="status">{searching ? (filter.q ? 'Searching…' : 'Loading…') : `${items.length.toLocaleString()} shown`}</span>
      </div>
      )}

      {shownError && (
        <div className="notice err banner" role="alert">
          {shownError}
          {error ? (
            <button className="btn small" onClick={() => setError('')}>Dismiss</button>
          ) : (
            <button className="btn small" onClick={() => setReloadKey((k) => k + 1)}>Retry</button>
          )}
        </div>
      )}

      {mode === 'repeater' ? (
        <Suspense fallback={<div className="main muted pad">Loading…</div>}>
          <RepeaterView onOpenExchange={openExchange} onTabClosed={(tab, index) => setClosedTabs((c) => [...c, { tab, index }])} />
        </Suspense>
      ) : mode === 'analytics' ? (
        <Suspense fallback={<div className="main muted pad">Loading…</div>}>
          <AnalyticsView
            key={view}
            session={view}
            live={isLive}
            filter={debFilter}
            onShow={(patch) => {
              setFilter((f) => ({ ...f, ...patch }))
              setMode('traffic')
            }}
            onClearFilter={() => setFilter(emptyFilter)}
            onOpenExchange={showExchange}
          />
        </Suspense>
      ) : mode === 'security' ? (
        <Suspense fallback={<div className="main muted pad">Loading…</div>}>
          <SecurityView
            key={view}
            session={view}
            onOpenExchange={showExchange}
            onAskAI={askAI}
          />
        </Suspense>
      ) : mode === 'artifacts' ? (
        <Suspense fallback={<div className="main muted pad">Loading…</div>}>
          <ArtifactsView key={view} session={view} live={isLive} onOpenExchange={showExchange} />
        </Suspense>
      ) : mode === 'ai' ? (
        <Suspense fallback={<div className="main muted pad">Loading…</div>}>
          <AIView session={view} version={aiVersion} attached={aiAttached} onDetach={() => setAIAttached(null)} onOpenExchange={showExchange} />
        </Suspense>
      ) : mode === 'scratchpad' ? (
        <Suspense fallback={<div className="main muted pad">Loading…</div>}>
          <ScratchView version={scratchVersion} />
        </Suspense>
      ) : mode === 'decoder' ? (
        <Suspense fallback={<div className="main muted pad">Loading…</div>}>
          <DecoderView seed={decoderSeed} />
        </Suspense>
      ) : mode === 'intercept' ? (
        <Suspense fallback={<div className="main muted pad">Loading…</div>}>
          <InterceptView state={icpt} scope={scope} onError={setError} />
        </Suspense>
      ) : (
      <main className="main traffic" ref={mainRef}>
        <div className={`pane-list${searching ? ' searching' : ''}`} aria-busy={searching} style={{ width: selected !== null ? `${split * 100}%` : '100%' }}>
          <ExchangeList
            items={sorted}
            selectedId={selected}
            selectedIds={selectedIds}
            onSelect={onRowSelect}
            onSelectAll={selectAll}
            onHighlightKey={onHighlightKey}
            autoScroll={isLive && autoScroll && !paused && !sort}
            onUserScrollUp={() => setAutoScroll(false)}
            sort={sort}
            onSort={onSort}
            onRowContextMenu={openRowMenu}
            empty={
              loading ? (
                'Loading…'
              ) : loaded.error ? (
                'The exchanges could not be loaded.'
              ) : activeFilters > 0 ? (
                <>
                  <p>No exchanges match the filters.</p>
                  <button className="btn" onClick={() => setFilter(emptyFilter)}>Clear filters</button>
                </>
              ) : isLive ? (
                <>
                  <p>No exchanges yet. Send traffic through the proxy to see it here.</p>
                  <button className="btn" onClick={() => setPanel('setup')}>How to set up a client</button>
                </>
              ) : (
                'This capture is empty.'
              )
            }
          />
        </div>
        {selected !== null && (
          <>
            <SplitHandle orientation="vertical" label="Resize list and details" container={mainRef} value={split} range={SPLIT} initial={0.5} onChange={setSplit} />
            <div className="pane-detail">
              <DetailPane
                session={view}
                id={selected}
                framesVersion={framesVersion}
                onClose={() => selectOnly(null)}
                onIgnoreMime={openCaptureRules}
                onScopeMenu={openScopeMenu}
                onRepeat={openRepeat}
                search={searchHL}
              />
            </div>
          </>
        )}
      </main>
      )}

      <footer className="statusbar">
        <span className={`dot ${connected ? 'ok' : 'bad'}`} />
        <span>{connected ? 'Connected' : 'Disconnected'}</span>
        <span>Proxy {status?.proxy ?? '…'}</span>
        <span>TLS interception {status?.mitm ? 'on' : 'off'}</span>
        {stats.liveCount !== undefined && <span>Live: {stats.liveCount.toLocaleString()} exchanges · {formatBytes(stats.liveSize ?? 0)}</span>}
        {stats.recorder && stats.recorder.dropped > 0 && (
          <span className="warn-text">{stats.recorder.dropped.toLocaleString()} dropped</span>
        )}
        {!!stats.ignored && (
          <button className="link-btn" onClick={() => openCaptureRules()} title="Exchanges not tracked because of capture rules">
            {stats.ignored.toLocaleString()} ignored by capture rules
          </button>
        )}
        {icpt?.settings.enabled && (
          <button className="link-btn icpt-status" onClick={() => setMode('intercept')} title="Open the Intercept view">
            ● Intercept ON{icpt.items.length ? ` · ${icpt.items.length} held` : ''}
          </button>
        )}
        {!!stats.outOfScope && (
          <button
            className="link-btn"
            onClick={() => setPanel('scope')}
            title="Requests and connections not recorded because they are out of scope"
          >
            {stats.outOfScope.toLocaleString()} out of scope
          </button>
        )}
        <span className="spacer" />
        <span className="muted">v{status?.version}</span>
      </footer>

      {panel === 'scope' && <ScopePanel onClose={() => setPanel('')} onSaved={scopeChanged} />}
      {menu && <ContextMenu x={menu.x} y={menu.y} items={menuItems} onClose={() => setMenu(null)} />}
      {toolMenu && (
        <ContextMenu
          x={toolMenu.x}
          y={toolMenu.y}
          items={toolMenu.kind === 'capture' ? captureItems : settingsItems}
          onClose={() => {
            setToolMenu(null)
            toolMenu.anchor.focus()
          }}
        />
      )}
      {noteEdit && (
        <NoteDialog
          count={noteEdit.ids.length}
          initial={noteEdit.initial}
          onClose={() => setNoteEdit(null)}
          onSave={(note) => {
            setNoteEdit(null)
            applyMark(noteEdit.ids, { note })
          }}
        />
      )}
      {serverDown && <ServerDownDialog />}
      <div className="toasts">
        {lastClosed && (
          <Toast
            key={`${lastClosed.tab.id} ${closedTabs.length}`}
            message={`Closed "${lastClosed.tab.name}"${closedTabs.length > 1 ? ` and ${closedTabs.length - 1} more` : ''}.`}
            onUndo={() => {
              repeaterStore.reopen(lastClosed.tab, lastClosed.index)
              setClosedTabs((c) => c.slice(0, -1))
            }}
            onClose={() => setClosedTabs([])}
          />
        )}
        {toast && <Toast key={toast.n} message={toast.message} onUndo={toast.undo && (() => undoScope(toast.undo!))} onClose={() => setToast(null)} />}
      </div>
      {confirmDelete && (
        <ConfirmDialog title="Delete this capture?" confirmLabel="Delete" danger onCancel={() => setConfirmDelete(false)} onConfirm={deleteSession}>
          <p>
            <strong className="wrap-any">{sessions.find((s) => s.id === view)?.name || view}</strong> is deleted with its notes, artifacts and findings. AI chats and the audit log can still
            hold parts of it. This cannot be undone.
          </p>
        </ConfirmDialog>
      )}
      <SelectionDecoder
        onOpenDecoder={(input, steps) => {
          setDecoderSeed({ input, steps, n: Date.now() })
          setMode('decoder')
        }}
      />
      {panel === 'sessions' && (
        <SessionsDialog
          sessions={sessions}
          onOpen={(id) => {
            selectSession(id)
            setPanel('')
          }}
          onResume={resumeSession}
          onChanged={(deleted) => {
            refreshSessions()
            if (deleted.includes(view)) selectSession(LIVE)
          }}
          onClose={() => setPanel('')}
        />
      )}
      {panel === 'capture' && <CaptureRulesPanel onClose={() => setPanel('')} seed={ignoreSeed} />}
      {panel === 'modules' && <ModulesPanel onClose={() => setPanel('')} version={modulesVersion} />}
      {panel === 'setup' && <SetupPanel onClose={() => setPanel('')} status={status} />}
    </div>
  )
}
