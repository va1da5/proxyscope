import { Suspense, lazy, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react'
import { api } from '../api'
import type { BodyView } from '../api'
import { BodyViewer } from '../components/BodyViewer'
import { formatBytes, formatDuration, csvCell, download } from '../format'
import { describeRule, opLabels, opsFor, targetLabels } from './assertions'
import { countItems } from './data'
import { lastSentRequest, repeaterStore } from './store'
import { RawView } from './RawView'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { SaveScriptDialog } from './SaveScriptDialog'
import { bodyView } from './views'
import { SplitHandle } from '../components/SplitHandle'
import { tabKeys } from '../components/tabKeys'
import { useDismiss } from '../components/useDismiss'
import { DATA_FRAC, EDITOR_FRAC, SCRIPT_FRAC, DEFAULT_LAYOUT, useRepeaterLayout } from './layout'
import type { RunState, ScriptDoc, Tab } from './store'
import type { AssertionRule, AssertTarget, DataSource, ResultRow, SentExchange } from './types'

const Editor = lazy(() => import('./Editor'))

interface Props {
  onOpenExchange: (id: number) => void
  /** Offers to reopen the tab, also after leaving this view. */
  onTabClosed: (tab: Tab, index: number) => void
}

export default function RepeaterView({ onOpenExchange, onTabClosed }: Props) {
  const state = useSyncExternalStore(repeaterStore.subscribe, repeaterStore.getState)
  const active = state.tabs.find((t) => t.id === state.activeId) ?? null

  return (
    <div className="repeater">
      <div className="rep-tabs" role="tablist" aria-label="Repeater tabs" onKeyDown={tabKeys}>
        {state.tabs.map((t, index) => (
          <div key={t.id} className={`rep-tab${t.id === state.activeId ? ' on' : ''}`} role="presentation">
            <button className="rep-tab-name" role="tab" aria-selected={t.id === state.activeId} onClick={() => repeaterStore.activate(t.id)} title={t.name}>
              {t.run && (t.run.status === 'running' || t.run.status === 'paused') && <span className="dot ok" />}
              {t.name}
            </button>
            <button
              className="rep-tab-close"
              aria-label={`Close ${t.name}`}
              onClick={() => {
                repeaterStore.close(t.id)
                onTabClosed(t, index)
              }}
            >
              ✕
            </button>
          </div>
        ))}
        <button className="btn small" onClick={() => repeaterStore.openBlank()} title="New script">
          + New
        </button>
        <SavedScriptsMenu />
      </div>
      {active ? (
        <TabView key={active.id} tab={active} onOpenExchange={onOpenExchange} />
      ) : (
        <div className="empty">
          <p>No repeater scripts open.</p>
          <p className="muted">
            Right-click a request in the Traffic view and choose <strong>Repeat</strong>, or start a new script.
          </p>
          <button className="btn primary" onClick={() => repeaterStore.openBlank()}>
            New script
          </button>
        </div>
      )}
    </div>
  )
}

// ---------------------------------------------------------------- saved scripts


function SavedScriptsMenu() {
  const [open, setOpen] = useState(false)
  const [list, setList] = useState<{ name: string; modified: number }[] | null>(null)
  const [err, setErr] = useState('')
  const [removing, setRemoving] = useState<string | null>(null)
  const ref = useRef<HTMLDivElement>(null)
  useDismiss(ref, open && removing === null, () => setOpen(false))

  useEffect(() => {
    if (!open) return
    api
      .scripts()
      .then((l) => {
        setList(l)
        setErr('')
      })
      .catch((e) => setErr(String(e.message ?? e)))
  }, [open])

  const openScript = async (name: string) => {
    try {
      repeaterStore.openDoc(name, await api.getScript<ScriptDoc>(name))
      setOpen(false)
    } catch (e) {
      setErr(`Could not open ${name}: ${(e as Error).message}`)
    }
  }
  const remove = async (name: string) => {
    setRemoving(null)
    try {
      await api.deleteScript(name)
      setList((l) => l?.filter((s) => s.name !== name) ?? null)
      setErr('')
    } catch (e) {
      setErr(`Could not delete ${name}: ${(e as Error).message}`)
    }
  }

  return (
    <div className="saved-menu" ref={ref}>
      <button className="btn small" onClick={() => setOpen((o) => !o)} aria-expanded={open}>
        Saved scripts ▾
      </button>
      {open && (
        <div className="ctx-menu saved-list" role="menu">
          {err && <div className="notice err" role="alert">{err}</div>}
          {!list && !err && <div className="muted pad">Loading…</div>}
          {list?.length === 0 && <div className="muted pad">No saved scripts yet.</div>}
          {list?.map((s) => (
            <div key={s.name} className="saved-row">
              <button role="menuitem" onClick={() => openScript(s.name)} title={`Modified ${new Date(s.modified).toLocaleString()}`}>
                {s.name}
              </button>
              <button className="btn icon" aria-label={`Delete ${s.name}`} title="Delete" onClick={() => setRemoving(s.name)}>
                🗑
              </button>
            </div>
          ))}
        </div>
      )}
      {removing !== null && (
        <ConfirmDialog title="Delete this saved script?" confirmLabel="Delete" danger onCancel={() => setRemoving(null)} onConfirm={() => void remove(removing)}>
          <p>
            <strong className="wrap-any">{removing}</strong> is deleted from the ProxyScope host. This cannot be undone. Open tabs stay as they are.
          </p>
        </ConfirmDialog>
      )}
    </div>
  )
}

// ---------------------------------------------------------------- tab

function TabView({ tab, onOpenExchange }: { tab: Tab; onOpenExchange: (id: number) => void }) {
  const run = tab.run
  const running = run?.status === 'running' || run?.status === 'paused'
  const [saveMsg, setSaveMsg] = useState('')
  const [saveDialog, setSaveDialog] = useState<'save' | 'save-as' | null>(null)
  const [confirmConvert, setConfirmConvert] = useState<'toScript' | 'toRaw' | null>(null)
  const lastReq = lastSentRequest(tab)
  const [layout, setLayout] = useRepeaterLayout()
  const splitRef = useRef<HTMLDivElement>(null)
  const mainRef = useRef<HTMLDivElement>(null)
  const leftRef = useRef<HTMLDivElement>(null)
  const sideSummary = useMemo(() => {
    const src = { none: 'no data', json: 'JSON', csv: 'CSV', wordlist: 'wordlist', script: 'data()' }[tab.data.source]
    const n = tab.assertions.filter((a) => a.enabled).length
    return `${src} · ${n} rule${n === 1 ? '' : 's'}`
  }, [tab.data.source, tab.assertions])

  const setScript = useCallback((script: string) => repeaterStore.patch(tab.id, { script }), [tab.id])
  const start = useCallback(() => repeaterStore.start(tab.id), [tab.id])
  const opt = tab.options
  const setOpt = (patch: Partial<typeof opt>) => repeaterStore.patch(tab.id, { options: { ...opt, ...patch } })

  const flash = (msg: string) => {
    setSaveMsg(msg)
    setTimeout(() => setSaveMsg(''), 3000)
  }

  // "Save" writes straight to the linked script; a first save or "Save as…"
  // opens the save dialog.
  const save = async (asNew: boolean) => {
    if (asNew || !tab.savedName) {
      setSaveDialog(asNew ? 'save-as' : 'save')
      return
    }
    try {
      await api.putScript(tab.savedName, repeaterStore.toDoc(tab))
      flash(`Saved "${tab.savedName}"`)
    } catch (e) {
      flash(`Save failed: ${(e as Error).message}`)
    }
  }

  // Ctrl/Cmd+S: save, or open the save dialog for a never-saved script.
  // Re-subscribes every render so `save` sees the current tab; cheap.
  useEffect(() => {
    if (saveDialog) return
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 's') {
        e.preventDefault()
        save(false)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  })

  const doToScript = () => {
    setConfirmConvert(null)
    try {
      repeaterStore.rawToScript(tab.id)
      flash('Script generated from the raw request')
    } catch (e) {
      flash(`Could not convert: ${(e as Error).message}`)
    }
  }
  const doToRaw = () => {
    setConfirmConvert(null)
    try {
      repeaterStore.scriptToRaw(tab.id)
      flash('Raw request taken from the last request the script sent')
    } catch (e) {
      flash(`Could not convert: ${(e as Error).message}`)
    }
  }
  const toScript = () => (repeaterStore.scriptEdited(tab) ? setConfirmConvert('toScript') : doToScript())
  const toRaw = () => (repeaterStore.rawEdited(tab) ? setConfirmConvert('toRaw') : doToRaw())

  const onSaved = (name: string) => {
    setSaveDialog(null)
    repeaterStore.patch(tab.id, { savedName: name, name })
    flash(`Saved as "${name}"`)
  }

  return (
    <div className="rep-body">
      <div className="rep-toolbar">
        <input
          className="rep-name"
          value={tab.name}
          onChange={(e) => repeaterStore.patch(tab.id, { name: e.target.value })}
          aria-label="Tab name"
        />
        <div className="seg mode-switch" role="tablist" aria-label="Repeater mode" onKeyDown={tabKeys}>
          <button
            role="tab"
            aria-selected={tab.mode === 'raw'}
            className={tab.mode === 'raw' ? 'on' : ''}
            onClick={() => repeaterStore.setMode(tab.id, 'raw')}
            title="Edit and send the request as raw HTTP (byte-for-byte)"
          >
            Raw
          </button>
          <button
            role="tab"
            aria-selected={tab.mode === 'script'}
            className={tab.mode === 'script' ? 'on' : ''}
            onClick={() => repeaterStore.setMode(tab.id, 'script')}
            title="Script the request in JavaScript and run it over data"
          >
            Script
          </button>
        </div>
        {tab.mode === 'script' && (
        <>
        {!running ? (
          <button className="btn primary" onClick={start} title="Run (Ctrl/Cmd+Enter in the editor)">
            ▶ Run
          </button>
        ) : (
          <>
            {run?.status === 'paused' ? (
              <button className="btn primary" onClick={() => repeaterStore.resume(tab.id)}>
                ▶ Resume
              </button>
            ) : (
              <button className="btn" onClick={() => repeaterStore.pause(tab.id)}>
                ❚❚ Pause
              </button>
            )}
            <button className="btn danger" onClick={() => repeaterStore.stop(tab.id)}>
              ■ Stop
            </button>
          </>
        )}
        <label className="num-opt" title="Items processed in parallel">
          Concurrency
          <input
            type="number"
            min={1}
            max={500}
            value={opt.concurrency}
            disabled={running}
            onChange={(e) => setOpt({ concurrency: Math.max(1, Math.min(500, Number(e.target.value) || 1)) })}
          />
        </label>
        <label className="num-opt" title="Delay between items, per concurrent slot">
          Delay ms
          <input
            type="number"
            min={0}
            value={opt.delayMs}
            disabled={running}
            onChange={(e) => setOpt({ delayMs: Math.max(0, Number(e.target.value) || 0) })}
          />
        </label>
        <label className="num-opt" title="Per-request timeout">
          Timeout ms
          <input
            type="number"
            min={100}
            value={opt.timeoutMs}
            disabled={running}
            onChange={(e) => setOpt({ timeoutMs: Math.max(100, Number(e.target.value) || 30000) })}
          />
        </label>
        <label className="check">
          <input type="checkbox" checked={opt.followRedirects} disabled={running} onChange={(e) => setOpt({ followRedirects: e.target.checked })} />
          Follow redirects
        </label>
        <label className="check" title="Record sent requests in the live capture (tagged repeater, run:<id>)">
          <input type="checkbox" checked={opt.record} disabled={running} onChange={(e) => setOpt({ record: e.target.checked })} />
          Record in capture
        </label>
        </>
        )}
        <span className="spacer" />
        {tab.mode === 'raw' ? (
          <button className="btn" onClick={toScript} title="Generate a script from the current raw request">
            Convert to script →
          </button>
        ) : (
          <button
            className="btn"
            onClick={toRaw}
            disabled={!lastReq}
            title={lastReq ? `Use the last request the script sent (${lastReq.method} ${lastReq.url}) as the raw request` : 'Run the script first: the last request it sends becomes the raw request'}
          >
            ← Use last request as raw
          </button>
        )}
        {tab.mode === 'script' && (
        <div className="seg layout-toggles" role="group" aria-label="Panels">
          <button
            className={layout.responseOpen ? 'on' : ''}
            aria-pressed={layout.responseOpen}
            onClick={() => setLayout({ responseOpen: !layout.responseOpen })}
            title={layout.responseOpen ? 'Hide the response pane' : 'Show the response pane next to the script'}
          >
            Response
          </button>
        </div>
        )}
        <span className="muted small" role="status">{saveMsg}</span>
        <button className="btn" onClick={() => save(false)} title={tab.savedName ? `Save to "${tab.savedName}"` : 'Save script'}>
          Save
        </button>
        <button className="btn" onClick={() => save(true)}>
          Save as…
        </button>
        <button className="btn" onClick={() => repeaterStore.duplicate(tab.id)} title="Open a copy of this tab to experiment on; the original stays as it is">
          Duplicate
        </button>
      </div>

      {tab.mode === 'raw' ? (
        <RawView tab={tab} onOpenExchange={onOpenExchange} />
      ) : (
      <div className="rep-split" ref={splitRef}>
        <div
          className="rep-main"
          ref={mainRef}
          style={layout.resultsOpen ? { flex: `0 0 ${layout.editorFrac * 100}%` } : { flex: '1 1 auto' }}
        >
          <div
            className="rep-left"
            ref={leftRef}
            style={layout.responseOpen ? { flex: `0 0 ${layout.scriptFrac * 100}%` } : { flex: '1 1 auto' }}
          >
            <div className="rep-editor" style={layout.sideOpen ? { flex: `0 0 ${layout.dataFrac * 100}%` } : undefined}>
              <Suspense fallback={<div className="muted pad">Loading editor…</div>}>
                <Editor value={tab.script} onChange={setScript} onRun={start} />
              </Suspense>
            </div>
            {layout.sideOpen && (
              <SplitHandle
                orientation="horizontal"
                label="Resize script editor and Data & Assertions panel"
                container={leftRef}
                value={layout.dataFrac}
                range={DATA_FRAC}
                initial={DEFAULT_LAYOUT.dataFrac}
                onChange={(dataFrac) => setLayout({ dataFrac })}
              />
            )}
            <div className={`rep-side-wrap${layout.sideOpen ? '' : ' collapsed'}`}>
              <div className="rep-summary" onDoubleClick={(e) => e.target === e.currentTarget && setLayout({ sideOpen: !layout.sideOpen })}>
                <strong>Data & assertions</strong>
                <span className="muted">{sideSummary}</span>
                <span className="spacer" />
                <button
                  className="btn small"
                  onClick={() => setLayout({ sideOpen: !layout.sideOpen })}
                  aria-expanded={layout.sideOpen}
                  title={layout.sideOpen ? 'Collapse the Data & Assertions panel' : 'Expand the Data & Assertions panel'}
                >
                  {layout.sideOpen ? '▾ Hide' : '▴ Show data & assertions'}
                </button>
              </div>
              {layout.sideOpen && (
                <div className="rep-side">
                  <DataPanel tab={tab} disabled={running} />
                  <AssertionsPanel tab={tab} disabled={running} />
                </div>
              )}
            </div>
          </div>
          {layout.responseOpen && (
            <>
              <SplitHandle
                orientation="vertical"
                label="Resize script and response panes"
                container={mainRef}
                value={layout.scriptFrac}
                range={SCRIPT_FRAC}
                initial={DEFAULT_LAYOUT.scriptFrac}
                onChange={(scriptFrac) => setLayout({ scriptFrac })}
              />
              <ResponsePane tab={tab} run={run} onOpenExchange={onOpenExchange} />
            </>
          )}
        </div>
        {layout.resultsOpen && (
          <SplitHandle
            orientation="horizontal"
            label="Resize editor and results"
            container={splitRef}
            value={layout.editorFrac}
            range={EDITOR_FRAC}
            initial={DEFAULT_LAYOUT.editorFrac}
            onChange={(editorFrac) => setLayout({ editorFrac })}
          />
        )}
        <ResultsPanel
          tab={tab}
          run={run}
          collapsed={!layout.resultsOpen}
          onToggle={() => setLayout({ resultsOpen: !layout.resultsOpen })}
        />
      </div>
      )}
      {saveDialog && <SaveScriptDialog tab={tab} mode={saveDialog} onClose={() => setSaveDialog(null)} onSaved={onSaved} />}
      {confirmConvert === 'toScript' && (
        <ConfirmDialog
          title="Replace the script?"
          confirmLabel="Replace script"
          danger
          onConfirm={doToScript}
          onCancel={() => setConfirmConvert(null)}
        >
          <p>
            A new script will be generated from the current raw request (method, URL from the target and request line,
            headers and body). It <strong>replaces the script in this tab</strong>, including your edits.
          </p>
          <p className="muted small">
            Data, assertion rules and run options are kept. The raw request is not changed. If you need the current
            script, use Save as… first.
          </p>
        </ConfirmDialog>
      )}
      {confirmConvert === 'toRaw' && lastReq && (
        <ConfirmDialog
          title="Replace the raw request?"
          confirmLabel="Replace raw request"
          danger
          onConfirm={doToRaw}
          onCancel={() => setConfirmConvert(null)}
        >
          <p>
            The raw request will be replaced with the last request the script sent:{' '}
            <code className="wrap-any">
              {lastReq.method} {lastReq.url}
            </code>
            . Your edits to the raw request in this tab will be lost.
          </p>
          <p className="muted small">The script and the send history are not changed.</p>
        </ConfirmDialog>
      )}
    </div>
  )
}

// ---------------------------------------------------------------- data

const dataPlaceholders: Record<DataSource, string> = {
  none: '',
  json: '[\n  { "id": 1, "name": "alice" },\n  { "id": 2, "name": "bob" }\n]',
  csv: 'id,name\n1,alice\n2,bob',
  wordlist: 'admin\nroot\ntest',
  script: '',
}

function DataPanel({ tab, disabled }: { tab: Tab; disabled: boolean }) {
  const d = tab.data
  const set = (patch: Partial<typeof d>) => repeaterStore.patch(tab.id, { data: { ...d, ...patch } })
  const count = useMemo(() => countItems(d), [d])
  const fileInput = useRef<HTMLInputElement>(null)

  const loadFile = async (f: File) => {
    const text = await f.text()
    // Large files stay out of the textarea (and out of browser storage).
    if (text.length > 256 * 1024) set({ fileName: f.name, fileText: text })
    else set({ text, fileName: undefined, fileText: undefined })
  }

  return (
    <section className="rep-panel">
      <div className="rep-panel-head">
        <h4>Data</h4>
        <select value={d.source} disabled={disabled} onChange={(e) => set({ source: e.target.value as DataSource })} aria-label="Data source">
          <option value="none">None (run once)</option>
          <option value="json">JSON array</option>
          <option value="csv">CSV</option>
          <option value="wordlist">Wordlist (one per line)</option>
          <option value="script">Script data() function</option>
        </select>
      </div>
      {d.source === 'none' && <p className="muted small">run() is called once with item = undefined.</p>}
      {d.source === 'script' && (
        <p className="muted small">
          Items come from <code>data()</code> in the script: return an array, or use a generator, e.g.{' '}
          <code>function* data() {'{'} for (const i of range(1, 100)) yield i {'}'}</code>.
        </p>
      )}
      {(d.source === 'json' || d.source === 'csv' || d.source === 'wordlist') && (
        <>
          {d.fileText !== undefined ? (
            <div className="file-chip">
              <span>
                📄 {d.fileName} · {formatBytes(d.fileText.length)}
              </span>
              <button className="btn icon" disabled={disabled} aria-label="Remove file" onClick={() => set({ fileName: undefined, fileText: undefined })}>
                ✕
              </button>
            </div>
          ) : (
            <textarea
              className="data-text"
              value={d.text}
              disabled={disabled}
              spellCheck={false}
              placeholder={dataPlaceholders[d.source]}
              onChange={(e) => set({ text: e.target.value })}
              aria-label="Data"
            />
          )}
          <div className="kv-line">
            <button className="btn small" disabled={disabled} onClick={() => fileInput.current?.click()}>
              Load file…
            </button>
            <input
              ref={fileInput}
              type="file"
              hidden
              accept={d.source === 'json' ? '.json,application/json' : d.source === 'csv' ? '.csv,text/csv' : '.txt,.lst,text/plain'}
              onChange={(e) => {
                const f = e.target.files?.[0]
                if (f) loadFile(f)
                e.target.value = ''
              }}
            />
            {d.source === 'csv' && (
              <label className="check">
                <input type="checkbox" checked={d.csvHeader} disabled={disabled} onChange={(e) => set({ csvHeader: e.target.checked })} />
                First row is header
              </label>
            )}
            <span className="spacer" />
            {count.error ? (
              <span className="warn-text small">{count.error}</span>
            ) : (
              count.count !== null && <span className="muted small">{count.count.toLocaleString()} items</span>
            )}
          </div>
        </>
      )}
    </section>
  )
}

// ---------------------------------------------------------------- assertions

const presets: { label: string; rule: Omit<AssertionRule, 'id' | 'enabled'> }[] = [
  { label: 'Status equals 200', rule: { target: 'status', op: 'equals', value: '200' } },
  { label: 'Body contains…', rule: { target: 'body', op: 'contains', value: '' } },
  { label: 'Body matches regex…', rule: { target: 'body', op: 'matches', value: '/"id":\\s*\\d+/' } },
  { label: 'Header contains…', rule: { target: 'header', header: 'content-type', op: 'contains', value: 'json' } },
  { label: 'Any header matches regex…', rule: { target: 'headers', op: 'matches', value: '/^set-cookie:/im' } },
  { label: 'Size less than…', rule: { target: 'size', op: 'lt', value: '100000' } },
  { label: 'Time less than (ms)…', rule: { target: 'time', op: 'lt', value: '1000' } },
]

function AssertionsPanel({ tab, disabled }: { tab: Tab; disabled: boolean }) {
  const rules = tab.assertions
  const setRules = (next: AssertionRule[]) => repeaterStore.patch(tab.id, { assertions: next })
  const update = (id: string, patch: Partial<AssertionRule>) =>
    setRules(
      rules.map((r) => {
        if (r.id !== id) return r
        const n = { ...r, ...patch }
        if (patch.target && !opsFor(n.target).includes(n.op)) n.op = opsFor(n.target)[0]
        return n
      }),
    )

  return (
    <section className="rep-panel">
      <div className="rep-panel-head">
        <h4>Assertions</h4>
        <select
          value=""
          disabled={disabled}
          aria-label="Add assertion"
          onChange={(e) => {
            const p = presets[Number(e.target.value)]
            if (p) setRules([...rules, { ...p.rule, id: Math.random().toString(36).slice(2), enabled: true }])
          }}
        >
          <option value="">+ Add assertion…</option>
          {presets.map((p, i) => (
            <option key={p.label} value={i}>
              {p.label}
            </option>
          ))}
        </select>
      </div>
      <p className="muted small">
        Checked against each item's response (the value returned by run(), or its last request), in addition to{' '}
        <code>expect()</code> in the script. Regex: <code>/pattern/flags</code>.
      </p>
      {rules.map((r) => (
        <div key={r.id} className={`rule-row${r.enabled ? '' : ' off'}`} title={describeRule(r)}>
          <input type="checkbox" checked={r.enabled} disabled={disabled} onChange={(e) => update(r.id, { enabled: e.target.checked })} aria-label="Enabled" />
          <select value={r.target} disabled={disabled} onChange={(e) => update(r.id, { target: e.target.value as AssertTarget })} aria-label="Target">
            {(Object.keys(targetLabels) as AssertTarget[]).map((t) => (
              <option key={t} value={t}>
                {targetLabels[t]}
              </option>
            ))}
          </select>
          {r.target === 'header' && (
            <input className="rule-header" placeholder="header name" value={r.header ?? ''} disabled={disabled} onChange={(e) => update(r.id, { header: e.target.value })} aria-label="Header name" />
          )}
          <select value={r.op} disabled={disabled} onChange={(e) => update(r.id, { op: e.target.value as AssertionRule['op'] })} aria-label="Operator">
            {opsFor(r.target).map((o) => (
              <option key={o} value={o}>
                {opLabels[o]}
              </option>
            ))}
          </select>
          {r.op !== 'exists' && r.op !== 'not-exists' && (
            <input className="rule-value" value={r.value} disabled={disabled} onChange={(e) => update(r.id, { value: e.target.value })} aria-label="Expected value" />
          )}
          <button className="btn icon" disabled={disabled} aria-label="Remove assertion" onClick={() => setRules(rules.filter((x) => x.id !== r.id))}>
            ✕
          </button>
        </div>
      ))}
    </section>
  )
}

// ---------------------------------------------------------------- results

const ROW_H = 26

type ResultFilter = 'all' | 'failed' | 'passed'

function exportCSV(tab: Tab, rows: ResultRow[]) {
  const head = ['index', 'item', 'method', 'url', 'status', 'time_ms', 'size', 'pass', 'failed_assertions', 'error', 'exchange_id']
  const lines = [head.join(',')]
  for (const r of rows) {
    lines.push(
      [
        r.index,
        r.itemPreview,
        r.method,
        r.url,
        r.status,
        r.timeMs.toFixed(1),
        r.size,
        r.pass,
        r.assertions.filter((a) => !a.pass).map((a) => a.name).join(' | '),
        r.error,
        r.exchangeId,
      ]
        .map(csvCell)
        .join(','),
    )
  }
  download(`${tab.name || 'results'}.csv`, 'text/csv', lines.join('\n') + '\n')
}

function exportJSON(tab: Tab, rows: ResultRow[]) {
  download(`${tab.name || 'results'}.json`, 'application/json', JSON.stringify(rows, null, 2))
}

function ResultsPanel({
  tab,
  run,
  collapsed,
  onToggle,
}: {
  tab: Tab
  run?: RunState
  collapsed: boolean
  onToggle: () => void
}) {
  const [filter, setFilter] = useState<ResultFilter>('all')
  const [showLogs, setShowLogs] = useState(false)
  // Ticks while running so elapsed time and throughput stay current.
  const [now, setNow] = useState(0)
  const active = run?.status === 'running' || run?.status === 'paused'
  useEffect(() => {
    if (!active) return
    const t = setInterval(() => setNow(Date.now()), 500)
    return () => clearInterval(t)
  }, [active])
  const version = run?.version ?? -1
  const rows = useMemo(() => {
    const all = run?.rows ?? []
    if (filter === 'all') return all.slice()
    return all.filter((r) => (filter === 'failed' ? !r.pass : r.pass))
    // `version` tracks in-place appends to run.rows.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [run?.runId, version, filter])

  const toggle = (
    <button
      className="btn small"
      onClick={onToggle}
      aria-expanded={!collapsed}
      title={collapsed ? 'Expand the results panel' : 'Collapse the results panel'}
    >
      {collapsed ? '▴ Show results' : '▾ Hide'}
    </button>
  )

  if (!run) {
    return (
      <div className={`rep-results empty-results${collapsed ? ' collapsed' : ''}`}>
        <span className="muted">Results appear here. Press ▶ Run or Ctrl/Cmd+Enter in the editor.</span>
        {collapsed && toggle}
      </div>
    )
  }

  const elapsed = Math.max(0, ((run.endedAt ?? Math.max(now, run.startedAt)) - run.startedAt) / 1000)
  const total = run.total ?? 0
  const pct = total ? Math.min(100, (run.done / total) * 100) : 0
  const rps = elapsed > 0 ? run.done / elapsed : 0

  return (
    <div className={`rep-results${collapsed ? ' collapsed' : ''}`}>
      <div className="rep-summary" onDoubleClick={(e) => e.target === e.currentTarget && onToggle()}>
        <span className={`pill run-${run.status}`}>{run.status}</span>
        <span>
          {run.done.toLocaleString()}
          {run.total !== null && ` / ${total.toLocaleString()}`} items
        </span>
        <span className="st-2">✓ {run.passed.toLocaleString()}</span>
        <span className="st-4">✗ {run.failed.toLocaleString()}</span>
        <span className="st-5">⚠ {run.errors.toLocaleString()} errors</span>
        <span className="muted">
          avg {run.done ? formatDuration(Math.round((run.timeSum / run.done) * 1000)) : '–'} · {rps.toFixed(1)}/s · {elapsed.toFixed(1)} s
        </span>
        <span className="spacer" />
        {!collapsed && (
        <>
        <div className="seg caps" role="group" aria-label="Results to show">
          {(['all', 'failed', 'passed'] as ResultFilter[]).map((f) => (
            <button key={f} className={filter === f ? 'on' : ''} aria-pressed={filter === f} onClick={() => setFilter(f)}>
              {f}
            </button>
          ))}
        </div>
        <button className={`btn small${showLogs ? ' active-scope' : ''}`} aria-pressed={showLogs} onClick={() => setShowLogs((s) => !s)}>
          Log ({run.logs.length})
        </button>
        <button className="btn small" disabled={!run.rows.length} onClick={() => exportCSV(tab, run.rows)}>
          Export CSV
        </button>
        <button className="btn small" disabled={!run.rows.length} onClick={() => exportJSON(tab, run.rows)}>
          Export JSON
        </button>
        <button className="btn small" disabled={run.status === 'running' || run.status === 'paused'} onClick={() => repeaterStore.clearResults(tab.id)}>
          Clear
        </button>
        </>
        )}
        {toggle}
      </div>
      <div className="progress" aria-hidden="true">
        <div style={{ width: `${run.total === null ? 0 : pct}%` }} />
      </div>
      {run.message && !collapsed && <div className="notice err">{run.message}</div>}
      {!collapsed && (
      <div className="rep-results-body">
        {showLogs ? (
          <pre className="code run-log">
            {run.logs.length
              ? run.logs.map((l) => `${new Date(l.time).toLocaleTimeString(undefined, { hour12: false })}  ${l.level === 'error' ? '✗ ' : ''}${l.text}`).join('\n')
              : 'No log output. Use log() in setup() or data() to write here; item logs appear in each result.'}
          </pre>
        ) : (
          <ResultsTable rows={rows} selected={tab.selectedRow} onSelect={(i) => repeaterStore.selectRow(tab.id, i)} />
        )}
      </div>
      )}
    </div>
  )
}

function ResultsTable({ rows, selected, onSelect }: { rows: ResultRow[]; selected: number | null; onSelect: (i: number) => void }) {
  const ref = useRef<HTMLDivElement>(null)
  const [top, setTop] = useState(0)
  const [height, setHeight] = useState(300)
  useLayoutEffect(() => {
    const el = ref.current
    if (!el) return
    const ro = new ResizeObserver(() => setHeight(el.clientHeight))
    ro.observe(el)
    return () => ro.disconnect()
  }, [])
  const first = Math.max(0, Math.floor(top / ROW_H) - 10)
  const last = Math.min(rows.length, Math.ceil((top + height) / ROW_H) + 10)
  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return
    e.preventDefault()
    const i = rows.findIndex((r) => r.index === selected)
    const n = e.key === 'ArrowDown' ? Math.min(rows.length - 1, i + 1) : Math.max(0, i - 1)
    if (rows[n]) onSelect(rows[n].index)
  }
  return (
    <div className="res-table">
      <div className="res-row head">
        <span>#</span>
        <span>Item</span>
        <span>Status</span>
        <span>Time</span>
        <span>Size</span>
        <span>Result</span>
        <span>Details</span>
      </div>
      <div className="res-body" ref={ref} onScroll={(e) => setTop(e.currentTarget.scrollTop)} tabIndex={0} onKeyDown={onKeyDown}>
        <div style={{ height: rows.length * ROW_H, position: 'relative' }}>
          {rows.slice(first, last).map((r, k) => {
            const i = first + k
            const firstFail = r.error ?? r.assertions.find((a) => !a.pass)?.name
            return (
              <div
                key={r.index}
                className={`res-row${r.index === selected ? ' selected' : ''}`}
                style={{ top: i * ROW_H }}
                onMouseDown={() => onSelect(r.index)}
              >
                <span className="muted">{r.index + 1}</span>
                <span className="mono" title={r.itemPreview}>
                  {r.itemPreview || <span className="muted">–</span>}
                </span>
                <span className={r.status >= 400 ? 'st-4' : r.status >= 200 ? 'st-2' : 'st-err'}>{r.status || '–'}</span>
                <span className="muted">{r.timeMs ? `${r.timeMs.toFixed(0)} ms` : '–'}</span>
                <span className="muted">{formatBytes(r.size)}</span>
                <span className={r.error ? 'st-5' : r.pass ? 'st-2' : 'st-4'}>
                  {r.error ? '⚠ error' : r.pass ? `✓ ${r.assertions.length}` : `✗ ${r.failed}/${r.assertions.length}`}
                </span>
                <span className="muted" title={firstFail}>
                  {firstFail ?? r.url}
                </span>
              </div>
            )
          })}
        </div>
      </div>
    </div>
  )
}

function requestBodyView(sx: SentExchange): BodyView {
  const ct = sx.request.headers.find((h) => h.name.toLowerCase() === 'content-type')?.value ?? ''
  const b64 = sx.request.bodyBase64
  const text = sx.request.body ?? ''
  return {
    size: b64 ? Math.floor((b64.length * 3) / 4) : text.length,
    captured: b64 ? Math.floor((b64.length * 3) / 4) : text.length,
    truncated: false,
    contentType: ct,
    decoded: false,
    isText: !b64,
    text: b64 ? undefined : text,
    base64: b64,
  }
}

function Headers({ headers }: { headers: { name: string; value: string }[] }) {
  if (!headers.length) return <div className="muted small">No headers</div>
  return (
    <table className="headers">
      <tbody>
        {headers.map((h, i) => (
          <tr key={i}>
            <th>{h.name}</th>
            <td>{h.value}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

/**
 * Right-hand pane next to the script: the selected result row, or the most
 * recent one while nothing is selected.
 */
function ResponsePane({ tab, run, onOpenExchange }: { tab: Tab; run?: RunState; onOpenExchange: (id: number) => void }) {
  const rows = run?.rows ?? []
  const selected = tab.selectedRow !== null ? rows.find((r) => r.index === tab.selectedRow) : undefined
  const row = selected ?? rows[rows.length - 1]
  return (
    <div className="rep-response">
      {row ? (
        <ResultDetail
          key={row.index}
          row={row}
          following={!selected}
          onOpenExchange={onOpenExchange}
          onClose={selected ? () => repeaterStore.selectRow(tab.id, null) : undefined}
        />
      ) : (
        <div className="empty">
          <p className="muted">{run ? 'Waiting for the first response…' : 'The response appears here. Press ▶ Run or Ctrl/Cmd+Enter in the editor.'}</p>
          {run && <p className="muted small">Select a row in the results to inspect it.</p>}
        </div>
      )}
    </div>
  )
}

function ResultDetail({
  row,
  following,
  onOpenExchange,
  onClose,
}: {
  row: ResultRow
  /** Shown because it is the latest row, not because the user selected it. */
  following: boolean
  onOpenExchange: (id: number) => void
  onClose?: () => void
}) {
  const [which, setWhich] = useState(0)
  const sent = row.sent ?? []
  const sx = sent[Math.min(which, sent.length - 1)]
  return (
    <div className="res-detail">
      <div className="detail-head">
        <strong>Item {row.index + 1}</strong>
        {following && (
          <span className="pill" title="Showing the most recent result. Select a row in the results to pin it.">
            latest
          </span>
        )}
        <span className="detail-url mono" title={row.itemPreview}>
          {row.itemPreview}
        </span>
        {row.exchangeId !== undefined && row.exchangeId > 0 && (
          <button className="btn small" onClick={() => onOpenExchange(row.exchangeId!)}>
            Open in Traffic
          </button>
        )}
        {onClose && (
          <button className="btn icon" onClick={onClose} aria-label="Clear selection" title="Clear selection (follow the latest result)">
            ✕
          </button>
        )}
      </div>
      <div className="tab-body">
        {row.error && <div className="notice err">{row.error}</div>}
        {!row.sent && (
          <div className="notice">
            Request details are kept for the most recent 500 results only.
            {row.exchangeId ? ' Use "Open in Traffic" to see the recorded exchange.' : ''}
          </div>
        )}
        {sent.length > 1 && (
          <div className="seg sent-picker">
            {sent.map((s, i) => (
              <button key={i} className={i === which ? 'on' : ''} onClick={() => setWhich(i)} title={s.request.url}>
                {i + 1}. {s.request.method} {s.response.status || 'ERR'}
              </button>
            ))}
          </div>
        )}
        {sx && (
          <section>
            <h4>
              Response{' '}
              <span className="muted small">
                {sx.response.status} {sx.response.statusText} · {sx.response.timeMs.toFixed(0)} ms · {formatBytes(sx.response.size)}
              </span>
            </h4>
            {sx.response.error && <div className="notice err">{sx.response.error}</div>}
            <Headers headers={sx.response.headers} />
            <BodyViewer key={`resp-${row.index}-${which}`} body={bodyView(sx.response)} />
          </section>
        )}
        <section>
          <h4>Assertions</h4>
          {row.assertions.length === 0 && <div className="muted small">No assertions.</div>}
          <ul className="assert-list">
            {row.assertions.map((a, i) => (
              <li key={i} className={a.pass ? 'pass' : 'fail'}>
                <span>{a.pass ? '✓' : '✗'}</span>
                <code>{a.name}</code>
                {a.message && <span className="muted"> {a.message}</span>}
                <span className="muted small">{a.source === 'rule' ? ' (rule)' : ''}</span>
              </li>
            ))}
          </ul>
        </section>
        {row.logs.length > 0 && (
          <section>
            <h4>Log</h4>
            <pre className="code">{row.logs.join('\n')}</pre>
          </section>
        )}
        {row.returned && (
          <section>
            <h4>Returned value</h4>
            <pre className="code wrap">{row.returned}</pre>
          </section>
        )}
        {sx && (
          <section>
            <h4>Request</h4>
            <div className="kv-line mono small">
              <strong>{sx.request.method}</strong> <span className="wrap-any">{sx.request.url}</span>
            </div>
            <Headers headers={sx.request.headers} />
            {(sx.request.body || sx.request.bodyBase64) && <BodyViewer key={`req-${row.index}-${which}`} body={requestBodyView(sx)} />}
          </section>
        )}
      </div>
    </div>
  )
}
