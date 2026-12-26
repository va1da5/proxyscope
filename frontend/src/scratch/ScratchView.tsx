import { useEffect, useRef, useState } from 'react'
import { api } from '../api'
import type { Scratch, ScratchFile, ScratchRun } from '../api'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { SplitHandle } from '../components/SplitHandle'
import { MAIN, benchDirty, closePath, closeTab, fileDirty, goneScript, movePath, newBench, newerFile, newerScript, savedFile, savedScript, scriptDirty, showTab } from './bench'
import type { Bench } from './bench'
import type { OpenFile } from './files'
import { Editors } from './Editors'
import { Explorer } from './Explorer'
import { fileBody, openFile } from './files'
import { Manual } from './Manual'
import { TEMPLATES } from './templates'

const LAYOUT_KEY = 'ps.scratch.layout'
/** Shares of the width (output: of the height) and which panels are shown; remembered per browser. */
const DEFAULT_LAYOUT = { list: 0.16, files: 0.2, options: 0.26, editor: 0.62, split: 0.5, listOpen: true, filesOpen: true, optionsOpen: true }

function useLayout() {
  const [layout, setLayout] = useState(() => {
    try {
      return { ...DEFAULT_LAYOUT, ...(JSON.parse(localStorage.getItem(LAYOUT_KEY) ?? '{}') as Partial<typeof DEFAULT_LAYOUT>) }
    } catch {
      return DEFAULT_LAYOUT
    }
  })
  useEffect(() => {
    const t = setTimeout(() => {
      try {
        localStorage.setItem(LAYOUT_KEY, JSON.stringify(layout))
      } catch {
        /* ignore */
      }
    }, 200)
    return () => clearTimeout(t)
  }, [layout])
  return [layout, (change: Partial<typeof DEFAULT_LAYOUT>) => setLayout((l) => ({ ...l, ...change }))] as const
}

/** What is open, by script; '' is one that was never saved. */
type Benches = Record<string, Bench>

// Kept while another tab of the app is shown, so that unsaved work isn't lost.
let kept: { benches: Benches; name: string | null } = { benches: {}, name: null }

window.addEventListener('beforeunload', (e) => {
  if (Object.values(kept.benches).some(benchDirty)) e.preventDefault()
})

/** Programs in any language that run on the user's machine; the AI can write and run them too. */
export default function ScratchView({ version }: { version: number }) {
  const [data, setData] = useState<{ off: string; scripts: Scratch[]; runs: ScratchRun[] } | null>(null)
  const [benches, setBenches] = useState(kept.benches)
  const [name, setName] = useState(kept.name) // null: no script is open
  const [reload, setReload] = useState(0)
  const [found, setFound] = useState<{ name: string; workspace: string; files: ScratchFile[] } | null>(null)
  const [error, setError] = useState('')
  const [manual, setManual] = useState(false)
  const [busy, setBusy] = useState(false)
  // Something to do once the user agreed to lose unsaved changes.
  const [discard, setDiscard] = useState<{ what: string; then: () => void } | null>(null)
  const [removing, setRemoving] = useState(false)
  const [layout, setLayout] = useLayout()
  const viewRef = useRef<HTMLDivElement>(null)
  const bodyRef = useRef<HTMLDivElement>(null)
  const mainRef = useRef<HTMLDivElement>(null)
  const fail = (e: Error) => setError(e.message)

  useEffect(() => {
    kept = { benches, name }
  }, [benches, name])

  useEffect(() => {
    let current = true
    api.scratchpad().then((d) => current && setData(d), (e: Error) => current && setError(e.message))
    if (name) {
      api.scratch(name).then(
        (d) => {
          if (!current) return
          setFound({ name, ...d })
          // Changed by the AI, a run or in another window: show it, unless that would lose what was typed here.
          setBenches((bs) => (bs[name] ? { ...bs, [name]: newerScript(bs[name], d.script) } : bs))
          for (const f of Object.values(kept.benches[name]?.files ?? {})) {
            const disk = d.files.find((x) => x.path === f.path)
            if (!disk || disk.modified <= f.modified || fileDirty(f)) continue
            openFile(name, f.path).then(
              (now) => setBenches((bs) => (bs[name] ? { ...bs, [name]: newerFile(bs[name], now) } : bs)),
              (e: Error) => current && setError(e.message),
            )
          }
        },
        (e: Error & { status?: number }) => {
          if (!current) return
          setFound(null)
          if (e.status === 404) setBenches((bs) => (bs[name] ? { ...bs, [name]: goneScript(bs[name]) } : bs))
        },
      )
    }
    return () => {
      current = false
    }
  }, [name, version, reload])

  const bench = name === null ? undefined : benches[name]
  const info = found?.name === name ? found : null
  const dirty = !!bench && benchDirty(bench)
  const listed = data?.scripts.find((s) => s.name === name)
  const outdated = !!bench && scriptDirty(bench) && !!listed && listed.modified > bench.saved.modified
  const runs = data?.runs.filter((r) => r.script === name) ?? []
  const running = runs.find((r) => r.status === 'running')
  const shown = runs.find((r) => r.id === bench?.runID) ?? runs[0]
  const off = data?.off ?? ''
  const files = info?.files ?? [{ path: 'script', size: 0, modified: 0, main: true }]
  const main = files.find((f) => f.main)?.path ?? 'script'
  const active = bench?.groups[bench.focus].active

  const update = (n: string, change: (b: Bench) => Bench) => setBenches((bs) => (bs[n] ? { ...bs, [n]: change(bs[n]) } : bs))
  const here = (change: (b: Bench) => Bench) => name !== null && update(name, change)
  const drop = (n: string) => setBenches((bs) => Object.fromEntries(Object.entries(bs).filter(([k]) => k !== n)))
  const go = (n: string | null) => {
    setName(n)
    setError('')
    setManual(false)
  }
  /** Reads the script again, or for the first time. */
  const load = (n: string) =>
    api.scratch(n).then((d) => {
      setBenches((bs) => ({ ...bs, [n]: bs[n] ? { ...bs[n], draft: d.script, saved: d.script } : newBench(d.script) }))
      go(n)
    }, fail)
  const create = (template: string) => {
    const t = TEMPLATES.find((x) => x.name === template)
    if (!t) return
    const start = () => {
      setBenches((bs) => ({ ...bs, '': newBench({ ...t.script, name: '', modified: 0 }) }))
      go('')
    }
    if (benches[''] && benchDirty(benches[''])) setDiscard({ what: benches[''].draft.name || 'the new script', then: start })
    else start()
  }
  const edit = (change: Partial<Scratch>) => here((b) => ({ ...b, draft: { ...b.draft, ...change } }))

  const open = async (path: string, side = false) => {
    if (!bench || name === null) return
    const tab = path === main ? MAIN : path
    const show = (b: Bench) => showTab(b, tab, side ? (b.groups.length > 1 ? 1 - b.focus : 1) : b.focus)
    if (tab === MAIN || bench.files[tab]) return update(name, show)
    try {
      const f = await openFile(name, path)
      update(name, (b) => show(b.files[path] ? b : { ...b, files: { ...b.files, [path]: f } }))
      setError('')
    } catch (e) {
      fail(e as Error)
    }
  }
  /** From the file tree or a tab, dropped on a group. */
  const showIn = async (tab: string, to: number, from?: number, before?: string) => {
    if (!bench || name === null) return
    try {
      const f = tab === MAIN || bench.files[tab] ? null : await openFile(name, tab)
      update(name, (b) => showTab(f && !b.files[tab] ? { ...b, files: { ...b.files, [tab]: f } } : b, tab, to, from, before))
    } catch (e) {
      fail(e as Error)
    }
  }
  const close = (tab: string, group: number) => {
    if (!bench) return
    const then = () => here((b) => closeTab(b, tab, group))
    const last = bench.groups.filter((g) => g.tabs.includes(tab)).length === 1
    // Changes to the script itself stay, also without a tab.
    if (tab !== MAIN && last && fileDirty(bench.files[tab])) setDiscard({ what: tab, then })
    else then()
  }
  const reloadFile = (path: string) => name && openFile(name, path).then((f) => update(name, (b) => (b.files[path] ? { ...b, files: { ...b.files, [path]: f } } : b)), fail)

  const saveFile = async (n: string, sent: OpenFile) => {
    const f = await api.saveScratchFile(n, sent.path, fileBody(sent), sent.modified)
    update(n, (b) => savedFile(b, sent, f.modified))
  }
  const saveScript = async (n: string) => {
    const sent = benches[n].draft
    if (!sent.name) throw new Error('Give the script a name first')
    const saved = await api.saveScratch(sent)
    setBenches((bs) => {
      const b = bs[n]
      if (!b) return bs
      return { ...Object.fromEntries(Object.entries(bs).filter(([k]) => k !== n)), [saved.name]: savedScript(b, sent, saved) }
    })
    setName((cur) => (cur === n ? saved.name : cur))
    return saved
  }
  const saveAll = async () => {
    if (!bench || name === null) return null
    // The files first: a run, or a trigger of the script, may read them. But without a script they have no place.
    let saved = bench.saved.modified ? bench.saved : await saveScript(name)
    for (const f of Object.values(bench.files)) if (fileDirty(f)) await saveFile(saved.name, f)
    if (bench.saved.modified && scriptDirty(bench)) saved = await saveScript(name)
    setError('')
    return saved
  }
  const act = (what: () => Promise<unknown>) => {
    if (busy) return
    setBusy(true)
    what()
      .catch(fail)
      .finally(() => setBusy(false))
  }
  const run = () =>
    act(async () => {
      if (!bench || running || off) return
      const s = await saveAll()
      if (!s) return
      const given = Object.fromEntries((s.params ?? []).filter((p) => bench.params[p.name]).map((p) => [p.name, bench.params[p.name]]))
      const { id } = await api.runScratch(s.name, given)
      update(s.name, (b) => ({ ...b, runID: id }))
      setError('')
    })

  // Ctrl/Cmd+S saves the open tab, or the script when its settings have the focus. Subscribed again at every
  // render, so that it sees what is open now.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!(e.ctrlKey || e.metaKey) || e.shiftKey || e.altKey || e.key.toLowerCase() !== 's') return
      e.preventDefault()
      if (!bench || name === null || manual || off || discard || removing) return
      const file = !(e.target as Element).closest?.('.ai-side') && active && active !== MAIN ? bench.files[active] : null
      if (file ? fileDirty(file) : scriptDirty(bench) || !bench.saved.modified) act(() => (!bench.saved.modified ? saveAll() : file ? saveFile(name, file) : saveScript(name)).then(() => setError('')))
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  })

  const toggle = (key: 'listOpen' | 'filesOpen' | 'optionsOpen', label: string) => (
    <button className={`btn small${layout[key] ? ' on' : ''}`} aria-pressed={layout[key]} title={`${layout[key] ? 'Hide' : 'Show'} ${label.toLowerCase()}`} onClick={() => setLayout({ [key]: !layout[key] })}>
      {label}
    </button>
  )
  const width = (share: number) => ({ '--w': `${share * 100}%` }) as React.CSSProperties

  return (
    <div className="main analytics scratch" ref={viewRef}>
      {layout.listOpen && (
        <>
          <aside className="an-side" aria-label="Scripts" style={width(layout.list)}>
            <div className="an-side-head">
              <span className="an-side-title">Scripts</span>
              <span className="spacer" />
              <select aria-label="New script" value="" disabled={!!off} onChange={(e) => create(e.target.value)}>
                <option value="">New…</option>
                {TEMPLATES.map((t) => (
                  <option key={t.name}>{t.name}</option>
                ))}
              </select>
              <button className="btn icon" aria-label="Hide the script list" title="Hide the script list" onClick={() => setLayout({ listOpen: false })}>
                «
              </button>
            </div>
            <ul className="an-domains">
              {benches[''] && (
                <li>
                  <button className={`an-row${name === '' && !manual ? ' on' : ''}`} onClick={() => go('')}>
                    <span className="an-name mono">{benches[''].draft.name || 'new script'}</span>
                    <span title="Not saved">●</span>
                  </button>
                </li>
              )}
              {data?.scripts.map((s) => (
                <li key={s.name}>
                  <button className={`an-row${s.name === name && !manual ? ' on' : ''}`} title={s.description} onClick={() => (benches[s.name] ? go(s.name) : void load(s.name))}>
                    <span className="an-name mono">{s.name}</span>
                    {benches[s.name] && benchDirty(benches[s.name]) && <span title="Not saved">●</span>}
                    {data.runs.some((r) => r.script === s.name && r.status === 'running') && <span className="pill">running</span>}
                    {s.trigger?.on && <span className="pill" title="Runs by itself">auto</span>}
                    {s.tool && <span className="pill" title="The AI has it as a tool">tool</span>}
                  </button>
                </li>
              ))}
              {data &&
                Object.keys(benches)
                  .filter((n) => n && benchDirty(benches[n]) && !data.scripts.some((s) => s.name === n))
                  .map((n) => (
                    <li key={n}>
                      <button className={`an-row${n === name && !manual ? ' on' : ''}`} title="Deleted elsewhere, with changes that aren't saved" onClick={() => go(n)}>
                        <span className="an-name mono">{n}</span>
                        <span title="Not saved">●</span>
                      </button>
                    </li>
                  ))}
            </ul>
            {data?.scripts.length === 0 && <p className="muted small pad">No scripts yet. Start one with New…, or ask the AI to write one.</p>}
          </aside>
          <SplitHandle orientation="vertical" label="Resize the script list" container={viewRef} value={layout.list} range={{ min: 0.08, max: 0.5 }} initial={DEFAULT_LAYOUT.list} onChange={(list) => setLayout({ list })} />
        </>
      )}
      <div className="an-body">
        <div className="an-head">
          {!layout.listOpen && (
            <button className="btn small" title="Show the script list" onClick={() => setLayout({ listOpen: true })}>
              » Scripts
            </button>
          )}
          {bench && !manual && (
            <>
              <input
                className="mono"
                aria-label="Script name"
                placeholder="name, e.g. check-logins"
                value={bench.draft.name}
                disabled={bench.saved.modified > 0}
                title={bench.saved.modified ? 'A script keeps its name, because its workspace has it too' : undefined}
                onChange={(e) => edit({ name: e.target.value.toLowerCase().replace(/\s/g, '-') })}
              />
              <button className="btn small" disabled={busy || !!off || (!dirty && bench.saved.modified > 0)} title="Saves the script, its settings and all open files. Ctrl+S saves only the open tab" onClick={() => act(saveAll)}>
                Save all
              </button>
              {running ? (
                <button className="btn small warn" onClick={() => void api.stopScratch(running.id).catch(fail)}>
                  Stop
                </button>
              ) : (
                <button className="btn small primary" disabled={busy || !!off || !bench.draft.name} onClick={run} title="Ctrl+Enter in the editor">
                  {dirty || !bench.saved.modified ? 'Save and run' : 'Run'}
                </button>
              )}
              {bench.saved.ai && <span className="muted small">Last changed by the AI</span>}
            </>
          )}
          <span className="spacer" />
          {bench && !manual && (
            <>
              {name && (
                <button className="btn small danger" disabled={!!running || !!off} onClick={() => setRemoving(true)}>
                  Delete…
                </button>
              )}
              {toggle('filesOpen', 'Files')}
              {toggle('optionsOpen', 'Settings')}
            </>
          )}
          <button className={`btn small${manual ? ' primary' : ''}`} aria-pressed={manual} onClick={() => setManual(!manual)}>
            Manual
          </button>
        </div>
        {off && <div className="notice warn banner">Scripts can't be changed or run: {off}</div>}
        {error && <div className="notice err banner" role="alert">{error}</div>}
        {name && bench && !bench.saved.modified && !listed && (
          <div className="notice warn banner">This script was deleted in another window or by a program. Save it to create it again; you can change its name first.</div>
        )}
        {outdated && name && (
          <div className="notice warn banner">
            This script was changed by the AI or in another window.{' '}
            <button className="link-btn" onClick={() => void load(name)}>
              Load that version and lose your changes
            </button>
          </div>
        )}
        {manual || !bench ? (
          <div className="an-content">
            <Manual />
          </div>
        ) : (
          <div className="scratch-body" ref={bodyRef} key={bench.id}>
            {layout.filesOpen && (
              <div className="scratch-files" style={width(layout.files)}>
                <Explorer
                  script={name ?? ''}
                  workspace={info?.workspace ?? ''}
                  files={files}
                  off={!!off}
                  current={active === MAIN ? main : active}
                  dirty={new Set([...(scriptDirty(bench) ? [main] : []), ...Object.values(bench.files).filter(fileDirty).map((f) => f.path)])}
                  onOpen={(path, side) => void open(path, side)}
                  onMoved={(from, to) => here((b) => movePath(b, from, to))}
                  onDeleted={(path) => here((b) => closePath(b, path))}
                  onChanged={() => setReload((n) => n + 1)}
                />
              </div>
            )}
            {layout.filesOpen && (
              <SplitHandle orientation="vertical" label="Resize the file list" container={bodyRef} value={layout.files} range={{ min: 0.1, max: 0.45 }} initial={DEFAULT_LAYOUT.files} onChange={(files) => setLayout({ files })} />
            )}
            <div className="scratch-main" ref={mainRef}>
              <div className="scratch-top" style={{ flex: `0 0 ${layout.editor * 100}%` }}>
                <Editors
                  bench={bench}
                  main={main}
                  onDisk={info && info.files.length < 500 ? new Map(info.files.map((f) => [f.path, f.modified])) : null}
                  split={layout.split}
                  onSplit={(split) => setLayout({ split })}
                  onEdit={(tab, text) => (tab === MAIN ? edit({ code: text }) : here((b) => (b.files[tab] ? { ...b, files: { ...b.files, [tab]: { ...b.files[tab], text } } } : b)))}
                  onRun={run}
                  onFocus={(focus) => here((b) => ({ ...b, focus }))}
                  onShow={(tab, to, from, before) => void showIn(tab, to, from, before)}
                  onClose={close}
                  onReload={(path) => void reloadFile(path)}
                  onKeep={(path) => here((b) => ({ ...b, files: { ...b.files, [path]: { ...b.files[path], modified: 0 } } }))}
                />
              </div>
              <SplitHandle orientation="horizontal" label="Resize editor and output" container={mainRef} value={layout.editor} range={{ min: 0.2, max: 0.9 }} initial={DEFAULT_LAYOUT.editor} onChange={(editor) => setLayout({ editor })} />
              {shown ? (
                <Output key={shown.id} run={shown} runs={runs} onSelect={(runID) => here((b) => ({ ...b, runID }))} />
              ) : (
                <p className="muted small pad">The output appears here.</p>
              )}
            </div>
            {layout.optionsOpen && (
              <SplitHandle orientation="vertical" label="Resize the script settings" container={bodyRef} value={1 - layout.options} range={{ min: 0.55, max: 0.88 }} initial={1 - DEFAULT_LAYOUT.options} onChange={(v) => setLayout({ options: 1 - v })} />
            )}
            {layout.optionsOpen && (
              <aside className="ai-side" aria-label="Script settings" style={width(layout.options)}>
                <Options draft={bench.draft} edit={edit} params={bench.params} setParams={(params) => here((b) => ({ ...b, params }))} />
              </aside>
            )}
          </div>
        )}
      </div>
      {discard && (
        <ConfirmDialog
          title="Discard unsaved changes?"
          confirmLabel="Discard"
          danger
          onCancel={() => setDiscard(null)}
          onConfirm={() => {
            setDiscard(null)
            discard.then()
          }}
        >
          <p>
            Your changes to <strong className="wrap-any">{discard.what}</strong> are not saved.
          </p>
        </ConfirmDialog>
      )}
      {removing && name && (
        <ConfirmDialog
          title={`Delete ${name}?`}
          confirmLabel="Delete"
          danger
          onCancel={() => setRemoving(false)}
          onConfirm={() => {
            setRemoving(false)
            act(() =>
              (listed ? api.deleteScratch(name) : Promise.resolve()).then(() => {
                drop(name)
                go(null)
              }),
            )
          }}
        >
          <p>The script and everything in its workspace are deleted. This cannot be undone.</p>
          {info && <p className="mono small wrap-any">{info.workspace}</p>}
        </ConfirmDialog>
      )}
    </div>
  )
}

/** What a run printed; follows it while it works. */
function Output({ run, runs, onSelect }: { run: ScratchRun; runs: ScratchRun[]; onSelect: (id: number) => void }) {
  const [got, setGot] = useState<{ run: ScratchRun; output: string } | null>(null)
  const [error, setError] = useState('')
  const box = useRef<HTMLPreElement>(null)
  const follow = useRef(true)
  useEffect(() => {
    let current = true
    let timer: ReturnType<typeof setTimeout> | undefined
    const load = () =>
      api.scratchRun(run.id).then(
        (d) => {
          if (!current) return
          setGot(d)
          if (d.run.status === 'running') timer = setTimeout(load, 700)
        },
        (e: Error) => current && setError(e.message),
      )
    void load()
    return () => {
      current = false
      clearTimeout(timer)
    }
  }, [run.id, run.status])
  useEffect(() => {
    if (follow.current && box.current) box.current.scrollTop = box.current.scrollHeight
  }, [got])
  const r = got?.run ?? run
  return (
    <section className="scratch-output" aria-label="Output">
      <div className="ai-input-row small">
        <select aria-label="Run" value={run.id} onChange={(e) => onSelect(Number(e.target.value))}>
          {runs.map((x) => (
            <option key={x.id} value={x.id}>
              Run {x.id} · {new Date(x.started).toLocaleTimeString()} · {x.by} · {x.status}
            </option>
          ))}
        </select>
        <span role="status" className={r.status === 'failed' || r.status === 'timed out' ? 'warn-text' : 'muted'}>
          {r.status}
          {r.status === 'failed' && r.exit > 0 && `, exit code ${r.exit}`} · {(r.ms / 1000).toFixed(1)} s
        </span>
        {r.params && Object.keys(r.params).length > 0 && (
          <span className="muted mono scratch-given">
            {Object.entries(r.params)
              .map(([k, v]) => `${k}=${v}`)
              .join(' ')}
          </span>
        )}
      </div>
      {(error || (r.error && r.exit <= 0)) && <div className="notice err" role="alert">{error || r.error}</div>}
      <pre
        ref={box}
        className="code wrap"
        tabIndex={0}
        aria-label="Output text"
        onScroll={(e) => {
          const el = e.currentTarget
          follow.current = el.scrollHeight - el.scrollTop - el.clientHeight < 20
        }}
      >
        {got?.output || (r.status === 'running' ? '' : 'No output.')}
      </pre>
    </section>
  )
}

const STATUSES = ['2xx', '3xx', '4xx', '5xx', 'error']

function Options({
  draft,
  edit,
  params,
  setParams,
}: {
  draft: Scratch
  edit: (change: Partial<Scratch>) => void
  params: Record<string, string>
  setParams: (p: Record<string, string>) => void
}) {
  const list = draft.params ?? []
  const trigger = draft.trigger ?? { on: false }
  const match = trigger.match ?? {}
  const param = (i: number, change: object) => edit({ params: list.map((p, n) => (n === i ? { ...p, ...change } : p)) })
  const setTrigger = (change: Partial<NonNullable<Scratch['trigger']>>) => edit({ trigger: { ...trigger, ...change } })
  const setMatch = (change: object) => {
    // Empty fields are left out, as the server does, so that nothing counts as a change.
    const m = Object.fromEntries(Object.entries({ ...match, ...change }).filter(([, v]) => v))
    setTrigger({ match: Object.keys(m).length ? m : undefined })
  }
  return (
    <>
      {list.length > 0 && (
        <section className="ai-card">
          <h3>Values for the next run</h3>
          {list.map((p, i) => (
            <label key={i} className="field">
              <span>
                {p.name || '…'}
                {p.required && ' (required)'}
              </span>
              <input value={params[p.name] ?? ''} placeholder={p.description} onChange={(e) => setParams({ ...params, [p.name]: e.target.value })} />
            </label>
          ))}
        </section>
      )}
      <section className="ai-card">
        <h3>About</h3>
        <label className="field">
          <span>Description</span>
          <textarea rows={3} maxLength={300} value={draft.description ?? ''} onChange={(e) => edit({ description: e.target.value })} placeholder="What it does and what it prints" />
        </label>
        <label className="check ai-check">
          <input type="checkbox" checked={!!draft.tool} onChange={(e) => edit({ tool: e.target.checked })} />
          Offer it to the AI as a tool
        </label>
        <p className="muted small">The AI sees the description and the parameters. Each run waits for your approval, unless you allowed running scripts in advance.</p>
        <label className="field">
          <span>Time limit (seconds)</span>
          <input type="number" min={1} max={86400} placeholder="600" value={draft.timeout || ''} onChange={(e) => edit({ timeout: Number(e.target.value) || undefined })} />
        </label>
      </section>
      <section className="ai-card">
        <h3>Parameters</h3>
        {list.map((p, i) => (
          <div key={i} className="scratch-param">
            <div className="ai-input-row">
              <input className="mono" aria-label={`Name of parameter ${i + 1}`} placeholder="name" value={p.name} onChange={(e) => param(i, { name: e.target.value.toLowerCase() })} />
              <label className="check">
                <input type="checkbox" checked={!!p.required} onChange={(e) => param(i, { required: e.target.checked })} />
                Required
              </label>
              <button className="btn icon" aria-label={`Remove parameter ${p.name || i + 1}`} onClick={() => edit({ params: list.filter((_, n) => n !== i) })}>
                ✕
              </button>
            </div>
            <input aria-label={`Description of parameter ${i + 1}`} placeholder="What it is" value={p.description ?? ''} onChange={(e) => param(i, { description: e.target.value })} />
            {p.name && <span className="muted small mono">$PARAM_{p.name.toUpperCase()}</span>}
          </div>
        ))}
        <button className="btn small" disabled={list.length >= 10} onClick={() => edit({ params: [...list, { name: '' }] })}>
          Add parameter
        </button>
      </section>
      <section className="ai-card">
        <h3>Run by itself</h3>
        <label className="check ai-check">
          <input type="checkbox" checked={trigger.on} onChange={(e) => setTrigger({ on: e.target.checked })} />
          On, while ProxyScope runs
        </label>
        <label className="field">
          <span>Every</span>
          <input placeholder="e.g. 30s, 15m, 2h; empty = not regularly" value={trigger.every ?? ''} onChange={(e) => setTrigger({ every: e.target.value.trim() || undefined })} />
        </label>
        <label className="field">
          <span>When traffic matches: URL (regular expression)</span>
          <input className="mono" placeholder="/login\b" value={match.url ?? ''} onChange={(e) => setMatch({ url: e.target.value })} />
        </label>
        <label className="field">
          <span>Host contains</span>
          <input value={match.host ?? ''} onChange={(e) => setMatch({ host: e.target.value })} />
        </label>
        <label className="field">
          <span>Method</span>
          <input placeholder="Any" value={match.method ?? ''} onChange={(e) => setMatch({ method: e.target.value.toUpperCase() })} />
        </label>
        <label className="field">
          <span>Status</span>
          <select value={match.status ?? ''} onChange={(e) => setMatch({ status: e.target.value })}>
            <option value="">Any</option>
            {STATUSES.map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        </label>
        <label className="field">
          <span>Content type contains</span>
          <input placeholder="json" value={match.type ?? ''} onChange={(e) => setMatch({ type: e.target.value })} />
        </label>
        <p className="muted small">All given fields must match. The IDs are in $PROXYSCOPE_EXCHANGES. Requests the script itself sends through ProxyScope can match too: keep the filter narrow.</p>
      </section>
    </>
  )
}
