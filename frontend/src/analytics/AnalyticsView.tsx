import { useEffect, useMemo, useRef, useState } from 'react'
import { api } from '../api'
import type { Analytics, AnalyticsHostTech, AnalyticsNode, AnalyticsParam, AnalyticsTech, Filter } from '../api'
import { formatBytes } from '../format'

interface Props {
  session: string
  filter: Filter
  /** Opens the Traffic tab with these filter fields applied. */
  onShow: (patch: Partial<Filter>) => void
  /** Resets the Traffic tab filters. */
  onClearFilter: () => void
}

/** One drill-down level. A later step overrides the same filter field of an earlier one. */
interface Step {
  label: string
  patch: Partial<Filter>
  domain?: string
}

type Drill = (label: string, patch: Partial<Filter>, domain?: string) => void

const SCAN_KEY = 'proxyscope.analytics.scan'
// Speed depends on body sizes and disk; these are rough feelings, not promises.
const SCAN_PRESETS: [string, string][] = [
  ['1000', '1,000 · fast'],
  ['3000', '3,000 · default, a few seconds'],
  ['10000', '10,000 · slower, stretch your legs'],
  ['50000', '50,000 · take a breather'],
  ['all', 'All · go make a tea'],
]
const DEFAULT_SCAN = '3000'

function loadScan(): string {
  try {
    return validScan(localStorage.getItem(SCAN_KEY) ?? '') ?? DEFAULT_SCAN
  } catch {
    return DEFAULT_SCAN
  }
}

/** Normalizes a scan limit: a positive whole number or "all"; null when invalid. */
function validScan(v: string): string | null {
  const t = v.trim().toLowerCase().replace(/[,\s_]/g, '')
  if (t === 'all') return 'all'
  return /^[1-9]\d{0,8}$/.test(t) ? t : null
}

/** The server marks values cut at 200 chars with "…"; searching the kept prefix still matches. */
const untrunc = (v: string) => v.replace(/…$/, '')

export default function AnalyticsView({ session, filter, onShow, onClearFilter }: Props) {
  const [steps, setSteps] = useState<Step[]>([])
  const [data, setData] = useState<Analytics | null>(null)
  const [error, setError] = useState('')
  const [reload, setReload] = useState(0)
  const [scan, setScan] = useState(loadScan)
  const refreshNext = useRef(false)

  const domain = steps.findLast((s) => s.domain)?.domain ?? ''
  const patch = useMemo(() => Object.assign({}, ...steps.map((s) => s.patch)) as Partial<Filter>, [steps])
  const eff = useMemo(() => ({ ...filter, ...patch }), [filter, patch])
  const drill: Drill = (label, patch, domain) => setSteps((s) => [...s, { label, patch, domain }])
  // domain filtering here is exact-or-subdomain; Traffic's host filter is a substring, close enough.
  const showInTraffic = () => onShow(domain && !patch.host ? { ...patch, host: domain } : patch)

  const key = JSON.stringify([session, eff, domain, scan, reload])
  const [loadedKey, setLoadedKey] = useState('')
  const loading = loadedKey !== key

  useEffect(() => {
    const ac = new AbortController()
    const refresh = refreshNext.current
    refreshNext.current = false
    api
      .analytics(session, eff, domain, scan, refresh, ac.signal)
      .then((d) => {
        setData(d)
        setError('')
      })
      .catch((e) => !ac.signal.aborted && setError(String(e.message ?? e)))
      .finally(() => !ac.signal.aborted && setLoadedKey(key))
    return () => ac.abort()
  }, [session, eff, domain, scan, key])

  const activeFilters = Object.entries(filter).filter(([k, v]) => k !== 'body' && v).length
  const bytes = data?.mime.reduce((n, m) => n + m.bytes, 0) ?? 0

  return (
    <div className="main analytics">
      <DomainSidebar
        data={data}
        domain={domain}
        onScope={(name, parent) =>
          setSteps([...(parent ? [{ label: parent, patch: {}, domain: parent }] : []), ...(name ? [{ label: name, patch: {}, domain: name }] : [])])
        }
      />

      <div className="an-body">
        <div className="an-head">
          <nav className="an-crumbs" aria-label="Analytics scope">
            {steps.length > 0 && (
              <button className="btn small" onClick={() => setSteps((s) => s.slice(0, -1))} title="Back one level">
                ← Back
              </button>
            )}
            <button className={steps.length ? 'link-btn' : 'an-crumb-on'} onClick={() => setSteps([])}>
              All domains
            </button>
            {steps.map((st, i) => (
              <span key={i} className="an-crumbs">
                <span aria-hidden>›</span>
                {i === steps.length - 1 ? (
                  <span className="an-crumb-on mono">{st.label}</span>
                ) : (
                  <button className="link-btn mono" onClick={() => setSteps((s) => s.slice(0, i + 1))}>
                    {st.label}
                  </button>
                )}
              </span>
            ))}
          </nav>
          <span className="spacer" />
          {activeFilters > 0 && (
            <button className="pill" onClick={onClearFilter} title="Analytics also use the filters set on the Traffic tab. Click to clear them.">
              {activeFilters} traffic filter{activeFilters > 1 ? 's' : ''} ×
            </button>
          )}
          <button className="btn small" onClick={showInTraffic} title="Open the current view in the Traffic tab">
            Traffic →
          </button>
          <ScanLimit
            value={scan}
            onChange={(v) => {
              setScan(v)
              try {
                localStorage.setItem(SCAN_KEY, v)
              } catch {
                /* not remembered, still applied */
              }
            }}
          />
          <button
            className="btn small"
            onClick={() => {
              refreshNext.current = true
              setReload((n) => n + 1)
            }}
            disabled={loading}
            title="Rebuild the report from the capture"
          >
            {loading ? 'Analyzing…' : '↻ Refresh'}
          </button>
        </div>

        {error && <div className="notice err banner">{error}</div>}
        {data && (
          <p className="an-note an-meta">
            {data.cached ? 'Saved result' : 'Generated'} {new Date(data.generatedAt).toLocaleTimeString()} · read {data.bodyScanned.toLocaleString()} request bodies (for Body parameters) and {data.techScanned.toLocaleString()} responses (for Technologies),{' '}
            {data.limit ? `up to ${data.limit.toLocaleString()} each` : 'no limit'}. Counts, hosts, GET parameters and the site tree always cover every exchange.
            {data.cached && ' · this session is no longer live, so the result is kept until you press Refresh'}
            {loading && scan === 'all' && ' · scanning everything, this can take a while; it keeps running if you switch tabs'}
          </p>
        )}
        {!data && !error && <div className="empty">Loading analytics…</div>}
        {data && data.total === 0 && <div className="empty">No exchanges match. Capture some traffic or loosen the filters.</div>}
        {data && data.total > 0 && (
          <div className={`an-content${loading ? ' an-stale' : ''}`}>
            <div className="an-stats">
              <Stat label="Exchanges" value={data.total.toLocaleString()} />
              <Stat label="Hosts" value={data.tree.length.toLocaleString()} />
              <Stat label="GET params" value={data.getParams.length.toLocaleString()} />
              <Stat label="Body params" value={data.postParams.length.toLocaleString()} />
              <Stat label="Response data" value={formatBytes(bytes)} />
            </div>

            <div className="an-grid">
              <TechCard hosts={data.tech} skipped={data.techSkipped} onDrill={drill} />
              <SiteTree tree={data.tree} scoped={!!domain} onDrill={drill} />

              <Params
                title="GET parameters"
                params={data.getParams}
                onName={(name) => drill(`${name}=`, { q: `${name}=` })}
                onValue={(name, v) => drill(`${name}=${v}`, { q: `${name}=${untrunc(v)}` })}
              />
              <Params
                title="Body parameters"
                note={
                  `${data.bodyScanned.toLocaleString()} request bodies scanned` +
                  (data.bodySkipped ? ` · ${data.bodySkipped.toLocaleString()} older skipped, raise "Items to scan" to include them` : '')
                }
                params={data.postParams}
                onName={(name) => drill(name, { q: name.replace(/\[\]/g, '').split('.').pop() ?? name, body: true })}
                onValue={(name, v) => drill(`${name}: ${v}`, { q: untrunc(v), body: true })}
              />
              <MimeCard mime={data.mime} onDrill={drill} />
            </div>
          </div>
        )}
      </div>
    </div>
  )
}

/** Scan limit picker: presets or any whole number, or "all". */
function ScanLimit({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const preset = SCAN_PRESETS.some(([v]) => v === value)
  const [custom, setCustom] = useState(!preset)
  const [text, setText] = useState(preset ? '' : value)
  const apply = () => {
    const v = validScan(text)
    if (v && v !== value) onChange(v)
    else if (!v) setText(preset ? '' : value)
  }
  return (
    <span className="an-scan">
      <label className="muted small" htmlFor="an-scan-select">
        Items to scan
      </label>
      <span className="an-help">
        <button type="button" className="an-help-btn" aria-label="What does Items to scan mean?" aria-describedby="an-scan-help">
          ?
        </button>
        <span role="tooltip" id="an-scan-help" className="an-help-pop">
          <strong>Items to scan</strong>
          <span>How many request bodies and responses are read from the capture file.</span>
          <span>Request bodies feed Body parameters; responses feed Technologies.</span>
          <span>Counts, hosts, GET parameters, content types and the site tree always cover every exchange.</span>
          <span>Higher numbers find more but take longer. Sessions that are no longer live keep the result, so you only wait once.</span>
        </span>
      </span>
      <select
        id="an-scan-select"
        value={custom ? 'custom' : value}
        onChange={(e) => {
          const v = e.target.value
          setCustom(v === 'custom')
          if (v !== 'custom') onChange(v)
        }}
      >
        {SCAN_PRESETS.map(([v, label]) => (
          <option key={v} value={v}>
            {label}
          </option>
        ))}
        <option value="custom">{!preset ? `Custom · ${Number(value).toLocaleString()}` : 'Custom…'}</option>
      </select>
      {custom && (
        <input
          className="an-search"
          inputMode="numeric"
          placeholder="e.g. 20000"
          value={text}
          autoFocus={preset}
          onChange={(e) => setText(e.target.value)}
          onBlur={apply}
          onKeyDown={(e) => e.key === 'Enter' && apply()}
          aria-label="Custom number of items to scan"
          aria-invalid={text !== '' && validScan(text) === null}
        />
      )}
    </span>
  )
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="an-stat">
      <div className="an-stat-value">{value}</div>
      <div className="an-stat-label">{label}</div>
    </div>
  )
}

/** Copies lines (no counts) to the clipboard, one per line. */
function CopyButton({ lines, what }: { lines: () => string[]; what: string }) {
  const [state, setState] = useState<'' | 'ok' | 'err'>('')
  const copy = () => {
    navigator.clipboard.writeText(lines().join('\n')).then(
      () => setState('ok'),
      () => setState('err'),
    )
    setTimeout(() => setState(''), 1200)
  }
  return (
    <button className="btn small" onClick={copy} title={`Copy ${what} to the clipboard, one per line`}>
      {state === 'ok' ? 'Copied' : state === 'err' ? 'Copy failed' : 'Copy'}
    </button>
  )
}

function Bar({ value, max }: { value: number; max: number }) {
  return (
    <span className="an-bar" aria-hidden>
      <span style={{ width: `${max ? Math.max(2, (value / max) * 100) : 0}%` }} />
    </span>
  )
}

function DomainSidebar({
  data,
  domain,
  onScope,
}: {
  data: Analytics | null
  domain: string
  onScope: (d: string, parent?: string) => void
}) {
  const [q, setQ] = useState('')
  const [open, setOpen] = useState<ReadonlySet<string>>(() => new Set())
  const needle = q.toLowerCase()
  const domains = (data?.domains ?? []).filter((d) => !needle || d.hosts.some((h) => h.name.includes(needle)))
  const toggle = (name: string) =>
    setOpen((s) => {
      const n = new Set(s)
      if (!n.delete(name)) n.add(name)
      return n
    })

  return (
    <aside className="an-side">
      <div className="an-side-head">
        <span className="an-side-title">Domains</span>
        <span className="muted small">{data?.domains.length ?? 0}</span>
        <span className="spacer" />
        <CopyButton what="hosts" lines={() => domains.flatMap((d) => d.hosts.map((h) => h.name).filter((h) => !needle || h.includes(needle)))} />
      </div>
      <input className="an-search" placeholder="Search hosts" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search hosts" />
      <ul className="an-domains">
        <li>
          <button className={`an-row${domain === '' ? ' on' : ''}`} onClick={() => onScope('')}>
            <span className="an-caret" />
            <span className="an-name">All domains</span>
          </button>
        </li>
        {domains.map((d) => {
          const expanded = open.has(d.name) || !!needle || d.hosts.some((h) => h.name === domain)
          const multi = d.hosts.length > 1 || d.hosts[0]?.name !== d.name
          return (
            <li key={d.name}>
              <div className={`an-row${d.name === domain ? ' on' : ''}`}>
                {multi ? (
                  <button
                    className="an-caret"
                    aria-expanded={expanded}
                    aria-label={`Show hosts of ${d.name}`}
                    onClick={() => toggle(d.name)}
                  >
                    {expanded ? '▾' : '▸'}
                  </button>
                ) : (
                  <span className="an-caret" />
                )}
                <button className="an-name" onClick={() => onScope(d.name)} title={`Scope to ${d.name}`}>
                  {d.name}
                </button>
                <span className="an-count">{d.count}</span>
              </div>
              {multi && expanded && (
                <ul>
                  {d.hosts
                    .filter((h) => !needle || h.name.includes(needle))
                    .map((h) => (
                      <li key={h.name}>
                        <div className={`an-row an-sub${h.name === domain ? ' on' : ''}`}>
                          <span className="an-caret" />
                          <button className="an-name" onClick={() => onScope(h.name, h.name === d.name ? undefined : d.name)} title={`Scope to ${h.name}`}>
                            {h.name.endsWith('.' + d.name) ? (
                              <>
                                {h.name.slice(0, -d.name.length - 1)}
                                <span className="muted">.{d.name}</span>
                              </>
                            ) : (
                              h.name
                            )}
                          </button>
                          <span className="an-count">{h.count}</span>
                        </div>
                      </li>
                    ))}
                </ul>
              )}
            </li>
          )
        })}
      </ul>
    </aside>
  )
}

function MimeCard({ mime, onDrill }: { mime: Analytics['mime']; onDrill: Drill }) {
  const max = mime[0]?.count ?? 0
  return (
    <section className="an-card">
      <header className="an-card-head">
        <h3>MIME types</h3>
        <span className="muted small">{mime.length}</span>
      </header>
      <div className="an-scroll">
        <table className="an-table">
          <thead>
            <tr>
              <th>Type</th>
              <th className="an-num">Count</th>
              <th className="an-num">Bytes</th>
            </tr>
          </thead>
          <tbody>
            {mime.map((m) => (
              <tr key={m.type}>
                <td>
                  <div className="an-cell-name">
                    {m.type === '(none)' ? (
                      <span className="muted">(none)</span>
                    ) : (
                      <button className="link-btn mono" onClick={() => onDrill(m.type, { type: m.type })} title="Drill into this type">
                        {m.type}
                      </button>
                    )}
                    <Bar value={m.count} max={max} />
                  </div>
                </td>
                <td className="an-num">{m.count.toLocaleString()}</td>
                <td className="an-num muted">{formatBytes(m.bytes)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}

function Params({
  title,
  note,
  params,
  onName,
  onValue,
}: {
  title: string
  note?: string
  params: AnalyticsParam[]
  onName: (name: string) => void
  onValue: (name: string, value: string) => void
}) {
  const [q, setQ] = useState('')
  const [open, setOpen] = useState<string | null>(null)
  const shown = q ? params.filter((p) => p.name.toLowerCase().includes(q.toLowerCase())) : params
  const max = params[0]?.count ?? 0
  return (
    <section className="an-card">
      <header className="an-card-head">
        <h3>{title}</h3>
        <span className="muted small">{params.length}</span>
        <span className="spacer" />
        {params.length > 0 && (
          <input
            className="an-search"
            placeholder="Filter"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            aria-label={`Filter ${title}`}
          />
        )}
        {params.length > 0 && <CopyButton what="parameter names" lines={() => shown.map((p) => p.name)} />}
      </header>
      {note && <p className="an-note">{note}</p>}
      {params.length === 0 ? (
        <p className="an-note">None seen.</p>
      ) : (
        <div className="an-scroll">
          <table className="an-table">
            <thead>
              <tr>
                <th>Name</th>
                <th className="an-num">Count</th>
                <th className="an-num">Distinct</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((p) => {
                const expanded = open === p.name
                return [
                  <tr key={p.name} className={`an-click${expanded ? ' on' : ''}`} onClick={() => setOpen(expanded ? null : p.name)}>
                    <td>
                      <div className="an-cell-name">
                        <span className="an-caret" aria-hidden>
                          {expanded ? '▾' : '▸'}
                        </span>
                        <button
                          className="link-btn mono"
                          aria-expanded={expanded}
                          onClick={(e) => {
                            e.stopPropagation()
                            setOpen(expanded ? null : p.name)
                          }}
                        >
                          {p.name}
                        </button>
                        <Bar value={p.count} max={max} />
                      </div>
                    </td>
                    <td className="an-num">{p.count.toLocaleString()}</td>
                    <td className="an-num muted">{p.distinct >= 1000 ? '1000+' : p.distinct.toLocaleString()}</td>
                  </tr>,
                  expanded && (
                    <tr key={p.name + ' values'} className="an-values-row">
                      <td colSpan={3}>
                        <div className="an-values">
                          {p.values.map((v) => (
                            <button key={v.name} className="an-value" onClick={() => onValue(p.name, v.name)} title="Drill into this value">
                              <span className="mono">{v.name === '' ? '(empty)' : v.name}</span>
                              <span className="an-value-count">{v.count}</span>
                            </button>
                          ))}
                        </div>
                        <button className="btn small" onClick={() => onName(p.name)}>
                          Drill into all {p.count.toLocaleString()} ↓
                        </button>
                      </td>
                    </tr>
                  ),
                ]
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}

interface TreeRow {
  node: AnalyticsNode
  key: string
  host: string
  path: string
  depth: number
}

// shortcut: renders at most this many rows; virtualize if huge trees matter.
const MAX_ROWS = 3000

/** Keys (host + path) of every node under n that has children. */
function branchKeys(n: AnalyticsNode, key: string, out: string[]) {
  if (!n.children?.length) return
  out.push(key)
  for (const c of n.children) branchKeys(c, `${key}/${c.name}`, out)
}

/** host and host/path of every node in the tree, whatever is expanded, keeping those matching needle. */
function treeLines(tree: AnalyticsNode[], needle: string): string[] {
  const out: string[] = []
  const walk = (n: AnalyticsNode, key: string) => {
    if (!needle || key.toLowerCase().includes(needle)) out.push(key)
    for (const c of n.children ?? []) walk(c, `${key}/${c.name}`)
  }
  for (const n of tree) walk(n, n.name)
  return out
}

function SiteTree({ tree, scoped, onDrill }: { tree: AnalyticsNode[]; scoped: boolean; onDrill: Drill }) {
  const [open, setOpen] = useState<ReadonlySet<string>>(() => new Set())
  const [q, setQ] = useState('')
  const needle = q.toLowerCase()

  const rows = useMemo(() => {
    const out: TreeRow[] = []
    // Returns whether n or a descendant matches the search.
    const walk = (n: AnalyticsNode, host: string, path: string, depth: number, into: TreeRow[]): boolean => {
      const key = host + path
      const self = !needle || key.toLowerCase().includes(needle)
      const kids: TreeRow[] = []
      let childHit = false
      if (n.children && (needle || open.has(key))) {
        for (const c of n.children) childHit = walk(c, host, `${path}/${c.name}`, depth + 1, kids) || childHit
      }
      if (!self && !childHit) return false
      into.push({ node: n, key, host, path, depth })
      if (needle ? childHit : open.has(key)) into.push(...kids)
      return true
    }
    for (const n of tree) walk(n, n.name, '', 0, out)
    return out
  }, [tree, open, needle])

  const setMany = (keys: string[], on: boolean) =>
    setOpen((s) => {
      const n = new Set(s)
      for (const k of keys) {
        if (on) n.add(k)
        else n.delete(k)
      }
      return n
    })
  const allKeys = (nodes: AnalyticsNode[]) => {
    const keys: string[] = []
    for (const n of nodes) branchKeys(n, n.name, keys)
    return keys
  }
  const toggle = (k: string) => setMany([k], !open.has(k))
  const drillRow = (r: TreeRow) => onDrill(r.host + r.path, r.path ? { q: r.path } : {}, r.host)

  return (
    <section className="an-card an-wide">
      <header className="an-card-head">
        <h3>Site tree</h3>
        <span className="muted small">
          {tree.length} host{tree.length === 1 ? '' : 's'}
        </span>
        <span className="spacer" />
        <input
          className="an-search"
          placeholder="Search paths"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          aria-label="Search site tree"
        />
        <button
          className="btn small"
          onClick={() => setMany(allKeys(tree), true)}
          title={scoped ? 'Expand the whole tree of this domain' : 'Expand every host'}
        >
          Expand all
        </button>
        <button className="btn small" onClick={() => setOpen(new Set())}>
          Collapse all
        </button>
        <CopyButton what="every host and path in the tree" lines={() => treeLines(tree, needle)} />
      </header>
      <div className="an-tree" role="tree">
        {rows.slice(0, MAX_ROWS).map((r) => {
          const branch = !!r.node.children?.length
          const expanded = needle ? branch : open.has(r.key)
          return (
            <div
              key={r.key}
              className={`an-tree-row${r.depth === 0 ? ' an-tree-host' : ''}`}
              role="treeitem"
              aria-expanded={branch ? expanded : undefined}
              style={{ paddingLeft: 8 + r.depth * 18 }}
            >
              {branch ? (
                <button
                  className="an-caret"
                  onClick={() => toggle(r.key)}
                  aria-label={expanded ? 'Collapse' : 'Expand'}
                  disabled={!!needle}
                >
                  {expanded ? '▾' : '▸'}
                </button>
              ) : (
                <span className="an-caret an-dot" aria-hidden>
                  ·
                </span>
              )}
              <button className="an-name mono" onClick={() => (branch && !needle ? toggle(r.key) : drillRow(r))}>
                {r.depth === 0 ? r.node.name : `/${r.node.name}`}
              </button>
              <span className="an-tree-actions">
                {branch && (
                  <button
                    className="link-btn small"
                    onClick={() => {
                      const keys: string[] = []
                      branchKeys(r.node, r.key, keys)
                      setMany(keys, true)
                    }}
                    title="Expand everything below"
                  >
                    expand all
                  </button>
                )}
                <button className="link-btn small" onClick={() => drillRow(r)} title="Drill into this host or path">
                  drill ↓
                </button>
              </span>
              <span className="an-count">{r.node.count.toLocaleString()}</span>
            </div>
          )
        })}
        {rows.length > MAX_ROWS && (
          <p className="an-note">
            Showing {MAX_ROWS.toLocaleString()} of {rows.length.toLocaleString()} rows. Search or scope to narrow it down.
          </p>
        )}
        {rows.length === 0 && <p className="an-note">No paths match.</p>}
      </div>
    </section>
  )
}

/** Display order; categories not listed sort after these, alphabetically. */
const TECH_ORDER = ['Auth warning', 'Debug', 'Web server', 'OS', 'Language', 'Framework', 'CMS', 'Auth', 'Identity provider', 'App server', 'CDN', 'WAF', 'Hosting', 'Load balancer', 'Proxy', 'Cache', 'JS library']
/** Categories that point at a likely security issue. */
const WARN = new Set(['Auth warning', 'Debug'])
const techRank = (c: string) => {
  const i = TECH_ORDER.indexOf(c)
  return i < 0 ? TECH_ORDER.length : i
}
const byCategory = (a: AnalyticsTech, b: AnalyticsTech) =>
  techRank(a.category) - techRank(b.category) || a.category.localeCompare(b.category) || a.name.localeCompare(b.name)
const techLabel = (t: AnalyticsTech) => (t.versions.length ? `${t.name} ${t.versions.join(', ')}` : t.name)

function TechCard({ hosts, skipped, onDrill }: { hosts: AnalyticsHostTech[]; skipped: number; onDrill: Drill }) {
  const [q, setQ] = useState('')
  const [open, setOpen] = useState<ReadonlySet<string>>(() => new Set())
  const needle = q.toLowerCase()
  const shown = hosts.filter(
    (h) => h.tech.length > 0 && (!needle || h.host.includes(needle) || h.tech.some((t) => `${t.category} ${techLabel(t)}`.toLowerCase().includes(needle))),
  )
  const toggle = (host: string) =>
    setOpen((s) => {
      const n = new Set(s)
      if (!n.delete(host)) n.add(host)
      return n
    })

  return (
    <section className="an-card an-wide">
      <header className="an-card-head">
        <h3>Technologies</h3>
        <span className="muted small">
          {shown.length} host{shown.length === 1 ? '' : 's'}
        </span>
        <span className="spacer" />
        <input className="an-search" placeholder="Filter hosts or tech" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Filter technologies" />
        <CopyButton what="host, category and technology lines" lines={() => shown.flatMap((h) => [...h.tech].sort(byCategory).map((t) => `${h.host}\t${t.category}\t${techLabel(t)}`))} />
      </header>
      <p className="an-note">
        Passively fingerprinted from request and response headers, cookies, tokens and bodies, newest first and spread evenly across hosts, auth-related requests first. Secrets in evidence are masked. Dashed entries are inferred, not seen directly.
        {skipped > 0 && ` ${skipped.toLocaleString()} responses skipped, raise "Items to scan" to include them.`}
      </p>
      {shown.length === 0 ? (
        <p className="an-note">Nothing identified{needle ? ' matching the filter' : ''}.</p>
      ) : (
        <div className="an-scroll">
          <table className="an-table">
            <thead>
              <tr>
                <th style={{ width: '28%' }}>Host</th>
                <th>Technologies</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((h) => {
                const expanded = open.has(h.host) || shown.length === 1
                const tech = [...h.tech].sort(byCategory)
                return [
                  <tr key={h.host} className={`an-click${expanded ? ' on' : ''}`} onClick={() => toggle(h.host)}>
                    <td>
                      <div className="an-cell-name">
                        <span className="an-caret" aria-hidden>
                          {expanded ? '▾' : '▸'}
                        </span>
                        <button
                          className="link-btn mono"
                          aria-expanded={expanded}
                          onClick={(e) => {
                            e.stopPropagation()
                            toggle(h.host)
                          }}
                        >
                          {h.host}
                        </button>
                      </div>
                    </td>
                    <td>
                      <div className="an-techs">
                        {tech.map((t) => (
                          <span key={t.category + t.name} className={`an-tech${t.implied ? ' implied' : ''}${WARN.has(t.category) ? ' warn' : ''}`} title={`${t.category}: ${t.evidence}`}>
                            <span className="an-tech-cat">{t.category}</span>
                            {techLabel(t)}
                          </span>
                        ))}
                      </div>
                    </td>
                  </tr>,
                  expanded && (
                    <tr key={h.host + ' detail'} className="an-values-row">
                      <td colSpan={2}>
                        <table className="an-table an-tech-detail">
                          <thead>
                            <tr>
                              <th style={{ width: 110 }}>Category</th>
                              <th style={{ width: '22%' }}>Technology</th>
                              <th style={{ width: '14%' }}>Version</th>
                              <th className="an-num">Seen</th>
                              <th>Evidence</th>
                            </tr>
                          </thead>
                          <tbody>
                            {tech.map((t) => (
                              <tr key={t.category + t.name} className={t.implied ? 'muted' : undefined}>
                                <td>{t.category}</td>
                                <td>{t.name}</td>
                                <td className="mono">{t.versions.join(', ') || '—'}</td>
                                <td className="an-num">{t.implied ? 'inferred' : `${t.count}/${h.scanned}`}</td>
                                <td className="mono an-evidence" title={t.evidence}>
                                  {t.evidence}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                        <button className="btn small" onClick={() => onDrill(h.host, {}, h.host)}>
                          Scope to {h.host} ↓
                        </button>
                      </td>
                    </tr>
                  ),
                ]
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}
