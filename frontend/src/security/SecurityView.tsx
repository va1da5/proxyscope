import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, SEVERITIES } from '../api'
import type { ScanAction, SecurityIssue, SecurityReport, SecurityRule, SecuritySettings, Severity } from '../api'
import type { AIAttachment } from '../ai/AIView'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { LoadState } from '../components/LoadState'
import { ActiveSettingsDialog } from './ActiveSettingsDialog'

interface Props {
  session: string
  /** Shows an exchange of this session in the Traffic tab. */
  onOpenExchange: (id: number) => void
  /** Attaches a finding to the assistant's chat. */
  onAskAI: (a: AIAttachment) => void
}

const POLL_MS = 1000
const rank = (s: Severity) => SEVERITIES.length - SEVERITIES.indexOf(s)
// Component findings differ per component (own advisories and severity), so they don't merge by rule.
const PER_COMPONENT = new Set(['vulnerable-component', 'eol-component'])

/** One issue type: a rule's findings across hosts and endpoints. */
interface IssueGroup {
  key: string
  rule: string
  title: string
  severity: Severity
  items: SecurityIssue[]
  count: number
}

function groupIssues(list: SecurityIssue[]): IssueGroup[] {
  const m = new Map<string, IssueGroup>()
  for (const is of list) {
    const key = PER_COMPONENT.has(is.rule) ? `${is.rule}|${is.where}` : is.rule
    let g = m.get(key)
    if (!g) {
      g = { key, rule: is.rule, title: is.title, severity: is.severity, items: [], count: 0 }
      m.set(key, g)
    }
    g.items.push(is)
    g.count += is.count
    if (rank(is.severity) > rank(g.severity)) g.severity = is.severity
  }
  // Stable: within a severity, keep the server's order (rule, then key).
  return [...m.values()].sort((a, b) => rank(b.severity) - rank(a.severity))
}

const location = (is: SecurityIssue) => is.host + (is.path ? ` ${is.method} ${is.path}` : '')
const plural = (n: number, one: string, many = one + 's') => `${n.toLocaleString()} ${n === 1 ? one : many}`

export default function SecurityView({ session, onOpenExchange, onAskAI }: Props) {
  const [rep, setRep] = useState<SecurityReport | null>(null)
  const [error, setError] = useState('')
  const [sev, setSev] = useState<Severity | ''>('')
  const [query, setQuery] = useState('')
  const [showSuppressed, setShowSuppressed] = useState(false)
  const [open, setOpen] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [settingsOpen, setSettingsOpen] = useState(false)
  const [targets, setTargets] = useState<string[]>([])
  const [workers, setWorkers] = useState(1)
  const [confirmActive, setConfirmActive] = useState<ScanAction | null>(null)

  const load = useCallback(() => {
    api.security(session).then(
      (r) => {
        setRep(r)
        setError('')
      },
      (e: Error) => setError(e.message),
    )
    api.securitySettings().then(
      (s) => {
        setTargets(s.active?.targets ?? [])
        setWorkers(s.workers || 1)
      },
      () => {},
    )
  }, [session])

  useEffect(load, [load])

  // Poll while a scan runs; findings are saved on the server, so leaving the tab loses nothing.
  const running = rep?.state === 'running' || rep?.state === 'matching'
  useEffect(() => {
    if (!running) return
    const t = setInterval(load, POLL_MS)
    return () => clearInterval(t)
  }, [running, load])

  const act = (a: ScanAction) => {
    setBusy(true)
    api
      .securityAction(session, a)
      .then(setRep, (e: Error) => setError(e.message))
      .finally(() => setBusy(false))
  }

  const changeWorkers = async (n: number) => {
    setWorkers(n)
    try {
      const s = await api.securitySettings()
      await api.setSecuritySettings({ ...s, workers: n })
    } catch (e) {
      setError((e as Error).message)
    }
  }

  /** host: suppress on that host; '': everywhere; null: unsuppress (removes entries covering this issue). */
  const changeSuppression = async (is: SecurityIssue, host: string | null) => {
    try {
      const s: SecuritySettings = await api.securitySettings()
      const covers = (x: { rule: string; host?: string }) => x.rule === is.rule && (!x.host || x.host.toLowerCase() === is.host.toLowerCase())
      const rest = (s.suppress ?? []).filter((x) => !covers(x))
      s.suppress = host === null ? rest : [...rest, host ? { rule: is.rule, host } : { rule: is.rule }]
      await api.setSecuritySettings(s)
      load()
    } catch (e) {
      setError((e as Error).message)
    }
  }

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase()
    return (rep?.issues ?? []).filter(
      (i) =>
        (showSuppressed || !i.suppressed) &&
        (!q || [i.title, i.rule, i.host, i.path ?? '', i.where ?? ''].some((v) => v.toLowerCase().includes(q))),
    )
  }, [rep, query, showSuppressed])
  const allGroups = useMemo(() => groupIssues(visible), [visible])
  const groups = sev ? allGroups.filter((g) => g.severity === sev) : allGroups
  const counts = useMemo(() => {
    const c: Partial<Record<Severity, number>> = {}
    for (const g of allGroups) if (g.items.some((i) => !i.suppressed)) c[g.severity] = (c[g.severity] ?? 0) + 1
    return c
  }, [allGroups])
  const suppressed = rep?.issues.filter((i) => i.suppressed).length ?? 0

  if (!rep) {
    return <LoadState error={error} onRetry={load} />
  }
  const active = rep.mode === 'active'
  const scanning = rep.state === 'running' || rep.state === 'paused' || rep.state === 'matching'
  const controls = (
    <>
      {rep.state === 'running' && (
        <button className="btn small" onClick={() => act('pause')} disabled={busy}>
          ❚❚ Pause
        </button>
      )}
      {rep.state === 'paused' && (
        <button className="btn small primary" onClick={() => act('resume')} disabled={busy}>
          ▶ Resume
        </button>
      )}
      <button className="btn small" onClick={() => act('stop')} disabled={busy}>
        Stop
      </button>
    </>
  )

  return (
    <div className="main sec">
      <div className="sec-scans">
        <section className="sec-card" aria-label="Passive scan">
          <div className="sec-card-head">
            <h3>Passive scan</h3>
            <span className="muted small">reads the capture, sends nothing</span>
          </div>
          <div className="sec-card-body">
            <span className="small" role="status">
              {scanning && !active
                ? rep.state === 'matching'
                  ? `Checking ${plural(rep.components, 'component')} against vulnerability data…`
                  : `${rep.state === 'paused' ? 'Paused' : 'Scanning'} · ${rep.scanned.toLocaleString()} of ${rep.total.toLocaleString()}`
                : rep.scanned === 0
                  ? `Not scanned yet · ${plural(rep.captured, 'exchange')} captured`
                  : `${plural(rep.captured - rep.pending, 'exchange')} scanned · ${plural(rep.components, 'versioned component')}`}
            </span>
            {scanning && !active && rep.state !== 'matching' && (
              <progress className="sec-progress" max={rep.total || 1} value={rep.scanned} aria-label="Passive scan progress" />
            )}
            <span className="spacer" />
            <label className="small sec-workers" title="Responses scanned at the same time. More is faster but uses more CPU; applies from the next scan.">
              Workers
              <select value={workers} onChange={(e) => changeWorkers(Number(e.target.value))} disabled={scanning && !active}>
                {[1, 2, 4, 8, 16].map((n) => (
                  <option key={n} value={n}>
                    {n}
                  </option>
                ))}
              </select>
            </label>
            {scanning && !active ? (
              controls
            ) : (
              <>
                {rep.pending > 0 && (
                  <button className="btn small primary" onClick={() => act('start')} disabled={busy || scanning}>
                    {rep.scanned === 0 ? 'Scan' : `Scan ${rep.pending.toLocaleString()} new`}
                  </button>
                )}
                {rep.scanned > 0 && (
                  <button className="btn small" onClick={() => act('rescan')} disabled={busy || scanning} title="Discard passive findings and scan every exchange again">
                    Rescan
                  </button>
                )}
              </>
            )}
          </div>
        </section>

        <section className={`sec-card${rep.activeReady ? '' : ' off'}`} aria-label="Active scan">
          <div className="sec-card-head">
            <h3>Active scan</h3>
            <span className="muted small">
              {rep.activeReady ? `sends probes to ${plural(targets.length, 'target')}` : 'off: no targets configured'}
            </span>
          </div>
          <div className="sec-card-body">
            <span className="small" role="status">
              {scanning && active
                ? `${rep.state === 'paused' ? 'Paused' : 'Probing'} · ${rep.activeDone.toLocaleString()} of ${rep.activeTotal.toLocaleString()} · ${plural(rep.activeSent, 'request')}`
                : rep.activeDone > 0
                  ? `${plural(rep.activeDone, 'endpoint')} probed · ${plural(rep.discovered, 'page')} discovered · ${plural(rep.activeSent, 'request')} sent`
                  : rep.activeReady
                    ? 'Not run yet'
                    : 'Set targets to probe endpoints for injection and access-control bugs'}
            </span>
            {scanning && active && (
              <progress className="sec-progress" max={rep.activeTotal || 1} value={rep.activeDone} aria-label="Active scan progress" />
            )}
            <span className="spacer" />
            {scanning && active ? (
              controls
            ) : (
              rep.activeReady && (
                <>
                  <button
                    className="btn small"
                    onClick={() => setConfirmActive('active')}
                    disabled={busy || scanning}
                    title="Send probes (attack payloads) to the targets; endpoints already probed are skipped"
                  >
                    {rep.activeDone > 0 ? 'Continue' : 'Start'}
                  </button>
                  {rep.activeDone > 0 && (
                    <button
                      className="btn small"
                      onClick={() => setConfirmActive('active-rescan')}
                      disabled={busy || scanning}
                      title="Discard active findings and probe every endpoint again"
                    >
                      Rescan
                    </button>
                  )}
                </>
              )
            )}
            <button className={`btn small${rep.activeReady ? '' : ' primary'}`} onClick={() => setSettingsOpen(true)}>
              {rep.activeReady ? 'Settings…' : 'Set up…'}
            </button>
          </div>
        </section>
      </div>

      {rep.issues.length > 0 && (
        <div className="sec-filters">
          <div className="seg caps" role="group" aria-label="Filter by severity">
            <button className={sev === '' ? 'on' : ''} onClick={() => setSev('')} aria-pressed={sev === ''}>
              All {allGroups.length}
            </button>
            {SEVERITIES.map((s) => (
              <button
                key={s}
                className={sev === s ? 'on' : ''}
                aria-pressed={sev === s}
                onClick={() => setSev(sev === s ? '' : s)}
                disabled={!counts[s]}
              >
                <span className={`sev-dot sev-${s}`} aria-hidden="true" /> {counts[s] ?? 0} {s}
              </button>
            ))}
          </div>
          <input
            className="sec-search"
            type="search"
            placeholder="Filter by issue, host or path"
            aria-label="Filter issues"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          {suppressed > 0 && (
            <label className="check">
              <input type="checkbox" checked={showSuppressed} onChange={(e) => setShowSuppressed(e.target.checked)} />
              Show suppressed ({suppressed})
            </label>
          )}
        </div>
      )}

      {error && <div className="notice err" role="alert">{error}</div>}
      {rep.error && <div className="notice warn">{rep.error}</div>}
      {rep.vulnError && (
        <div className="notice warn">
          Vulnerability data could not be downloaded, so component checks are incomplete: {rep.vulnError}. Scan again when online.
        </div>
      )}
      {rep.stale && <div className="notice warn">These findings were made by an older version of the rules. Rescan for current results.</div>}
      {!!rep.warnings?.length && (
        <details className="sec-notes">
          <summary className="small">{plural(rep.warnings.length, 'note')} from the last scan</summary>
          <ul className="small">
            {rep.warnings.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        </details>
      )}
      {settingsOpen && <ActiveSettingsDialog onClose={() => setSettingsOpen(false)} onSaved={load} />}
      {confirmActive && (
        <ConfirmDialog
          title="Start an active scan?"
          confirmLabel="Start active scan"
          danger
          onCancel={() => setConfirmActive(null)}
          onConfirm={() => {
            act(confirmActive)
            setConfirmActive(null)
          }}
        >
          <p>
            This replays the captured requests with attack payloads (XSS, SQL injection, path traversal, forged tokens…) and as your other
            auth profiles. Requests go only to:
          </p>
          <ul className="mono small">
            {targets.map((t) => (
              <li key={t}>{t}</li>
            ))}
          </ul>
          <p>Only scan systems you are allowed to test, ideally a development or test environment. You can pause or stop at any time.</p>
        </ConfirmDialog>
      )}

      <div className="sec-list">
        {groups.length === 0 ? (
          <div className="sec-empty">
            {rep.scanned === 0 && rep.activeDone === 0 ? (
              <>
                <h3>Find security issues in this capture</h3>
                <p className="muted">
                  The passive scan checks headers, cookies, tokens, error messages and exposed files in the traffic you captured, and looks
                  up the server software and JavaScript libraries it finds in public vulnerability data. It sends no requests.
                </p>
                {rep.pending > 0 && (
                  <button className="btn primary" onClick={() => act('start')} disabled={busy}>
                    Scan {plural(rep.pending, 'exchange')}
                  </button>
                )}
              </>
            ) : rep.issues.length === 0 ? (
              <p className="muted">No issues found.</p>
            ) : (
              <p className="muted">No issues match this filter.</p>
            )}
          </div>
        ) : (
          <table className="sec-table">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Issue</th>
                <th>Where</th>
                <th className="num">Seen</th>
              </tr>
            </thead>
            <tbody>
              {groups.map((g) => (
                <GroupRow
                  key={g.key}
                  g={g}
                  rule={rep.rules[g.rule]}
                  open={open === g.key}
                  onToggle={() => setOpen(open === g.key ? null : g.key)}
                  onOpenExchange={onOpenExchange}
                  onAskAI={onAskAI}
                  onSuppress={changeSuppression}
                />
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}

function GroupRow({
  g,
  rule,
  open,
  onToggle,
  onOpenExchange,
  onAskAI,
  onSuppress,
}: {
  g: IssueGroup
  rule?: SecurityRule
  open: boolean
  onToggle: () => void
  onOpenExchange: (id: number) => void
  onAskAI: (a: AIAttachment) => void
  /** host: suppress on that host; '': everywhere; null: unsuppress. */
  onSuppress: (is: SecurityIssue, host: string | null) => void
}) {
  const one = g.items.length === 1 ? g.items[0] : null
  const hosts = new Set(g.items.map((i) => i.host)).size
  const endpoints = g.items.some((i) => i.path)
  const wheres = [...new Set(g.items.map((i) => i.where).filter(Boolean))]
  const allSuppressed = g.items.every((i) => i.suppressed)
  return (
    <>
      <tr className={`sec-row${open ? ' open' : ''}${allSuppressed ? ' suppressed' : ''}`} onClick={onToggle}>
        <td>
          <span className={`sev sev-${g.severity}`}>{g.severity}</span>
        </td>
        <td>
          <button className="sec-title" aria-expanded={open} onClick={(e) => (e.stopPropagation(), onToggle())}>
            <span className="sec-chev" aria-hidden="true">
              ▸
            </span>
            {g.title}
          </button>
          {wheres.length > 0 && (
            <span className="muted small sec-sub">
              {' '}
              · {wheres.slice(0, 3).join(', ')}
              {wheres.length > 3 && ` +${wheres.length - 3}`}
            </span>
          )}
        </td>
        <td className="mono small sec-where">
          {one ? location(one) : endpoints ? `${plural(g.items.length, 'endpoint')} · ${plural(hosts, 'host')}` : plural(hosts, 'host')}
        </td>
        <td className="num">{g.count.toLocaleString()}</td>
      </tr>
      {open && rule && (
        <tr className="sec-detail">
          <td colSpan={4}>
            <div className="sec-detail-grid">
              <div>
                <h4>What it means</h4>
                <p>{rule.description}</p>
              </div>
              <div>
                <h4>How to fix</h4>
                <p>{rule.fix}</p>
              </div>
            </div>
            <p className="muted small sec-refs">
              <a href={`https://cwe.mitre.org/data/definitions/${rule.cwe}.html`} target="_blank" rel="noreferrer">
                CWE-{rule.cwe}
              </a>
              <span>OWASP {rule.owasp}</span>
              {!allSuppressed && (
                <button className="link-btn" onClick={() => onSuppress(g.items[0], '')} title="Hide this rule's findings on every host (saved in settings.json)">
                  Suppress everywhere
                </button>
              )}
            </p>
            <h4>{g.items.length > 1 ? `Found in ${plural(g.items.length, 'place')}` : 'Evidence'}</h4>
            {g.items.map((is) => (
              <div key={is.key} className={`sec-instance${is.suppressed ? ' suppressed' : ''}`}>
                <div className="sec-instance-head">
                  <span className="mono small">{location(is)}</span>
                  {is.where && <span className="muted small">{is.where}</span>}
                  <span className="muted small">{plural(is.count, 'time')}</span>
                  <span className="spacer" />
                  {is.examples.map((id) => (
                    <button key={id} className="btn small mono" onClick={() => onOpenExchange(id)} title="Show this exchange in Traffic">
                      #{id}
                    </button>
                  ))}
                  <button
                    className="btn small"
                    onClick={() =>
                      onAskAI({
                        label: g.title,
                        exchanges: is.examples.slice(0, 1),
                        note: `Security finding: ${is.title} (${is.rule}, ${is.severity}) at ${location(is)} ${is.where ?? ''}\nEvidence: ${is.evidence}`,
                      })
                    }
                  >
                    Ask AI
                  </button>
                  {is.suppressed ? (
                    <button className="btn small" onClick={() => onSuppress(is, null)}>
                      Unsuppress
                    </button>
                  ) : (
                    <button className="btn small" onClick={() => onSuppress(is, is.host)} title="Hide this rule's findings on this host (saved in settings.json)">
                      Suppress on host
                    </button>
                  )}
                </div>
                <pre className="sec-evidence">{is.evidence}</pre>
              </div>
            ))}
          </td>
        </tr>
      )}
    </>
  )
}
