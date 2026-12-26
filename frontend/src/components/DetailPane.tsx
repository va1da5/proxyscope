import { useEffect, useMemo, useRef, useState } from 'react'
import { api } from '../api'
import type { BodyView, Detail, Frame, Header } from '../api'
import { formatBytes, formatDateTime, formatDuration, statusClass, toCurl } from '../format'
import { BodyViewer } from './BodyViewer'
import { CopyButton } from './CopyButton'
import { tabKeys } from './tabKeys'
import { useSearchHighlight } from '../searchHighlight'

type Tab = 'request' | 'response' | 'messages' | 'timing'

interface Props {
  session: string
  id: number
  framesVersion: number
  onClose: () => void
  /** Opens the capture rules with this MIME type pre-selected. */
  onIgnoreMime?: (mime: string) => void
  /** Opens the scope menu for this exchange at the given position. */
  onScopeMenu?: (target: { kind: string; url: string; id?: number }, x: number, y: number) => void
  /** Opens this request in the repeater. */
  onRepeat?: (id: number) => void
  /** The Traffic search (flags gi); its matches are highlighted. */
  search?: RegExp | null
}

function HeadersTable({ headers }: { headers: Header[] }) {
  if (!headers.length) return <div className="muted pad">No headers</div>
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

function QueryTable({ url }: { url: string }) {
  let params: [string, string][]
  try {
    params = [...new URL(url).searchParams.entries()]
  } catch {
    return null
  }
  if (!params.length) return null
  return (
    <section>
      <h4>Query parameters</h4>
      <HeadersTable headers={params.map(([name, value]) => ({ name, value }))} />
    </section>
  )
}

function Frames({ session, id, version }: { session: string; id: number; version: number }) {
  const [frames, setFrames] = useState<Frame[] | null>(null)
  const [err, setErr] = useState('')
  const [open, setOpen] = useState<number | null>(null)
  useEffect(() => {
    const ac = new AbortController()
    api
      .frames(session, id, ac.signal)
      .then((f) => {
        setFrames(f)
        setErr('')
      })
      .catch((e) => {
        if (!ac.signal.aborted) setErr(String(e.message ?? e))
      })
    return () => ac.abort()
  }, [session, id, version])
  if (err) return <div className="notice warn">{err}</div>
  if (!frames) return <div className="muted pad">Loading…</div>
  if (!frames.length) return <div className="muted pad">No messages captured yet.</div>
  const opName = (o: number) => ({ 0: 'cont', 1: 'text', 2: 'binary', 8: 'close', 9: 'ping', 10: 'pong' })[o] ?? `op${o}`
  const t0 = frames[0].time
  return (
    <div className="frames">
      {frames.map((f, i) => (
        <div
          key={i}
          className={`frame ${f.dir}`}
          role="button"
          tabIndex={0}
          aria-expanded={open === i}
          onClick={() => {
            // Selecting part of a message must not collapse it.
            if (window.getSelection()?.isCollapsed !== false) setOpen(open === i ? null : i)
          }}
          onKeyDown={(e) => {
            if (e.key !== 'Enter' && e.key !== ' ') return
            e.preventDefault()
            setOpen(open === i ? null : i)
          }}
        >
          <span className="f-dir" title={f.dir === 'send' ? 'client → server' : 'server → client'}>
            {f.dir === 'send' ? '↑' : '↓'}
          </span>
          <span className="f-time">+{((f.time - t0) / 1000).toFixed(1)} ms</span>
          <span className="f-op">{opName(f.opcode)}</span>
          <span className="f-size">{formatBytes(f.size)}</span>
          <span className={`f-data${open === i ? ' open' : ''}`}>
            {f.text ?? (f.base64 ? `base64: ${f.base64}` : '')}
            {f.truncated && <em> (truncated)</em>}
          </span>
        </div>
      ))}
    </div>
  )
}

function TimingBar({ d }: { d: Detail }) {
  const total = Math.max(d.timing.completedUs, 1)
  const seg = (from: number, to: number, cls: string, label: string) => {
    const w = Math.max(0, to - from)
    if (w <= 0) return null
    return (
      <div className="tl-row">
        <span className="tl-label">{label}</span>
        <div className="tl-track">
          <div className={`tl-bar ${cls}`} style={{ left: `${(from / total) * 100}%`, width: `${Math.max(0.5, (w / total) * 100)}%` }} />
        </div>
        <span className="tl-val">{formatDuration(w)}</span>
      </div>
    )
  }
  return (
    <div className="timeline">
      {seg(0, d.timing.requestSentUs, 'tl-proxy', 'Proxy / modules')}
      {seg(d.timing.requestSentUs, d.timing.firstByteUs, 'tl-wait', 'Waiting (TTFB)')}
      {seg(d.timing.firstByteUs, d.timing.completedUs, 'tl-recv', 'Content download')}
      <div className="tl-row total">
        <span className="tl-label">Total</span>
        <span className="tl-track" />
        <span className="tl-val">{formatDuration(d.timing.completedUs)}</span>
      </div>
    </div>
  )
}

function IgnoreButton({ contentType, onIgnoreMime }: { contentType: string; onIgnoreMime?: (mime: string) => void }) {
  const mime = contentType.split(';')[0].trim().toLowerCase()
  if (!onIgnoreMime || !mime.includes('/')) return null
  return (
    <button
      className="btn small"
      onClick={() => onIgnoreMime(mime)}
      title={`Add ${mime} to the capture rules so future exchanges of this type are not captured`}
    >
      Ignore {mime}…
    </button>
  )
}

export function DetailPane({ session, id, framesVersion, onClose, onIgnoreMime, onScopeMenu, onRepeat, search }: Props) {
  const key = `${session}/${id}`
  const rootRef = useRef<HTMLDivElement>(null)
  const matches = useSearchHighlight(rootRef, search ?? null, key)
  const [res, setRes] = useState<{ key: string; detail?: Detail; error?: string }>({ key: '' })
  const [tab, setTab] = useState<Tab>('response')

  useEffect(() => {
    const ac = new AbortController()
    api
      .detail(session, id, ac.signal)
      .then((d) => {
        setRes({ key: `${session}/${id}`, detail: d })
        if (d.kind === 'websocket') setTab((t) => (t === 'response' ? 'messages' : t))
        else setTab((t) => (t === 'messages' ? 'response' : t))
      })
      .catch((e) => {
        if (!ac.signal.aborted) setRes({ key: `${session}/${id}`, error: String(e.message ?? e) })
      })
    return () => ac.abort()
  }, [session, id])

  const current = res.key === key
  const error = current ? res.error : ''
  const detail = current ? res.detail : undefined
  // Which of request/response contain the search, so the match bar can point at the other tab.
  const hasMatch = useMemo(() => {
    if (!search || !detail) return { request: false, response: false }
    const re = new RegExp(search.source, 'i') // no g flag: test() must not keep state
    const any = (hs: Header[], body?: BodyView) => hs.some((h) => re.test(h.name) || re.test(h.value)) || (!!body?.text && re.test(body.text))
    return { request: any(detail.request.headers, detail.request.body), response: !!detail.response && any(detail.response.headers, detail.response.body) }
  }, [search, detail])
  const { go } = matches
  useEffect(() => {
    if (!search) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'F3') return
      e.preventDefault()
      go(e.shiftKey ? -1 : 1)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [search, go])
  if (error) return <div className="detail" ref={rootRef}><div className="notice warn">{error}</div></div>
  if (!detail || detail.id !== id) return <div className="detail" ref={rootRef}><div className="muted pad">Loading…</div></div>

  const d = detail
  const tabs: Tab[] = ['request', 'response']
  if (d.kind === 'websocket') tabs.push('messages')
  tabs.push('timing')

  return (
    <div className="detail" ref={rootRef}>
      <div className="detail-head">
        <span className={`c-method m-${d.request.method.toLowerCase()}`}>{d.request.method}</span>
        {d.response && <span className={`pill ${statusClass(d.response.status)}`}>{d.response.status} {d.response.statusText}</span>}
        <span className="detail-url" title={d.request.url}>{d.request.url}</span>
        {onRepeat && d.kind === 'http' && (
          <button className="btn small" onClick={() => onRepeat(d.id)} title="Open this request in the repeater">
            Repeat
          </button>
        )}
        {onScopeMenu && (
          <button
            className="btn small"
            title="Add this host or path to the scope"
            onClick={(e) => {
              const r = e.currentTarget.getBoundingClientRect()
              onScopeMenu({ kind: d.kind, url: d.request.url, id: d.id }, r.left, r.bottom + 2)
            }}
          >
            Scope ▾
          </button>
        )}
        <button className="btn icon" onClick={onClose} title="Close (Esc)" aria-label="Close details">✕</button>
      </div>
      {d.error && <div className="notice err">{d.error}</div>}
      {d.tags.length > 0 && (
        <div className="tags-row">
          {d.tags.map((t) => <span key={t} className="tag">{t}</span>)}
        </div>
      )}
      <div className="tabs" role="tablist" aria-label="Exchange details" onKeyDown={tabKeys}>
        {tabs.map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} className={tab === t ? 'on' : ''} onClick={() => setTab(t)}>
            {t === 'messages' ? 'Messages' : t[0].toUpperCase() + t.slice(1)}
          </button>
        ))}
      </div>
      <div className="tab-body">
        {tab === 'request' && (
          <>
            <div className="kv-line">
              <span className="muted">{d.request.proto}</span>
              <span className="spacer" />
              {d.kind !== 'tunnel' && (
                <CopyButton text={() => toCurl(d)} label="Copy as cURL" />
              )}
            </div>
            <QueryTable url={d.request.url} />
            <section>
              <h4>Headers</h4>
              <HeadersTable headers={d.request.headers} />
            </section>
            <section>
              <h4>Body</h4>
              <BodyViewer key={`${d.id}-req`} body={d.request.body} downloadURL={api.bodyURL(session, d.id, 'request')} />
            </section>
          </>
        )}
        {tab === 'response' && (
          d.response ? (
            <>
              <div className="kv-line">
                <span className="muted">{d.response.proto}</span>
                <span className="spacer" />
                <IgnoreButton contentType={d.response.body.contentType} onIgnoreMime={onIgnoreMime} />
              </div>
              <section>
                <h4>Headers</h4>
                <HeadersTable headers={d.response.headers} />
              </section>
              <section>
                <h4>Body</h4>
                {d.kind === 'tunnel' ? (
                  <div className="muted pad">
                    Opaque tunnel: {formatBytes(d.bytesIn)} sent, {formatBytes(d.bytesOut)} received. Content is not
                    decrypted for this host.
                  </div>
                ) : (
                  <BodyViewer key={`${d.id}-resp`} body={d.response.body} downloadURL={api.bodyURL(session, d.id, 'response')} />
                )}
              </section>
            </>
          ) : (
            <div className="muted pad">No response.</div>
          )
        )}
        {tab === 'messages' && <Frames session={session} id={d.id} version={framesVersion} />}
        {tab === 'timing' && (
          <>
            <TimingBar d={d} />
            <section>
              <h4>Connection</h4>
              <table className="headers">
                <tbody>
                  <tr><th>Started</th><td>{formatDateTime(d.startedAt)}</td></tr>
                  <tr><th>Client</th><td>{d.clientAddr}</td></tr>
                  <tr><th>Kind</th><td>{d.kind}</td></tr>
                  <tr><th>TLS intercepted</th><td>{d.tls.intercepted ? 'yes' : 'no'}</td></tr>
                  {d.tls.serverName && <tr><th>SNI</th><td>{d.tls.serverName}</td></tr>}
                  {d.tls.alpn && <tr><th>ALPN</th><td>{d.tls.alpn}</td></tr>}
                  <tr><th>Request body</th><td>{formatBytes(d.request.body.size)}</td></tr>
                  {d.response && <tr><th>Response body</th><td>{formatBytes(d.response.body.size)}</td></tr>}
                </tbody>
              </table>
            </section>
          </>
        )}
      </div>
      {search && (
        <div className="match-nav" data-search-ignore role="status" aria-live="polite">
          {matches.count > 0 ? (
            <span>
              {(matches.index + 1).toLocaleString()} of {matches.count.toLocaleString()}
              {matches.count >= 5000 ? '+' : ''} match{matches.count === 1 ? '' : 'es'}
            </span>
          ) : (
            <span className="muted">No matches on this tab</span>
          )}
          {(['request', 'response'] as const)
            .filter((t) => t !== tab && hasMatch[t])
            .map((t) => (
              <button key={t} className="link-btn" onClick={() => setTab(t)}>
                {t === 'request' ? 'Request' : 'Response'} has matches →
              </button>
            ))}
          <span className="spacer" />
          <button className="btn small" onClick={() => matches.go(-1)} disabled={!matches.count} title="Previous match (Shift+F3)" aria-label="Previous match">
            ↑
          </button>
          <button className="btn small" onClick={() => matches.go(1)} disabled={!matches.count} title="Next match (F3)" aria-label="Next match">
            ↓
          </button>
        </div>
      )}
    </div>
  )
}
