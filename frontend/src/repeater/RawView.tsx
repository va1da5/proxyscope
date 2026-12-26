import { Suspense, lazy, useCallback, useMemo, useRef, useState } from 'react'
import { BodyViewer } from '../components/BodyViewer'
import { formatBytes } from '../format'
import { SplitHandle } from '../components/SplitHandle'
import { tabKeys } from '../components/tabKeys'
import { useDismiss } from '../components/useDismiss'
import { RAW_FRAC, useRepeaterLayout, DEFAULT_LAYOUT } from './layout'
import { decodeBytes, showLineEndings } from './raw'
import { repeaterStore } from './store'
import type { Tab } from './store'
import type { RawAttempt } from './types'
import { bodyView } from './views'

const Editor = lazy(() => import('./Editor'))

interface Props {
  tab: Tab
  onOpenExchange: (id: number) => void
}

/** Host header value from raw request text (first header block only). */
function hostHeader(text: string): string | null {
  const head = text.replace(/\r\n/g, '\n').split('\n\n')[0]
  for (const line of head.split('\n').slice(1)) {
    const i = line.indexOf(':')
    if (i > 0 && line.slice(0, i).trim().toLowerCase() === 'host') return line.slice(i + 1).trim()
  }
  return null
}

function targetHost(target: string): string | null {
  try {
    return new URL(target).host
  } catch {
    return null
  }
}

export function RawView({ tab, onOpenExchange }: Props) {
  const raw = tab.raw
  const [layout, setLayout] = useRepeaterLayout()
  const splitRef = useRef<HTMLDivElement>(null)
  const [moreOpen, setMoreOpen] = useState(false)
  const moreRef = useRef<HTMLDetailsElement>(null)
  useDismiss(moreRef, moreOpen, () => setMoreOpen(false))
  const send = useCallback(() => repeaterStore.sendRaw(tab.id), [tab.id])
  const setText = useCallback((text: string) => repeaterStore.patchRaw(tab.id, { text }), [tab.id])
  const set = (patch: Partial<typeof raw>) => repeaterStore.patchRaw(tab.id, patch)

  const targetError = useMemo(() => {
    if (!raw.target.trim()) return 'Enter a target, e.g. https://api.example.com'
    try {
      const u = new URL(raw.target)
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return 'Use http:// or https://'
      if (u.pathname !== '/' || u.search) return 'Only scheme, host and port are used; the path comes from the request line'
    } catch {
      return 'Not a valid URL'
    }
    return null
  }, [raw.target])

  const host = hostHeader(raw.text)
  const tHost = targetHost(raw.target)
  const hostMismatch = host !== null && tHost !== null && host.toLowerCase() !== tHost.toLowerCase()
  const isHttps = raw.target.trim().toLowerCase().startsWith('https:')

  const idx = tab.historyIndex
  const attempt = idx !== null ? tab.history[idx] : undefined

  return (
    <div className="raw-view">
      <div className="raw-bar">
        <label className="raw-target" title="Where to connect. The request line and Host header are sent exactly as written.">
          <span>Target</span>
          <input
            value={raw.target}
            onChange={(e) => set({ target: e.target.value })}
            placeholder="https://api.example.com:443"
            aria-invalid={!!targetError}
            spellCheck={false}
          />
        </label>
        <button className="btn primary" onClick={send} disabled={tab.rawSending || !!targetError} title="Send (Ctrl/Cmd+Enter in the editor)">
          {tab.rawSending ? 'Sending…' : '▶ Send'}
        </button>
        <label className="check" title="Set Content-Length to the body's byte length (added when a body is present, unless Transfer-Encoding is used)">
          <input type="checkbox" checked={raw.updateContentLength} onChange={(e) => set({ updateContentLength: e.target.checked })} />
          Update Content-Length
        </label>
        <label className="check" title="Send header lines with CRLF endings and terminate the header block. The body is never changed.">
          <input type="checkbox" checked={raw.normalizeCRLF} onChange={(e) => set({ normalizeCRLF: e.target.checked })} />
          CRLF line endings
        </label>
        <label className="check" title="Interpret \r \n \t \0 \\ and \xHH in the text as raw bytes">
          <input type="checkbox" checked={raw.escapes} onChange={(e) => set({ escapes: e.target.checked })} />
          Escapes (\r \n \xHH)
        </label>
        <label className="check" title="Record the request in the live capture (tagged repeater, raw)">
          <input type="checkbox" checked={raw.record} onChange={(e) => set({ record: e.target.checked })} />
          Record
        </label>
        <details className="raw-more" ref={moreRef} open={moreOpen} onToggle={(e) => setMoreOpen(e.currentTarget.open)}>
          <summary>More</summary>
          <div className="raw-more-body ctx-menu">
            <label className="check" title="Do not verify the server certificate">
              <input type="checkbox" checked={raw.insecure} disabled={!isHttps} onChange={(e) => set({ insecure: e.target.checked })} />
              Skip TLS verification
            </label>
            <label className="field-inline">
              TLS server name (SNI)
              <input value={raw.sni} disabled={!isHttps} placeholder={tHost?.replace(/:\d+$/, '') ?? 'target host'} onChange={(e) => set({ sni: e.target.value })} spellCheck={false} />
            </label>
            <label className="field-inline">
              Timeout (ms)
              <input type="number" min={100} value={raw.timeoutMs} onChange={(e) => set({ timeoutMs: Math.max(100, Number(e.target.value) || 30000) })} />
            </label>
          </div>
        </details>
      </div>
      {targetError && <div className="notice warn raw-notice">{targetError}</div>}
      {tab.rawNote && (
        <div className="notice raw-notice">
          {tab.rawNote}{' '}
          <button className="btn small" onClick={() => repeaterStore.dismissRawNote(tab.id)}>
            Dismiss
          </button>
        </div>
      )}
      <div className="raw-split" ref={splitRef}>
        <div className="raw-pane" style={{ flex: `0 0 ${layout.rawFrac * 100}%` }}>
          <div className="pane-title">
            <strong>Request</strong>
            <span className="muted small">HTTP/1.x · sent byte-for-byte over a new connection</span>
            {hostMismatch && (
              <span className="tag" title="The Host header differs from the target you connect to. This is allowed (e.g. virtual-host testing).">
                Host ≠ target
              </span>
            )}
          </div>
          <div className="raw-editor">
            <Suspense fallback={<div className="muted pad">Loading editor…</div>}>
              <Editor language="http" value={raw.text} onChange={setText} onRun={send} />
            </Suspense>
          </div>
        </div>
        <SplitHandle
          orientation="vertical"
          label="Resize request and response"
          container={splitRef}
          value={layout.rawFrac}
          range={RAW_FRAC}
          initial={DEFAULT_LAYOUT.rawFrac}
          onChange={(rawFrac) => setLayout({ rawFrac })}
        />
        <div className="raw-pane">
          <ResponsePane tab={tab} attempt={attempt} onOpenExchange={onOpenExchange} />
        </div>
      </div>
    </div>
  )
}

type View = 'response' | 'raw' | 'sent'

function ResponsePane({ tab, attempt, onOpenExchange }: { tab: Tab; attempt?: RawAttempt; onOpenExchange: (id: number) => void }) {
  const [view, setView] = useState<View>('response')
  const [endings, setEndings] = useState(false)
  const n = tab.history.length
  const idx = tab.historyIndex ?? -1

  const nav = (
    <div className="history-nav" aria-label="Send history">
      <button className="btn small" disabled={idx <= 0} onClick={() => repeaterStore.showAttempt(tab.id, idx - 1)} title="Previous attempt" aria-label="Previous attempt">
        ◀
      </button>
      <span className="muted small">{n ? `${idx + 1} / ${n}` : 'no sends'}</span>
      <button className="btn small" disabled={idx >= n - 1} onClick={() => repeaterStore.showAttempt(tab.id, idx + 1)} title="Next attempt" aria-label="Next attempt">
        ▶
      </button>
      {n > 0 && (
        <button className="btn small" onClick={() => repeaterStore.clearHistory(tab.id)} title="Forget all attempts in this tab">
          Clear
        </button>
      )}
    </div>
  )

  if (!attempt) {
    return (
      <>
        <div className="pane-title">
          <strong>Response</strong>
          <span className="spacer" />
          {nav}
        </div>
        <div className="empty muted">{tab.rawSending ? 'Waiting for the response…' : 'Press ▶ Send (or Ctrl/Cmd+Enter) to see the response here.'}</div>
      </>
    )
  }

  const r = attempt.result
  const rawResp = decodeBytes(r.rawResponse, r.rawResponseBase64)
  const sent = decodeBytes(r.sentRaw, r.sentRawBase64)
  const edited = attempt.text !== tab.raw.text || attempt.target !== tab.raw.target
  const fmt = (s: string) => (endings ? showLineEndings(s) : s)

  return (
    <>
      <div className="pane-title">
        <strong>Response</strong>
        {r.status > 0 && (
          <span className={`pill ${r.status >= 500 ? 'st-5' : r.status >= 400 ? 'st-4' : r.status >= 300 ? 'st-3' : 'st-2'}`}>
            {r.status} {r.statusText}
          </span>
        )}
        <span className="muted small" title={`connect ${r.connectMs.toFixed(0)} ms · first byte ${r.firstByteMs.toFixed(0)} ms`}>
          {r.timeMs.toFixed(0)} ms · {formatBytes(r.size)}
          {r.tlsVersion ? ` · ${r.tlsVersion}` : ''}
        </span>
        <span className="spacer" />
        {nav}
      </div>
      <div className="raw-resp-actions">
        <span className="muted small">
          Sent {new Date(attempt.time).toLocaleTimeString(undefined, { hour12: false })} to {attempt.target}
          {r.remoteAddr ? ` (${r.remoteAddr})` : ''}
        </span>
        <span className="spacer" />
        {edited && (
          <button className="btn small" onClick={() => repeaterStore.restoreAttempt(tab.id, tab.historyIndex!)} title="Load the request of this attempt into the editor">
            Restore this request
          </button>
        )}
        {r.exchangeId ? (
          <button className="btn small" onClick={() => onOpenExchange(r.exchangeId!)}>
            Open in Traffic
          </button>
        ) : null}
      </div>
      {r.error && <div className="notice err raw-notice">{r.error}</div>}
      <div className="tabs" role="tablist" aria-label="Response view" onKeyDown={tabKeys}>
        {(['response', 'raw', 'sent'] as View[]).map((v) => (
          <button key={v} role="tab" aria-selected={view === v} className={view === v ? 'on' : ''} onClick={() => setView(v)}>
            {v === 'response' ? 'Response' : v === 'raw' ? 'Raw response' : 'Sent bytes'}
          </button>
        ))}
        <span className="spacer" />
        {view !== 'response' && (
          <label className="check small">
            <input type="checkbox" checked={endings} onChange={(e) => setEndings(e.target.checked)} />
            Show ␍␊
          </label>
        )}
      </div>
      <div className="tab-body">
        {view === 'response' &&
          (r.status > 0 ? (
            <>
              <div className="kv-line muted small">{r.proto}</div>
              <table className="headers">
                <tbody>
                  {r.headers.map((h, i) => (
                    <tr key={i}>
                      <th>{h.name}</th>
                      <td>{h.value}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <section>
                <h4>Body</h4>
                <BodyViewer key={attempt.id} body={bodyView(r)} />
              </section>
            </>
          ) : (
            <div className="muted pad">No parsed response. See “Raw response” for any bytes received.</div>
          ))}
        {view === 'raw' && (
          <>
            {r.rawTruncated && <div className="notice warn">Showing the first part of the response only.</div>}
            <pre className="code wrap raw-bytes">{rawResp ? fmt(rawResp) : '(no bytes received)'}</pre>
          </>
        )}
        {view === 'sent' && (
          <>
            <p className="muted small">Exactly what was written to the connection, after Content-Length and line-ending processing.</p>
            <pre className="code wrap raw-bytes">{fmt(sent)}</pre>
          </>
        )}
      </div>
    </>
  )
}
