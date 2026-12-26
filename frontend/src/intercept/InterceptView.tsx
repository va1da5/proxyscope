import { Suspense, lazy, useCallback, useEffect, useMemo, useState } from 'react'
import { api } from '../api'
import type { InterceptItem, InterceptSettings, InterceptState, Scope } from '../api'
import { formatBytes } from '../format'
import { ConfirmDialog } from '../components/ConfirmDialog'

const Editor = lazy(() => import('../repeater/Editor'))

const DEFAULT_DROP = 'HTTP/1.1 403 Forbidden\nContent-Type: text/plain; charset=utf-8\n\nDropped by ProxyScope interception.\n'

const TIMEOUTS: [number, string][] = [
  [30, '30 s'],
  [60, '1 min'],
  [300, '5 min'],
  [900, '15 min'],
  [3600, '1 h'],
  [0, 'Never'],
]

interface Props {
  state: InterceptState | null
  scope: Scope | null
  onError: (msg: string) => void
}

function splitMessage(text: string): { head: string; body: string } {
  const i = text.indexOf('\n\n')
  return i < 0 ? { head: text.replace(/\n+$/, ''), body: '' } : { head: text.slice(0, i), body: text.slice(i + 2) }
}

function initialText(it: InterceptItem): string {
  const m = it.message
  if (!m) return ''
  return m.binary ? m.head : `${m.head}\n\n${m.body ?? ''}`
}

function hostPath(url: string): string {
  try {
    const u = new URL(url)
    return u.host + u.pathname + u.search
  } catch {
    return url
  }
}

function useNow(active: boolean) {
  const [now, setNow] = useState(0)
  useEffect(() => {
    if (!active) return
    const tick = () => setNow(Date.now())
    const t = setInterval(tick, 1000)
    const first = setTimeout(tick, 0)
    return () => {
      clearInterval(t)
      clearTimeout(first)
    }
  }, [active])
  return now
}

function timeLeft(deadline: number, now: number): string {
  if (!deadline) return 'no timeout'
  if (!now) return ''
  const s = Math.max(0, Math.round((deadline - now) / 1000))
  return s >= 60 ? `${Math.floor(s / 60)}m ${s % 60}s left` : `${s}s left`
}

export default function InterceptView({ state, scope, onError }: Props) {
  const settings = state?.settings
  const items = useMemo(() => state?.items ?? [], [state])
  const [chosen, setChosen] = useState<number | null>(null)
  const selectedId = chosen !== null && items.some((i) => i.id === chosen) ? chosen : (items[0]?.id ?? null)
  const now = useNow(items.length > 0)
  const [confirmDropAll, setConfirmDropAll] = useState(false)

  const save = useCallback(
    async (patch: Partial<InterceptSettings>) => {
      if (!settings) return
      try {
        await api.setInterceptSettings({ ...settings, ...patch })
      } catch (e) {
        onError(String((e as Error).message))
      }
    },
    [settings, onError],
  )

  const scopeRules = (scope?.include.length ?? 0) + (scope?.exclude.length ?? 0)

  return (
    <div className="intercept">
      <div className="icpt-bar">
        <button
          className={`icpt-switch${settings?.enabled ? ' on' : ''}`}
          onClick={() => save({ enabled: !settings?.enabled })}
          disabled={!settings}
          aria-pressed={!!settings?.enabled}
          title={settings?.enabled ? 'Turn interception off (held items are forwarded)' : 'Hold matching requests for review'}
        >
          <span className="knob" />
          Intercept {settings?.enabled ? 'ON' : 'OFF'}
        </button>
        <label className="check" title="Also hold the response of every intercepted request">
          <input type="checkbox" checked={!!settings?.interceptResponses} disabled={!settings} onChange={(e) => save({ interceptResponses: e.target.checked })} />
          Intercept all responses
        </label>
        <FilterInput
          label="URL"
          placeholder="substring or /regex/i"
          value={settings?.urlMatch ?? ''}
          onSave={(v) => save({ urlMatch: v })}
          width={220}
        />
        <FilterInput
          label="Methods"
          placeholder="all (e.g. POST, PUT)"
          value={(settings?.methods ?? []).join(', ')}
          onSave={(v) => save({ methods: v.split(/[\s,]+/).filter(Boolean) })}
          width={150}
        />
        <label className="check" title="Don't hold images, fonts, stylesheets, scripts and media">
          <input type="checkbox" checked={!!settings?.skipStatic} disabled={!settings} onChange={(e) => save({ skipStatic: e.target.checked })} />
          Skip static files
        </label>
        <label className="num-opt" title="Held items are forwarded unchanged when the timeout expires">
          Auto-forward after
          <select value={settings?.timeoutSec ?? 300} disabled={!settings} onChange={(e) => save({ timeoutSec: Number(e.target.value) })}>
            {TIMEOUTS.map(([v, l]) => (
              <option key={v} value={v}>
                {l}
              </option>
            ))}
          </select>
        </label>
        <span className="spacer" />
        <button className="btn" disabled={!items.length} onClick={() => api.forwardAll().catch((e) => onError(e.message))}>
          Forward all ({items.length})
        </button>
        <button className="btn danger" disabled={!items.length} onClick={() => setConfirmDropAll(true)}>
          Drop all
        </button>
      </div>
      <div className="icpt-scope muted small">
        {scopeRules
          ? `Only requests in scope (${scopeRules} scope rule${scopeRules === 1 ? '' : 's'}) are held.`
          : 'No scope defined: every request matching the filters is held.'}{' '}
        WebSockets, streaming responses and bodies over the capture limit always pass through.
      </div>

      <div className="icpt-main">
        <div className="icpt-queue" role="listbox" aria-label="Held items">
          {items.length === 0 ? (
            <div className="empty muted">
              {settings?.enabled
                ? 'Waiting for matching requests…'
                : 'Interception is off. Turn it on to hold requests for review before they are sent.'}
            </div>
          ) : (
            items.map((it) => (
              <button
                key={it.id}
                role="option"
                aria-selected={it.id === selectedId}
                className={`icpt-row${it.id === selectedId ? ' selected' : ''}`}
                onClick={() => setChosen(it.id)}
              >
                <span className={`phase ${it.phase}`}>{it.phase === 'request' ? 'REQ' : 'RESP'}</span>
                <span className={`c-method m-${it.method.toLowerCase()}`}>{it.method}</span>
                {it.phase === 'response' && <span className="muted">{it.status}</span>}
                <span className="icpt-url" title={it.url}>
                  {hostPath(it.url)}
                </span>
                <span className="muted small icpt-left">{timeLeft(it.deadline, now)}</span>
              </button>
            ))
          )}
        </div>
        <div className="icpt-detail">
          {selectedId !== null ? (
            <ItemEditor
              key={selectedId}
              summary={items.find((i) => i.id === selectedId)!}
              settings={settings!}
              now={now}
            />
          ) : (
            <div className="empty muted">Held requests and responses appear here for review.</div>
          )}
        </div>
      </div>
      {confirmDropAll && (
        <ConfirmDialog
          title={`Drop ${items.length} held item${items.length === 1 ? '' : 's'}?`}
          confirmLabel="Drop all"
          danger
          onCancel={() => setConfirmDropAll(false)}
          onConfirm={() => {
            setConfirmDropAll(false)
            api.dropAll().catch((e) => onError(e.message))
          }}
        >
          <p>
            Every held request is answered with <code>403 Forbidden</code> without being sent, and every held response
            is replaced by that 403 response.
          </p>
        </ConfirmDialog>
      )}
    </div>
  )
}

function FilterInput({ label, placeholder, value, onSave, width }: { label: string; placeholder: string; value: string; onSave: (v: string) => void; width: number }) {
  const [draft, setDraft] = useState<string | null>(null)
  const commit = () => {
    if (draft !== null && draft !== value) onSave(draft.trim())
    setDraft(null)
  }
  return (
    <label className="num-opt">
      {label}
      <input
        style={{ width }}
        placeholder={placeholder}
        value={draft ?? value}
        onChange={(e) => setDraft(e.target.value)}
        onBlur={commit}
        onKeyDown={(e) => {
          if (e.key === 'Enter') commit()
          if (e.key === 'Escape') setDraft(null)
        }}
        spellCheck={false}
      />
    </label>
  )
}

function ItemEditor({ summary, settings, now }: { summary: InterceptItem; settings: InterceptSettings; now: number }) {
  const [loaded, setLoaded] = useState<{ item: InterceptItem; original: string } | null>(null)
  const [loadError, setLoadError] = useState('')
  const [text, setText] = useState<string | null>(null)
  const [interceptResponse, setInterceptResponse] = useState(settings.interceptResponses)
  const [dropText, setDropText] = useState<string | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    let alive = true
    api
      .interceptItem(summary.id)
      .then((it) => {
        if (alive) setLoaded({ item: it, original: initialText(it) })
      })
      .catch((e) => alive && setLoadError(String(e.message ?? e)))
    return () => {
      alive = false
    }
  }, [summary.id])

  const item = loaded?.item ?? null
  const current = text ?? loaded?.original ?? ''
  const edited = loaded !== null && current !== loaded.original
  const m = item?.message

  const decide = async (action: 'forward' | 'drop') => {
    if (!item || !m) return
    setBusy(true)
    setError('')
    try {
      if (action === 'drop') {
        const d = splitMessage(dropText ?? DEFAULT_DROP)
        await api.decide(item.id, { action: 'drop', response: { head: d.head, body: d.body } })
      } else if (!edited) {
        await api.decide(item.id, { action: 'forward', interceptResponse: item.phase === 'request' && interceptResponse })
      } else {
        const { head, body } = m.binary ? { head: current.replace(/\n+$/, ''), body: '' } : splitMessage(current)
        await api.decide(item.id, {
          action: 'forward',
          head,
          body,
          keepBody: m.binary,
          interceptResponse: item.phase === 'request' && interceptResponse,
        })
      }
    } catch (e) {
      setError(String((e as Error).message))
      setBusy(false)
    }
  }

  if (loadError) return <div className="notice warn">{loadError}</div>
  if (!item || !m) return <div className="muted pad">Loading…</div>

  let dest = ''
  try {
    const u = new URL(item.url)
    dest = `${u.protocol}//${u.host}`
  } catch {
    /* ignore */
  }
  const isReq = item.phase === 'request'

  return (
    <div className="icpt-editor">
      <div className="pane-title">
        <span className={`phase ${item.phase}`}>{isReq ? 'Request' : 'Response'}</span>
        <strong className="icpt-url" title={item.url}>
          {item.method} {item.url}
        </strong>
        <span className="spacer" />
        <span className="muted small">{timeLeft(summary.deadline, now)}</span>
      </div>
      <div className="icpt-notes small muted">
        {isReq ? (
          <>
            Sent to <code>{dest}</code>. Editing <code>Host</code> changes only the header; use an absolute URL in the
            request line to change the destination.{' '}
          </>
        ) : (
          <>Response to exchange #{item.exchangeId}. </>
        )}
        Content-Length is set automatically.
        {m.decodedFrom && (
          <>
            {' '}
            The body was decoded from <code>{m.decodedFrom}</code> for editing. Forwarding without edits keeps the
            original compressed bytes; edited bodies are sent uncompressed.
          </>
        )}
      </div>
      {m.binary && (
        <div className="notice small">
          Binary body ({formatBytes(Math.floor(((m.bodyBase64?.length ?? 0) * 3) / 4))}) is not editable here and is
          forwarded unchanged. You can still edit the {isReq ? 'request line' : 'status line'} and headers.
        </div>
      )}
      <div className="icpt-text">
        <Suspense fallback={<div className="muted pad">Loading editor…</div>}>
          <Editor language="http" value={current} onChange={setText} onRun={() => decide('forward')} />
        </Suspense>
      </div>
      {error && <div className="notice err" role="alert">{error}</div>}

      {dropText !== null ? (
        <div className="icpt-drop">
          <div className="small">
            <strong>{isReq ? 'Drop the request' : 'Replace the response'}</strong>{' '}
            <span className="muted">
              {isReq
                ? '— the request is not sent; the client receives this response instead:'
                : '— the client receives this response instead of the server’s:'}
            </span>
          </div>
          <textarea className="data-text" value={dropText} onChange={(e) => setDropText(e.target.value)} spellCheck={false} aria-label="Response sent to the client" />
          <div className="icpt-actions">
            <span className="spacer" />
            <button className="btn" onClick={() => setDropText(null)} disabled={busy}>
              Cancel
            </button>
            <button className="btn danger-solid" onClick={() => decide('drop')} disabled={busy}>
              {isReq ? 'Drop and send this response' : 'Send this response instead'}
            </button>
          </div>
        </div>
      ) : (
        <div className="icpt-actions">
          {isReq && (
            <label className="check" title="Hold the server's response to this request for review as well">
              <input type="checkbox" checked={interceptResponse} onChange={(e) => setInterceptResponse(e.target.checked)} />
              Intercept response
            </label>
          )}
          {edited && <span className="tag">edited</span>}
          <span className="spacer" />
          <button className="btn" disabled={!edited || busy} onClick={() => setText(null)} title="Discard your edits">
            Reset
          </button>
          <button className="btn danger" disabled={busy} onClick={() => setDropText(DEFAULT_DROP)}>
            {isReq ? 'Drop…' : 'Replace…'}
          </button>
          <button className="btn primary" disabled={busy} onClick={() => decide('forward')} title="Forward (Ctrl/Cmd+Enter)">
            {busy ? 'Forwarding…' : edited ? 'Forward edited' : 'Forward'}
          </button>
        </div>
      )}
    </div>
  )
}
