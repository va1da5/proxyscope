import { useEffect, useMemo, useRef, useState } from 'react'
import { api, searchRegExp } from '../api'
import type { AuditRecord, AuditResult, AuditType } from '../api'
import { CopyButton } from '../components/CopyButton'
import { useSearchHighlight } from '../searchHighlight'
import { useDebounced } from '../useDebounced'

const TYPES: Record<AuditType, { label: string; dir: string }> = {
  user: { label: 'User message', dir: '→ sent' },
  task: { label: 'Task for an agent', dir: '→ sent' },
  tool_result: { label: 'Tool result', dir: '→ sent' },
  system: { label: 'Instructions', dir: '→ sent' },
  assistant: { label: 'AI reply', dir: '← received' },
  request: { label: 'Request', dir: '⇄' },
  decision: { label: 'Approval', dir: '' },
  context: { label: 'Context clean-up', dir: '' },
  settings: { label: 'Settings change', dir: '' },
}

const PAGE = 100

function pretty(text: string): string {
  try {
    return JSON.stringify(JSON.parse(text), null, 2)
  } catch {
    return text
  }
}

/** One line describing a record in the list. */
function headline(r: AuditRecord): string {
  if (r.request && r.status === 'ok') {
    return `${r.request.messages} messages, ${(r.request.promptTokens + r.request.completionTokens).toLocaleString()} tokens, ${(r.request.ms / 1000).toFixed(1)} s`
  }
  if (r.type === 'decision') return `${r.status}: ${r.tool} ${r.calls?.[0]?.args ?? ''}`
  const calls = (r.calls ?? []).map((c) => `${c.tool} ${c.args}`).join(' · ')
  return [r.tool, r.text, calls].filter(Boolean).join(' · ')
}

/** The log of everything exchanged with the AI provider, for review. version changes when there may be more. */
export function AuditView({ version }: { version: number }) {
  const [q, setQ] = useState('')
  const [type, setType] = useState<AuditType | ''>('')
  const [chat, setChat] = useState('')
  const [limit, setLimit] = useState(PAGE)
  const [data, setData] = useState<AuditResult | null>(null)
  const [error, setError] = useState('')
  const [selected, setSelected] = useState<number | null>(null)
  const query = useDebounced(q, 250)

  useEffect(() => {
    const ac = new AbortController()
    api.aiAudit({ q: query, type, chat, limit }, ac.signal).then(
      (d) => {
        setData(d)
        setError('')
      },
      (e: Error) => !ac.signal.aborted && setError(e.message),
    )
    return () => ac.abort()
  }, [query, type, chat, limit, version])

  const records = data?.records ?? []
  const move = (e: React.KeyboardEvent) => {
    const step = e.key === 'ArrowDown' ? 1 : e.key === 'ArrowUp' ? -1 : 0
    if (!step) return
    e.preventDefault()
    const i = Math.min(Math.max(records.findIndex((r) => r.id === selected) + step, 0), records.length - 1)
    if (!records[i]) return
    setSelected(records[i].id)
    const row = e.currentTarget.children[i] as HTMLElement | undefined
    row?.querySelector('button')?.focus()
  }

  return (
    <div className="ai-audit">
      <div className="ai-audit-filters">
        <input className="ai-audit-q" type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search messages, tool calls and results" aria-label="Search the audit log" />
        <select value={type} onChange={(e) => setType(e.target.value as AuditType | '')} aria-label="Type">
          <option value="">All types</option>
          {Object.entries(TYPES).map(([k, t]) => (
            <option key={k} value={k}>
              {t.label}
            </option>
          ))}
        </select>
        <select className="ai-audit-chat" value={chat} onChange={(e) => setChat(e.target.value)} aria-label="Chat">
          <option value="">All chats</option>
          {data?.chats.map((c) => (
            <option key={c.id} value={c.id}>
              {new Date(c.time).toLocaleString()} · {c.title}
            </option>
          ))}
        </select>
        <span className="muted small" role="status">
          {data && `${data.total.toLocaleString()} ${data.total === 1 ? 'record' : 'records'}`}
        </span>
        <span className="spacer" />
        <a className="btn small" href="/api/ai/audit/file" title="The whole log, one JSON record per line">
          Download
        </a>
      </div>
      {error && <div className="notice err" role="alert">{error}</div>}
      {!!data?.damaged && (
        <div className="notice warn">{data.damaged} damaged records in the log file could not be read, for example because of a crash or an edit.</div>
      )}
      <div className="ai-audit-body">
        <ul className="ai-audit-list" aria-label="Records, newest first" onKeyDown={move}>
          {records.map((r) => (
            <li key={r.id}>
              <button className={`ai-audit-row${selected === r.id ? ' on' : ''}`} aria-current={selected === r.id} onClick={() => setSelected(r.id)}>
                <span className="ai-audit-row-head">
                  <span className={`pill ai-type ${r.type}${r.status === 'failed' || r.status === 'denied' ? ' bad' : ''}`}>{TYPES[r.type]?.label ?? r.type}</span>
                  <span className="muted small">{TYPES[r.type]?.dir}</span>
                  {r.agent && <span className="small">{r.agent}</span>}
                  <span className="spacer" />
                  <span className="muted small">{new Date(r.time).toLocaleString()}</span>
                </span>
                <span className="ai-audit-text">{headline(r)}</span>
              </button>
            </li>
          ))}
          {!data && !error && <li className="muted pad">Loading…</li>}
          {data && records.length === 0 && <li className="muted pad">{data.chats.length ? 'Nothing matches.' : 'Nothing is recorded yet. Chats with the assistant appear here.'}</li>}
          {data && data.total > records.length && records.length < 2000 && (
            <li className="pad">
              <button className="btn small" onClick={() => setLimit((n) => n + PAGE)}>
                Show older
              </button>
            </li>
          )}
        </ul>
        {selected === null ? (
          <div className="ai-audit-detail muted">Select a record to read it in full.</div>
        ) : (
          <Detail key={selected} id={selected} q={query} onChat={chat ? undefined : setChat} />
        )}
      </div>
    </div>
  )
}

function Detail({ id, q, onChat }: { id: number; q: string; onChat?: (chat: string) => void }) {
  const [r, setR] = useState<AuditRecord | null>(null)
  const [error, setError] = useState('')
  const root = useRef<HTMLDivElement>(null)
  const re = useMemo(() => searchRegExp({ q, regex: false }, 'gi'), [q])
  const found = useSearchHighlight(root, r ? re : null, `${id} ${q}`)

  useEffect(() => {
    api.aiAuditRecord(id).then(setR, (e: Error) => setError(e.message))
  }, [id])

  if (!r) return <div className="ai-audit-detail muted">{error || 'Loading…'}</div>
  const facts: [string, string | undefined][] = [
    ['Time', new Date(r.time).toLocaleString()],
    ['Chat', r.chat],
    ['Agent', r.agent],
    ['Capture session', r.session],
    ['Model', r.model],
    ['Address', r.url],
    ['Tool', r.tool],
    ['Outcome', r.status],
    ['Messages sent', r.request && `${r.request.messages}${r.request.shortened ? `, ${r.request.shortened} tool results without their data` : ''}`],
    ['Tokens', r.request && `${r.request.promptTokens.toLocaleString()} sent, ${r.request.completionTokens.toLocaleString()} received`],
    ['Duration', r.request && `${(r.request.ms / 1000).toFixed(1)} s`],
    ['Tools offered', r.request && (r.request.tools.join(', ') || 'none')],
  ]
  return (
    <div className="ai-audit-detail" ref={root}>
      <div className="ai-input-row" data-search-ignore>
        <h3>{TYPES[r.type]?.label ?? r.type}</h3>
        {re && (
          <span className="small muted" role="status">
            {found.count} {found.count === 1 ? 'match' : 'matches'}
          </span>
        )}
        {found.count > 1 && (
          <button className="btn small" onClick={() => found.go(1)}>
            Next match
          </button>
        )}
        <span className="spacer" />
        {r.chat && onChat && (
          <button className="btn small" onClick={() => onChat(r.chat!)}>
            Show this chat
          </button>
        )}
        <CopyButton text={() => JSON.stringify(r, null, 2)} />
      </div>
      {error && <div className="notice err" role="alert">{error}</div>}
      <table className="ai-facts">
        <tbody>
          {facts.map(
            ([k, v]) =>
              v && (
                <tr key={k}>
                  <th scope="row">{k}</th>
                  <td>{v}</td>
                </tr>
              ),
          )}
        </tbody>
      </table>
      {r.text && <pre className="code wrap">{pretty(r.text)}</pre>}
      {r.calls?.map((c, i) => (
        <pre key={i} className="code wrap">
          {c.tool} {pretty(c.args)}
        </pre>
      ))}
      {r.raw !== undefined && (
        <details>
          <summary className="small">As received from the provider</summary>
          <pre className="code wrap">{JSON.stringify(r.raw, null, 2)}</pre>
        </details>
      )}
    </div>
  )
}
