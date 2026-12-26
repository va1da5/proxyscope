import { useEffect, useState } from 'react'
import { api } from '../api'
import type { AIChatInfo } from '../api'
import { ConfirmDialog } from '../components/ConfirmDialog'

/** Saved chats, latest first. Opening one continues it where it ended. */
export function ChatList({ current, busy, onOpen, onDelete }: { current: string; busy: boolean; onOpen: (id: string) => void; onDelete: (id: string) => Promise<void> }) {
  const [chats, setChats] = useState<AIChatInfo[] | null>(null)
  const [error, setError] = useState('')
  const [remove, setRemove] = useState<AIChatInfo | null>(null)
  const [version, setVersion] = useState(0)

  useEffect(() => {
    let live = true
    api.aiChats().then((c) => live && setChats(c), (e: Error) => live && setError(e.message))
    return () => {
      live = false
    }
  }, [current, busy, version])

  return (
    <div className="ai-notes">
      <p className="muted small">Chats are saved on this computer and stay after ProxyScope is closed.{busy && ' Stop the assistant to open another one.'}</p>
      {error && <div className="notice err" role="alert">{error}</div>}
      <ul>
        {chats?.map((c) => (
          <li key={c.id}>
            <button className="link-btn ai-chat-title" disabled={busy || c.id === current} aria-current={c.id === current} onClick={() => onOpen(c.id)}>
              {c.title}
            </button>
            <span className="ai-input-row small muted">
              <span title={`About ${c.session}`}>
                {c.id === current && 'Open · '}
                {new Date(c.updated).toLocaleString()} · {c.question} {c.question === 1 ? 'question' : 'questions'}
              </span>
              <span className="spacer" />
              <button className="link-btn small" aria-label={`Delete chat ${c.title}`} disabled={busy && c.id === current} onClick={() => setRemove(c)}>
                Delete
              </button>
            </span>
          </li>
        ))}
      </ul>
      {!chats && !error && <p className="muted small">Loading…</p>}
      {chats?.length === 0 && <p className="muted small">No saved chats yet.</p>}
      {remove && (
        <ConfirmDialog
          title="Delete this chat?"
          confirmLabel="Delete"
          danger
          onCancel={() => setRemove(null)}
          onConfirm={() => {
            setRemove(null)
            void onDelete(remove.id).then(() => setVersion((v) => v + 1))
          }}
        >
          <p>“{remove.title}” is deleted. This cannot be undone. Case notes stay, and so do its records in the audit log.</p>
        </ConfirmDialog>
      )}
    </div>
  )
}
