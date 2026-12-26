import { useState } from 'react'
import { api } from '../api'
import type { SessionInfo } from '../api'
import { formatBytes } from '../format'
import { ConfirmDialog } from './ConfirmDialog'
import { Modal } from './Panels'

interface Props {
  sessions: SessionInfo[]
  onOpen: (id: string) => void
  onResume: (id: string) => void
  /** Reloads the list after a change; deleted holds the removed sessions. */
  onChanged: (deleted: string[]) => void
  onClose: () => void
}

/** Manage capture files: name, open, resume and delete them. */
export function SessionsDialog({ sessions, onOpen, onResume, onChanged, onClose }: Props) {
  const [picked, setPicked] = useState<ReadonlySet<string>>(new Set())
  const [confirming, setConfirming] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const deletable = sessions.filter((s) => !s.live)
  const chosen = deletable.filter((s) => picked.has(s.id))

  const toggle = (id: string) => {
    const n = new Set(picked)
    if (!n.delete(id)) n.add(id)
    setPicked(n)
  }

  const rename = async (s: SessionInfo, name: string) => {
    if (name.trim() === (s.name ?? '')) return
    try {
      await api.renameSession(s.id, name)
      setError('')
      onChanged([])
    } catch (e) {
      setError(`Could not rename ${s.id}: ${(e as Error).message}`)
    }
  }

  const remove = async () => {
    setConfirming(false)
    setBusy(true)
    const gone: string[] = []
    const failed: string[] = []
    for (const s of chosen) {
      try {
        await api.deleteSession(s.id)
        gone.push(s.id)
      } catch (e) {
        failed.push(`${s.id}: ${(e as Error).message}`)
      }
    }
    setBusy(false)
    setPicked(new Set())
    setError(failed.length ? `Could not delete ${failed.join('; ')}` : '')
    onChanged(gone)
  }

  return (
    <Modal title="Capture sessions" onClose={onClose}>
      <p className="muted small">
        ProxyScope continues the last session when it starts. Resume an older one to add new traffic to it, or start a new one from the Capture menu.
      </p>
      {error && <div className="notice err" role="alert">{error}</div>}
      <table className="modules sessions">
        <thead>
          <tr>
            <th>
              <input
                type="checkbox"
                aria-label="Select all sessions"
                checked={deletable.length > 0 && chosen.length === deletable.length}
                onChange={(e) => setPicked(new Set(e.target.checked ? deletable.map((s) => s.id) : []))}
              />
            </th>
            <th>Name</th>
            <th>Requests</th>
            <th>Size</th>
            <th>Last change</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {sessions.map((s) => (
            <tr key={s.id}>
              <td>{!s.live && <input type="checkbox" checked={picked.has(s.id)} onChange={() => toggle(s.id)} aria-label={`Select ${s.name || s.id}`} />}</td>
              <td>
                <input
                  className="session-name"
                  defaultValue={s.name ?? ''}
                  placeholder="Add a name"
                  maxLength={100}
                  aria-label={`Name of ${s.id}`}
                  onBlur={(e) => rename(s, e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && e.currentTarget.blur()}
                />
                <div className="muted small mono">{s.id}</div>
              </td>
              <td title={s.count < 0 ? 'Known once the session is opened' : undefined}>{s.count < 0 ? '—' : s.count.toLocaleString()}</td>
              <td>{formatBytes(s.size)}</td>
              <td>{new Date(s.modified).toLocaleString()}</td>
              <td className="session-actions">
                {s.live ? (
                  <span className="muted small">● Recording</span>
                ) : (
                  <>
                    <button className="btn small" onClick={() => onOpen(s.id)}>
                      Open
                    </button>
                    <button className="btn small" onClick={() => onResume(s.id)} title="Record new traffic into this session">
                      Resume
                    </button>
                  </>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="modal-actions">
        <span className="small" role="status">
          {chosen.length > 0 && `${chosen.length} selected · ${formatBytes(chosen.reduce((n, s) => n + s.size, 0))}`}
        </span>
        <span className="spacer" />
        <button className="btn danger" onClick={() => setConfirming(true)} disabled={chosen.length === 0 || busy}>
          {busy ? 'Deleting…' : 'Delete selected…'}
        </button>
      </div>
      {confirming && (
        <ConfirmDialog
          title={`Delete ${chosen.length} session${chosen.length === 1 ? '' : 's'}?`}
          confirmLabel="Delete"
          danger
          onCancel={() => setConfirming(false)}
          onConfirm={remove}
        >
          <p>Their notes, artifacts and findings are deleted too. AI chats and the audit log can still hold parts of them. This cannot be undone.</p>
        </ConfirmDialog>
      )}
    </Modal>
  )
}
