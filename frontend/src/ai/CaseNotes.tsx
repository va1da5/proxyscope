import { useEffect, useState } from 'react'
import { api } from '../api'
import type { CaseNote } from '../api'
import { ConfirmDialog } from '../components/ConfirmDialog'

/** Facts recorded for the session. Every agent gets them, so nobody has to read the traffic again. */
export function CaseNotes({ session, version }: { session: string; version: number }) {
  const [notes, setNotes] = useState<CaseNote[] | null>(null)
  const [edit, setEdit] = useState<{ id: number; text: string; important?: boolean } | null>(null)
  const [removing, setRemoving] = useState<CaseNote | null>(null)
  const [error, setError] = useState('')
  const fail = (e: Error) => setError(e.message)

  useEffect(() => {
    let current = true
    api.notes(session).then((n) => current && setNotes(n), (e: Error) => current && setError(e.message))
    return () => {
      current = false
    }
  }, [session, version])

  const save = (note: { id: number; text: string; important?: boolean }) =>
    api.setNote(session, note).then((n) => {
      setNotes(n)
      setEdit(null)
      setError('')
    }, fail)

  const form = edit && (
    <form
      className="ai-note-form"
      onSubmit={(e) => {
        e.preventDefault()
        if (edit.text.trim()) void save(edit)
      }}
    >
      <textarea autoFocus aria-label="Note" rows={3} maxLength={300} value={edit.text} onChange={(e) => setEdit({ ...edit, text: e.target.value })} />
      <label className="check ai-check">
        <input type="checkbox" checked={!!edit.important} onChange={(e) => setEdit({ ...edit, important: e.target.checked })} />
        Important: the AI must follow it up or say why not
      </label>
      <div className="ai-input-row">
        <button className="btn small primary" disabled={!edit.text.trim()}>
          Save
        </button>
        <button type="button" className="btn small" onClick={() => setEdit(null)}>
          Cancel
        </button>
      </div>
    </form>
  )

  return (
    <div className="ai-notes">
      <p className="muted small">Facts for this capture session. They are sent to the AI provider with your questions, so agents don't have to look them up again. Agents already at work get new ones with their next step.</p>
      {error && <div className="notice err" role="alert">{error}</div>}
      <ul>
        {notes?.map((n) =>
          edit?.id === n.id ? (
            <li key={n.id}>{form}</li>
          ) : (
            <li key={n.id}>
              <span>
                {n.important && <span className="warn-text small">⚑ Important </span>}
                {n.text}
              </span>
              <span className="ai-input-row small muted">
                {n.ai ? 'AI' : 'You'} · {new Date(n.time).toLocaleString()}
                <span className="spacer" />
                <button className="link-btn small" aria-label={`Edit note ${n.id}`} onClick={() => setEdit({ id: n.id, text: n.text, important: n.important })}>
                  Edit
                </button>
                <button className="link-btn small" aria-label={`Remove note ${n.id}`} onClick={() => setRemoving(n)}>
                  Remove
                </button>
              </span>
            </li>
          ),
        )}
      </ul>
      {!notes && !error && <p className="muted small">Loading…</p>}
      {notes?.length === 0 && <p className="muted small">No notes yet.</p>}
      {edit?.id === 0 ? form : <button className="btn small" onClick={() => setEdit({ id: 0, text: '' })}>Add note</button>}
      {removing && (
        <ConfirmDialog
          title="Remove this note?"
          confirmLabel="Remove"
          danger
          onCancel={() => setRemoving(null)}
          onConfirm={() => {
            setRemoving(null)
            void save({ id: removing.id, text: '' })
          }}
        >
          <p className="wrap-any">“{removing.text}”</p>
          <p>Agents no longer get it. This cannot be undone.</p>
        </ConfirmDialog>
      )}
    </div>
  )
}
