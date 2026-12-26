import { useEffect, useState } from 'react'
import { api } from '../api'
import type { ArtifactPattern, Artifacts } from '../api'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { CopyButton } from '../components/CopyButton'
import { Modal } from '../components/Panels'

interface Props {
  session: string
  /** Traffic is still being recorded to this session. */
  live: boolean
  onOpenExchange: (id: number) => void
}

const SHOWN = 500
const newPattern: ArtifactPattern = { name: '', kind: '', regex: '' }

export default function ArtifactsView({ session, live, onOpenExchange }: Props) {
  const [data, setData] = useState<Artifacts | null>(null)
  const [error, setError] = useState('')
  const [reload, setReload] = useState(0)
  const [kind, setKind] = useState('')
  const [text, setText] = useState('')
  const [reveal, setReveal] = useState(false)
  const [adding, setAdding] = useState<{ kind: string; name: string; value: string } | null>(null)
  const [patterns, setPatterns] = useState(false)
  const [removing, setRemoving] = useState<number | null>(null)

  useEffect(() => {
    const ac = new AbortController()
    let timer: ReturnType<typeof setTimeout> | undefined
    const load = () =>
      api.artifacts(session, ac.signal).then(
        (d) => {
          setData(d)
          setError('')
          if (d.pending > 0 || live) timer = setTimeout(load, d.pending > 0 ? 700 : 3000)
        },
        (e: Error) => !ac.signal.aborted && setError(e.message),
      )
    void load()
    return () => {
      ac.abort()
      clearTimeout(timer)
    }
  }, [session, live, reload])

  const change = (a: Parameters<typeof api.setArtifact>[1]) =>
    api.setArtifact(session, a).then(
      () => {
        setAdding(null)
        setReload((n) => n + 1)
      },
      (e: Error) => setError(e.message),
    )

  const items = data?.items ?? []
  const kinds = [...new Set(items.map((a) => a.kind))].sort()
  const q = text.toLowerCase()
  const found = items.filter(
    (a) => (!kind || a.kind === kind) && [a.value, a.by, ...(a.names ?? []), ...(a.hosts ?? [])].some((s) => s.toLowerCase().includes(q)),
  )

  return (
    <div className="main analytics">
      <div className="an-body">
        <div className="an-head">
          <select aria-label="Kind" value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="">All kinds ({items.length})</option>
            {kinds.map((k) => (
              <option key={k} value={k}>
                {k} ({items.filter((a) => a.kind === k).length})
              </option>
            ))}
          </select>
          <input type="search" aria-label="Filter artifacts" placeholder="Value, field, host or pattern" value={text} onChange={(e) => setText(e.target.value)} />
          <label className="check">
            <input type="checkbox" checked={reveal} onChange={(e) => setReveal(e.target.checked)} />
            Show secrets
          </label>
          <span className="spacer" />
          <button className="btn small" onClick={() => setAdding({ kind: kind || 'username', name: '', value: '' })}>
            Add artifact
          </button>
          <button className="btn small" onClick={() => setPatterns(true)}>
            Patterns…
          </button>
        </div>
        {error && <div className="notice err banner" role="alert">{error}</div>}
        {!!data?.pending && (
          <p className="an-note an-meta" role="status">
            Searching {data.pending.toLocaleString()} more exchanges.
          </p>
        )}
        <div className="an-content">
          {adding && (
            <form
              className="art-form"
              onSubmit={(e) => {
                e.preventDefault()
                void change(adding)
              }}
            >
              <input autoFocus required aria-label="Value" placeholder="Value" value={adding.value} onChange={(e) => setAdding({ ...adding, value: e.target.value })} />
              <input required aria-label="Kind of value" placeholder="Kind, e.g. username" list="art-kinds" value={adding.kind} onChange={(e) => setAdding({ ...adding, kind: e.target.value })} />
              <input aria-label="Name" placeholder="Name (optional)" maxLength={80} value={adding.name} onChange={(e) => setAdding({ ...adding, name: e.target.value })} />
              <datalist id="art-kinds">
                {['username', 'password', 'email', 'id', 'token', 'session', 'key', 'phone', 'card', 'iban', 'identity', 'birth date', 'location', 'ip'].map((k) => (
                  <option key={k} value={k} />
                ))}
              </datalist>
              <button className="btn small primary">Save</button>
              <button type="button" className="btn small" onClick={() => setAdding(null)}>
                Cancel
              </button>
            </form>
          )}
          {found.length > 0 && (
            <table className="an-table art-table">
              <thead>
                <tr>
                  <th className="art-id" title="Agents write {{artifact:ID}} to use a value">ID</th>
                  <th className="art-kind">Kind</th>
                  <th>Value</th>
                  <th>Field</th>
                  <th>Host</th>
                  <th>Found by</th>
                  <th className="an-num">Seen in</th>
                  <th className="art-actions" />
                </tr>
              </thead>
              <tbody>
                {found.slice(0, SHOWN).map((a) => (
                  <tr key={a.id}>
                    <td>{a.id}</td>
                    <td>{a.kind}</td>
                    <td className="mono art-value" title={a.secret && !reveal ? undefined : a.value}>
                      {a.secret && !reveal ? `•••••• (${a.value.length} characters)` : a.value}
                    </td>
                    <td className="mono art-value" title={a.names?.join('\n')}>{a.names?.join(', ')}</td>
                    <td className="mono art-value" title={a.hosts?.join('\n')}>{a.hosts?.join(', ')}</td>
                    <td className="art-value">{a.by}</td>
                    <td className="an-num">{a.count || ''}</td>
                    <td className="art-actions">
                      {!!a.last && (
                        <button className="link-btn small" title="Show the latest exchange with this value" onClick={() => onOpenExchange(a.last!)}>
                          #{a.last}
                        </button>
                      )}
                      <CopyButton className="link-btn small" text={a.value} title={`Copy artifact ${a.id}`} />
                      <button className="link-btn small" aria-label={`Remove artifact ${a.id}`} title="Remove; it is not captured again" onClick={() => setRemoving(a.id)}>
                        Remove
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {found.length > SHOWN && <p className="muted small">The latest {SHOWN} of {found.length} are shown. Filter to see others.</p>}
          {!data && !error && <div className="empty">Loading…</div>}
          {data && found.length === 0 && (
            <div className="empty">{items.length ? 'Nothing matches the filter.' : 'No artifacts yet. Usernames, passwords, IDs, tokens, phone and card numbers, locations and more appear here as traffic is captured.'}</div>
          )}
        </div>
      </div>
      {removing !== null && (
        <ConfirmDialog
          title={`Remove artifact ${removing}?`}
          confirmLabel="Remove"
          danger
          onCancel={() => setRemoving(null)}
          onConfirm={() => {
            setRemoving(null)
            void change({ remove: removing })
          }}
        >
          <p>The value is not captured again in this session, even if it appears in new traffic.</p>
        </ConfirmDialog>
      )}
      {patterns && (
        <PatternsDialog
          onClose={() => {
            setPatterns(false)
            setReload((n) => n + 1)
          }}
        />
      )}
    </div>
  )
}

function PatternsDialog({ onClose }: { onClose: () => void }) {
  const [list, setList] = useState<ArtifactPattern[] | null>(null)
  const [edit, setEdit] = useState<{ was: string; p: ArtifactPattern } | null>(null)
  const [error, setError] = useState('')
  const [removing, setRemoving] = useState<ArtifactPattern | null>(null)
  const fail = (e: Error) => setError(e.message)

  useEffect(() => {
    api.patterns().then(setList, fail)
  }, [])

  const save = (p: ArtifactPattern & { remove?: boolean }) =>
    api.setPattern(p).then((l) => {
      setList(l)
      setEdit(null)
      setError('')
    }, fail)

  return (
    <Modal title="Artifact patterns" onClose={onClose} dirty={!!edit}>
      <p className="muted small">
        Regular expressions (RE2) for all sessions. The first group, or the group named <code>value</code>, is what is kept. They are matched against decoded
        lines: <code>name=value</code> for URL parameters, form and JSON fields (<code>user.id=5</code>), <code>cookie name=value</code>, <code>path users=5</code> for{' '}
        <code>/users/5</code>, <code>Header: value</code>; and against HTML and text bodies as they are.
      </p>
      {error && <div className="notice err" role="alert">{error}</div>}
      <table className="modules">
        <thead>
          <tr>
            <th>On</th>
            <th>Name</th>
            <th>Kind</th>
            <th>Pattern</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {list?.map((p) => (
            <tr key={p.name}>
              <td>
                <input type="checkbox" aria-label={`Use ${p.name}`} checked={!p.off} onChange={(e) => void save({ ...p, off: !e.target.checked })} />
              </td>
              <td>
                {p.name}
                {!p.builtIn && <div className="muted small">{p.ai ? 'made by AI' : 'yours'}</div>}
              </td>
              <td>{p.kind}</td>
              <td className="mono small art-regex">{p.regex}</td>
              <td className="art-actions">
                {!p.builtIn && (
                  <>
                    <button className="link-btn small" aria-label={`Edit ${p.name}`} onClick={() => setEdit({ was: p.name, p })}>
                      Edit
                    </button>
                    <button className="link-btn small" aria-label={`Delete ${p.name}`} onClick={() => setRemoving(p)}>
                      Delete
                    </button>
                  </>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {edit ? (
        <form
          className="art-form"
          onSubmit={(e) => {
            e.preventDefault()
            void save({ ...edit.p, ai: false })
          }}
        >
          <input
            autoFocus={!edit.was}
            required
            disabled={!!edit.was}
            aria-label="Pattern name"
            placeholder="Name"
            maxLength={80}
            value={edit.p.name}
            onChange={(e) => setEdit({ ...edit, p: { ...edit.p, name: e.target.value } })}
          />
          <input required aria-label="Pattern kind" placeholder="Kind, e.g. order" value={edit.p.kind} onChange={(e) => setEdit({ ...edit, p: { ...edit.p, kind: e.target.value } })} />
          <input
            required
            className="mono"
            aria-label="Regular expression"
            placeholder="\bORD-\d+\b"
            maxLength={1000}
            value={edit.p.regex}
            onChange={(e) => setEdit({ ...edit, p: { ...edit.p, regex: e.target.value } })}
          />
          <button className="btn small primary">Save</button>
          <button type="button" className="btn small" onClick={() => setEdit(null)}>
            Cancel
          </button>
        </form>
      ) : (
        <div className="modal-actions">
          <button className="btn small" onClick={() => setEdit({ was: '', p: newPattern })}>
            New pattern
          </button>
        </div>
      )}
      {!list && !error && <div className="muted pad">Loading…</div>}
      {removing && (
        <ConfirmDialog
          title="Delete this pattern?"
          confirmLabel="Delete"
          danger
          onCancel={() => setRemoving(null)}
          onConfirm={() => {
            setRemoving(null)
            void save({ ...removing, remove: true })
          }}
        >
          <p>
            <strong className="wrap-any">{removing.name}</strong> is deleted for all sessions. This cannot be undone.
          </p>
        </ConfirmDialog>
      )}
    </Modal>
  )
}
