import { useEffect, useMemo, useState } from 'react'
import { api } from '../api'
import type { Scope } from '../api'
import type { ScopeList } from '../scope'
import { Modal } from './Panels'

interface Props {
  onClose: () => void
  onSaved: (scope: Scope) => void
}

function PrefixList({
  title,
  hint,
  placeholder,
  items,
  onChange,
  emptyText,
}: {
  title: string
  hint: string
  placeholder: string
  items: string[]
  onChange: (items: string[]) => void
  emptyText: string
}) {
  const [draft, setDraft] = useState('')
  const add = () => {
    // Allow pasting several prefixes at once (newline/comma separated).
    const parts = draft
      .split(/[\n,]/)
      .map((p) => p.trim())
      .filter(Boolean)
    if (!parts.length) return
    onChange([...items, ...parts.filter((p) => !items.includes(p))])
    setDraft('')
  }
  return (
    <section className="scope-list">
      <h4>{title}</h4>
      <p className="muted small">{hint}</p>
      <div className="custom-mime">
        <input
          placeholder={placeholder}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && add()}
          aria-label={`${title}: add prefix`}
        />
        <button className="btn" onClick={add} disabled={!draft.trim()}>
          Add
        </button>
      </div>
      {items.length === 0 ? (
        <div className="muted small pad-y">{emptyText}</div>
      ) : (
        <ul className="prefix-rows">
          {items.map((p, i) => (
            <li key={p}>
              <code>{p}</code>
              <button
                className="btn icon"
                aria-label={`Remove ${p}`}
                onClick={() => onChange(items.filter((_, j) => j !== i))}
              >
                ✕
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}

export function ScopePanel({ onClose, onSaved }: Props) {
  const [saved, setSaved] = useState<Scope | null>(null)
  const [draft, setDraft] = useState<Scope>({ include: [], exclude: [] })
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)
  const [testURL, setTestURL] = useState('')
  const [testResult, setTestResult] = useState<{ url: string; inScope?: boolean; error?: string } | null>(null)

  useEffect(() => {
    api
      .scope()
      .then((s) => {
        setSaved(s)
        setDraft({ include: s.include, exclude: s.exclude })
      })
      .catch((e) => setError(String(e.message ?? e)))
  }, [])

  // Live "test a URL" against the unsaved draft.
  useEffect(() => {
    const url = testURL.trim()
    if (!url) return
    const t = setTimeout(() => {
      api
        .testScope(draft, url)
        .then((r) => setTestResult({ url, inScope: r.inScope }))
        .catch((e) => setTestResult({ url, error: String(e.message ?? e) }))
    }, 200)
    return () => clearTimeout(t)
  }, [testURL, draft])

  const dirty = useMemo(
    () =>
      !!saved &&
      (saved.include.join('\n') !== draft.include.join('\n') || saved.exclude.join('\n') !== draft.exclude.join('\n')),
    [saved, draft],
  )

  const setList = (list: ScopeList) => (items: string[]) => setDraft((d) => ({ ...d, [list]: items }))

  const save = async () => {
    setSaving(true)
    setError('')
    try {
      const s = await api.setScope(draft)
      onSaved(s)
      onClose()
    } catch (e) {
      setError(String((e as Error).message))
    } finally {
      setSaving(false)
    }
  }

  const shownTest = testURL.trim() && testResult?.url === testURL.trim() ? testResult : null

  return (
    <Modal title="Scope" onClose={onClose} dirty={dirty}>
      <p className="muted">
        Scope limits which requests are recorded. Out-of-scope traffic is still forwarded, just never recorded. HTTPS
        hosts that cannot be in scope are passed through without decryption.
      </p>
      <details className="scope-help">
        <summary>Prefix syntax</summary>
        <ul className="small">
          <li>
            <code>api.example.com</code> matches the whole host over http and https.
          </li>
          <li>
            <code>https://api.example.com/v1</code> matches only https URLs whose path starts with <code>/v1</code>.
            Paths are case-sensitive and match by plain prefix, so <code>/v1</code> also matches <code>/v10</code>. Add
            a trailing slash to avoid that.
          </li>
          <li>
            <code>*.example.com</code> matches example.com and all of its subdomains.
          </li>
          <li>
            <code>localhost:3000</code> limits the rule to one port. Without a port, any port matches.
          </li>
        </ul>
      </details>

      <PrefixList
        title="Include"
        hint="Only requests matching one of these prefixes are recorded."
        placeholder="e.g. https://api.example.com/v1 or *.example.com"
        items={draft.include}
        onChange={setList('include')}
        emptyText="No include prefixes: everything is in scope (minus exclusions)."
      />
      <PrefixList
        title="Exclude"
        hint="Requests matching these prefixes are never recorded, even if they are included above."
        placeholder="e.g. api.example.com/health or *.analytics.com"
        items={draft.exclude}
        onChange={setList('exclude')}
        emptyText="No exclusions."
      />

      <section>
        <h4>Test a URL</h4>
        <div className="scope-test">
          <input
            placeholder="https://api.example.com/v1/users"
            value={testURL}
            onChange={(e) => setTestURL(e.target.value)}
            aria-label="URL to test against the scope"
          />
          {shownTest &&
            (shownTest.error ? (
              <span className="pill st-err">{shownTest.error}</span>
            ) : shownTest.inScope ? (
              <span className="pill st-2">In scope: recorded</span>
            ) : (
              <span className="pill st-4">Out of scope: not recorded</span>
            ))}
        </div>
      </section>

      {error && <div className="notice err" role="alert">{error}</div>}

      <div className="modal-actions">
        <span className="muted small">
          {saved?.outOfScope ? `${saved.outOfScope.toLocaleString()} requests/connections out of scope since start` : ''}
        </span>
        <span className="spacer" />
        <button className="btn" onClick={onClose}>
          Cancel
        </button>
        <button className="btn primary" onClick={save} disabled={!dirty || saving}>
          {saving ? 'Saving…' : 'Save'}
        </button>
      </div>
    </Modal>
  )
}
