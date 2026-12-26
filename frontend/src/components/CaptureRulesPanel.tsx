import { useEffect, useMemo, useState } from 'react'
import { api } from '../api'
import type { CaptureRules, IgnoreMode } from '../api'
import { Modal } from './Panels'

const PRESETS: { label: string; patterns: string[] }[] = [
  { label: 'Images', patterns: ['image/*'] },
  { label: 'Fonts', patterns: ['font/*', 'application/font-woff', 'application/x-font-woff', 'application/vnd.ms-fontobject'] },
  { label: 'Video', patterns: ['video/*'] },
  { label: 'Audio', patterns: ['audio/*'] },
  { label: 'Stylesheets', patterns: ['text/css'] },
  { label: 'JavaScript', patterns: ['application/javascript', 'text/javascript', 'application/x-javascript'] },
  { label: 'WebAssembly', patterns: ['application/wasm'] },
  { label: 'Binary downloads', patterns: ['application/octet-stream'] },
  { label: 'Archives', patterns: ['application/zip', 'application/gzip', 'application/x-tar'] },
]

// Mirrors the server-side validation in internal/rules.
const PATTERN = /^(\*\/\*|[a-z0-9][a-z0-9!#$&^_.+-]*\/(\*|[a-z0-9][a-z0-9!#$&^_.+-]*))$/

function normalizeMime(input: string): string {
  return input.split(';')[0].trim().toLowerCase()
}

interface Props {
  onClose: () => void
  /** Pattern to pre-add (e.g. from "Ignore this type" in the detail pane). */
  seed?: string
}

export function CaptureRulesPanel({ onClose, seed }: Props) {
  const [saved, setSaved] = useState<CaptureRules | null>(null)
  const [patterns, setPatterns] = useState<string[]>([])
  const [mode, setMode] = useState<IgnoreMode>('metadata')
  const [custom, setCustom] = useState('')
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    api
      .captureRules()
      .then((r) => {
        setSaved(r)
        setMode(r.mode)
        const list = [...r.ignoreMime]
        if (seed && PATTERN.test(seed) && !list.includes(seed)) list.push(seed)
        setPatterns(list)
      })
      .catch((e) => setError(String(e.message ?? e)))
  }, [seed])

  const dirty = useMemo(() => {
    if (!saved) return false
    const a = [...patterns].sort().join(',')
    const b = [...saved.ignoreMime].sort().join(',')
    return a !== b || mode !== saved.mode
  }, [patterns, mode, saved])

  const togglePreset = (ps: string[], on: boolean) => {
    setPatterns((cur) => (on ? [...cur, ...ps.filter((p) => !cur.includes(p))] : cur.filter((p) => !ps.includes(p))))
  }

  const addCustom = () => {
    const p = normalizeMime(custom)
    if (!p) return
    if (!PATTERN.test(p)) {
      setError(`"${p}" is not a valid MIME pattern. Use type/subtype, type/* or */*.`)
      return
    }
    setError('')
    setPatterns((cur) => (cur.includes(p) ? cur : [...cur, p]))
    setCustom('')
  }

  const save = async () => {
    setSaving(true)
    setError('')
    try {
      const r = await api.setCaptureRules({ ignoreMime: patterns, mode })
      setSaved(r)
      setPatterns(r.ignoreMime)
      setMode(r.mode)
      onClose()
    } catch (e) {
      setError(String((e as Error).message))
    } finally {
      setSaving(false)
    }
  }

  const presetPatterns = new Set(PRESETS.flatMap((p) => p.patterns))
  const customPatterns = patterns.filter((p) => !presetPatterns.has(p))

  return (
    <Modal title="Capture rules" onClose={onClose} dirty={dirty}>
      <p className="muted">
        Exchanges whose request or response <code>Content-Type</code> matches one of these MIME types are handled as
        selected below. Rules apply to new traffic right away. Traffic is always forwarded unchanged; only what is
        recorded changes.
      </p>

      <h4>Ignored MIME types</h4>
      <div className="preset-grid">
        {PRESETS.map((p) => {
          const on = p.patterns.every((x) => patterns.includes(x))
          const partial = !on && p.patterns.some((x) => patterns.includes(x))
          return (
            <label key={p.label} className="check preset" title={p.patterns.join(', ')}>
              <input
                type="checkbox"
                checked={on}
                ref={(el) => {
                  if (el) el.indeterminate = partial
                }}
                onChange={(e) => togglePreset(p.patterns, e.target.checked)}
              />
              <span>
                {p.label} <span className="muted small">{p.patterns[0]}</span>
              </span>
            </label>
          )
        })}
      </div>

      <div className="custom-mime">
        <input
          placeholder="Add a MIME type, e.g. application/pdf or text/*"
          value={custom}
          onChange={(e) => setCustom(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && addCustom()}
          aria-label="Custom MIME type"
        />
        <button className="btn" onClick={addCustom} disabled={!custom.trim()}>
          Add
        </button>
      </div>

      {patterns.length > 0 ? (
        <div className="chips" aria-label="Selected MIME types">
          {[...patterns].sort().map((p) => (
            <span key={p} className={`chip${customPatterns.includes(p) ? ' custom' : ''}`}>
              {p}
              <button aria-label={`Remove ${p}`} onClick={() => setPatterns((cur) => cur.filter((x) => x !== p))}>
                ✕
              </button>
            </span>
          ))}
        </div>
      ) : (
        <div className="muted small pad-y">No MIME types ignored. Everything is captured.</div>
      )}

      <h4>For matching exchanges</h4>
      <div className="mode-options">
        <label className={`mode-option${mode === 'metadata' ? ' on' : ''}`}>
          <input type="radio" name="ignore-mode" checked={mode === 'metadata'} onChange={() => setMode('metadata')} />
          <span>
            <strong>Track without body</strong>
            <span className="muted small">
              Keep them in the list with URL, headers, status, size and timing. The body of the matching message is not
              stored.
            </span>
          </span>
        </label>
        <label className={`mode-option${mode === 'drop' ? ' on' : ''}`}>
          <input type="radio" name="ignore-mode" checked={mode === 'drop'} onChange={() => setMode('drop')} />
          <span>
            <strong>Don't track</strong>
            <span className="muted small">
              Don't record them at all. They won't appear in the list or in capture files.
            </span>
          </span>
        </label>
      </div>

      {error && <div className="notice err" role="alert">{error}</div>}

      <div className="modal-actions">
        <span className="muted small">
          {saved?.ignored ? `${saved.ignored.toLocaleString()} exchanges not tracked since start` : ''}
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
