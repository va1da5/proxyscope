import { useEffect, useRef, useState } from 'react'
import { CLEAR_KEY, HIGHLIGHTS, highlightLabel, parseHighlightFilter } from '../highlight'
import type { HighlightColor } from '../highlight'
import { Modal } from './Panels'

/** A row of color buttons plus "clear". `current` marks the active color. */
export function Swatches({
  current,
  onPick,
  showKeys = true,
}: {
  current?: string
  onPick: (color: HighlightColor | '') => void
  showKeys?: boolean
}) {
  return (
    <span className="swatches" role="group" aria-label="Highlight color">
      {HIGHLIGHTS.map((h) => (
        <button
          key={h.id}
          type="button"
          className={`swatch hl-${h.id}${current === h.id ? ' on' : ''}`}
          aria-pressed={current === h.id}
          aria-label={`Highlight ${h.label}`}
          title={showKeys ? `${h.label} (${h.key})` : h.label}
          onClick={() => onPick(h.id)}
        />
      ))}
      <button
        type="button"
        className="swatch clear"
        aria-label="Remove highlight"
        title={showKeys ? `Remove highlight (${CLEAR_KEY})` : 'Remove highlight'}
        onClick={() => onPick('')}
      >
        ×
      </button>
    </span>
  )
}

/** Filter-bar dropdown: all entries, any highlight, or specific colors. */
export function HighlightFilter({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)
  const { any, colors } = parseHighlightFilter(value)

  useEffect(() => {
    if (!open) return
    const close = (e: Event) => {
      if (e instanceof KeyboardEvent && e.key !== 'Escape') return
      if (e.type === 'mousedown' && ref.current?.contains(e.target as Node)) return
      setOpen(false)
    }
    window.addEventListener('mousedown', close)
    window.addEventListener('keydown', close)
    return () => {
      window.removeEventListener('mousedown', close)
      window.removeEventListener('keydown', close)
    }
  }, [open])

  const toggleColor = (id: string) => {
    const next = colors.includes(id) ? colors.filter((c) => c !== id) : [...colors, id]
    // Keep palette order so the query string is stable.
    onChange(HIGHLIGHTS.map((h) => h.id).filter((c) => next.includes(c)).join(','))
  }

  const label = any ? (
    'Any highlight'
  ) : colors.length ? (
    <>
      {colors.map((c) => (
        <span key={c} className={`dot-swatch hl-${c}`} aria-hidden="true" />
      ))}
      <span className="sr-only">{colors.map(highlightLabel).join(', ')}</span>
    </>
  ) : (
    'All'
  )

  return (
    <div className="hl-filter" ref={ref}>
      <button
        type="button"
        className={`btn small${value ? ' active-scope' : ''}`}
        aria-haspopup="true"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
        title="Show only highlighted entries"
      >
        <span className="hl-filter-label">Highlights: {label}</span> ▾
      </button>
      {open && (
        <div className="ctx-menu hl-filter-menu" role="menu">
          <label className="check">
            <input type="radio" name="hl-mode" checked={!value} onChange={() => onChange('')} />
            All entries
          </label>
          <label className="check">
            <input type="radio" name="hl-mode" checked={any} onChange={() => onChange('any')} />
            Any highlight
          </label>
          <div className="ctx-sep" role="separator" />
          <div className="muted small hl-filter-hint">Only these colors</div>
          {HIGHLIGHTS.map((h) => (
            <label key={h.id} className="check">
              <input type="checkbox" checked={colors.includes(h.id)} onChange={() => toggleColor(h.id)} />
              <span className={`dot-swatch hl-${h.id}`} aria-hidden="true" />
              {h.label}
            </label>
          ))}
        </div>
      )}
    </div>
  )
}

/** Edits the note of one or more highlighted entries. */
export function NoteDialog({
  count,
  initial,
  onSave,
  onClose,
}: {
  count: number
  initial: string
  onSave: (note: string) => void
  onClose: () => void
}) {
  const [note, setNote] = useState(initial)
  return (
    <Modal title={count === 1 ? 'Highlight note' : `Note for ${count} highlighted entries`} onClose={onClose}>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          onSave(note)
        }}
      >
        <textarea
          className="note-text"
          value={note}
          maxLength={1000}
          autoFocus
          rows={4}
          placeholder="What is this entry? e.g. 'login, returns session token'"
          onChange={(e) => setNote(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) onSave(note)
          }}
        />
        <p className="muted small">
          {count > 1 ? `The note replaces the existing notes of all ${count} entries. ` : ''}Leave it empty to remove the note.
        </p>
        <div className="modal-actions">
          <span className="muted small">Ctrl/Cmd+Enter to save</span>
          <span className="spacer" />
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn primary">
            Save note
          </button>
        </div>
      </form>
    </Modal>
  )
}

