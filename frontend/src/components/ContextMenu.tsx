import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { Swatches } from './Highlight'
import type { HighlightColor } from '../highlight'

export interface MenuItem {
  label: string
  onSelect: () => void
  danger?: boolean
  separatorBefore?: boolean
  disabled?: boolean
  title?: string
  /** Right-aligned hint, e.g. a keyboard shortcut. */
  hint?: string
}

/** A labelled row of highlight color buttons. */
export interface SwatchRow {
  type: 'swatches'
  label: string
  current?: string
  onPick: (color: HighlightColor | '') => void
  separatorBefore?: boolean
}

/** A labelled segmented switch; stays open on pick so the change can be previewed. */
export interface ChoiceRow {
  type: 'choice'
  label: string
  value: string
  options: { value: string; label: string; title?: string }[]
  onPick: (value: string) => void
  separatorBefore?: boolean
}

export type MenuEntry = MenuItem | SwatchRow | ChoiceRow

interface Props {
  x: number
  y: number
  items: MenuEntry[]
  onClose: () => void
}

/** A small positioned menu that closes on outside click, Escape or scroll. */
export function ContextMenu({ x, y, items, onClose }: Props) {
  const ref = useRef<HTMLDivElement>(null)
  const [pos, setPos] = useState({ left: x, top: y })
  const [opener] = useState(() => document.activeElement)
  // Before onClose, so a dialog the item opens knows where focus should return to.
  const refocus = () => opener instanceof HTMLElement && opener.focus({ preventScroll: true })

  useLayoutEffect(() => {
    const el = ref.current
    if (!el) return
    const r = el.getBoundingClientRect()
    setPos({
      left: Math.max(4, Math.min(x, window.innerWidth - r.width - 4)),
      top: Math.max(4, Math.min(y, window.innerHeight - r.height - 4)),
    })
    el.querySelector<HTMLButtonElement>('button:not(:disabled)')?.focus()
  }, [x, y])

  useEffect(() => {
    const close = (e: Event) => {
      if (e instanceof KeyboardEvent) {
        if (e.key !== 'Escape') return
        e.preventDefault() // handled: App must not also close the detail pane
        if (opener instanceof HTMLElement) opener.focus({ preventScroll: true })
      }
      if (e.type === 'mousedown' && ref.current?.contains(e.target as Node)) return
      onClose()
    }
    window.addEventListener('mousedown', close)
    window.addEventListener('keydown', close, true)
    window.addEventListener('blur', close)
    window.addEventListener('resize', close)
    return () => {
      window.removeEventListener('mousedown', close)
      window.removeEventListener('keydown', close, true)
      window.removeEventListener('blur', close)
      window.removeEventListener('resize', close)
    }
  }, [onClose, opener])

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return
    e.preventDefault()
    const buttons = [...(ref.current?.querySelectorAll<HTMLButtonElement>('button:not(:disabled)') ?? [])]
    const i = buttons.indexOf(document.activeElement as HTMLButtonElement)
    const next = e.key === 'ArrowDown' ? (i + 1) % buttons.length : (i - 1 + buttons.length) % buttons.length
    buttons[next]?.focus()
  }

  return (
    <div ref={ref} className="ctx-menu" role="menu" style={pos} onKeyDown={onKeyDown}>
      {items.map((it, i) =>
        'type' in it && it.type === 'choice' ? (
          <div key={i}>
            {it.separatorBefore && <div className="ctx-sep" role="separator" />}
            <div className="ctx-choice" role="group" aria-label={it.label}>
              <span className="muted small">{it.label}</span>
              <span className="seg">
                {it.options.map((o) => (
                  <button
                    key={o.value}
                    role="menuitemradio"
                    aria-checked={it.value === o.value}
                    className={it.value === o.value ? 'on' : ''}
                    title={o.title}
                    onClick={() => it.onPick(o.value)}
                  >
                    {o.label}
                  </button>
                ))}
              </span>
            </div>
          </div>
        ) : 'type' in it ? (
          <div key={i}>
            {it.separatorBefore && <div className="ctx-sep" role="separator" />}
            <div className="ctx-swatches">
              <span className="muted small">{it.label}</span>
              <Swatches
                current={it.current}
                onPick={(c) => {
                  refocus()
                  onClose()
                  it.onPick(c)
                }}
              />
            </div>
          </div>
        ) : (
        <div key={i}>
          {it.separatorBefore && <div className="ctx-sep" role="separator" />}
          <button
            role="menuitem"
            className={it.danger ? 'danger' : ''}
            disabled={it.disabled}
            title={it.title}
            onClick={() => {
              refocus()
              onClose()
              it.onSelect()
            }}
          >
            {it.label}
            {it.hint && <span className="ctx-hint">{it.hint}</span>}
          </button>
        </div>
        ),
      )}
    </div>
  )
}
