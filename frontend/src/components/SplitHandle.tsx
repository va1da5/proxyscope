interface Props {
  /** vertical: a vertical line between left and right panes. */
  orientation: 'vertical' | 'horizontal'
  label: string
  container: React.RefObject<HTMLElement | null>
  /** Share of the container given to the first pane. */
  value: number
  range: { min: number; max: number }
  initial: number
  onChange: (value: number) => void
}

const STEP = 0.02

/** Divider between two panes: drag it, use the arrow keys, or double-click to reset. */
export function SplitHandle({ orientation, label, container, value, range, initial, onChange }: Props) {
  const vertical = orientation === 'vertical'
  const set = (v: number) => onChange(Math.min(range.max, Math.max(range.min, v)))

  const onPointerDown = (e: React.PointerEvent<HTMLElement>) => {
    const el = container.current
    if (!el || e.button !== 0) return
    e.preventDefault()
    const handle = e.currentTarget
    handle.setPointerCapture(e.pointerId)
    document.body.classList.add('resizing')
    const move = (ev: PointerEvent) => {
      const r = el.getBoundingClientRect()
      set(vertical ? (ev.clientX - r.left) / r.width : (ev.clientY - r.top) / r.height)
    }
    const end = () => {
      handle.removeEventListener('pointermove', move)
      handle.removeEventListener('lostpointercapture', end)
      document.body.classList.remove('resizing')
    }
    handle.addEventListener('pointermove', move)
    handle.addEventListener('lostpointercapture', end) // follows pointerup and pointercancel
  }

  const onKeyDown = (e: React.KeyboardEvent) => {
    const step = { [vertical ? 'ArrowLeft' : 'ArrowUp']: -STEP, [vertical ? 'ArrowRight' : 'ArrowDown']: STEP }[e.key]
    if (!step) return
    e.preventDefault()
    set(value + step)
  }

  return (
    <div
      className={`split-handle ${orientation}`}
      role="separator"
      tabIndex={0}
      aria-orientation={orientation}
      aria-label={label}
      aria-valuenow={Math.round(value * 100)}
      aria-valuemin={Math.round(range.min * 100)}
      aria-valuemax={Math.round(range.max * 100)}
      title="Drag or use the arrow keys to resize · double-click to reset"
      onPointerDown={onPointerDown}
      onKeyDown={onKeyDown}
      onDoubleClick={() => onChange(initial)}
    />
  )
}
