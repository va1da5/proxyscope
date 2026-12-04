import { useCallback, useEffect, useRef, useState } from 'react'

/** Repeater pane layout, shared by all tabs and remembered per browser. */
export interface RepeaterLayout {
  /** Share of the vertical space given to the editor row (rest: results). */
  editorFrac: number
  /** Script mode: share of the width given to the editor column (rest: response pane). */
  scriptFrac: number
  /** Script mode: share of the editor column's height given to the editor (rest: Data & Assertions). */
  dataFrac: number
  sideOpen: boolean
  responseOpen: boolean
  resultsOpen: boolean
  /** Raw mode: share of the width given to the request editor. */
  rawFrac: number
}

const KEY = 'ps.repeater.layout'
export const DEFAULT_LAYOUT: RepeaterLayout = {
  editorFrac: 0.6,
  scriptFrac: 0.5,
  dataFrac: 0.6,
  sideOpen: true,
  responseOpen: true,
  resultsOpen: true,
  rawFrac: 0.5,
}
export const RAW_FRAC = { min: 0.2, max: 0.8 }
export const EDITOR_FRAC = { min: 0.15, max: 0.9 }
export const SCRIPT_FRAC = { min: 0.2, max: 0.8 }
export const DATA_FRAC = { min: 0.2, max: 0.85 }

const clamp = (v: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, v))

function load(): RepeaterLayout {
  try {
    const v = JSON.parse(localStorage.getItem(KEY) ?? 'null')
    if (v && typeof v === 'object') {
      return {
        editorFrac: clamp(Number(v.editorFrac) || DEFAULT_LAYOUT.editorFrac, EDITOR_FRAC.min, EDITOR_FRAC.max),
        scriptFrac: clamp(Number(v.scriptFrac) || DEFAULT_LAYOUT.scriptFrac, SCRIPT_FRAC.min, SCRIPT_FRAC.max),
        dataFrac: clamp(Number(v.dataFrac) || DEFAULT_LAYOUT.dataFrac, DATA_FRAC.min, DATA_FRAC.max),
        sideOpen: v.sideOpen !== false,
        responseOpen: v.responseOpen !== false,
        resultsOpen: v.resultsOpen !== false,
        rawFrac: clamp(Number(v.rawFrac) || DEFAULT_LAYOUT.rawFrac, RAW_FRAC.min, RAW_FRAC.max),
      }
    }
  } catch {
    /* storage unavailable or invalid */
  }
  return { ...DEFAULT_LAYOUT }
}

export function useRepeaterLayout() {
  const [layout, setLayout] = useState<RepeaterLayout>(load)
  useEffect(() => {
    const t = setTimeout(() => {
      try {
        localStorage.setItem(KEY, JSON.stringify(layout))
      } catch {
        /* ignore */
      }
    }, 200)
    return () => clearTimeout(t)
  }, [layout])
  const update = useCallback((patch: Partial<RepeaterLayout>) => setLayout((l) => ({ ...l, ...patch })), [])
  return [layout, update] as const
}

/**
 * Pointer-drag helper for split dividers. `onMove` receives the pointer
 * position relative to `container` (as fractions and pixels).
 */
export function useSplitDrag(
  container: React.RefObject<HTMLElement | null>,
  onMove: (p: { x: number; y: number; width: number; height: number }) => void,
) {
  const move = useRef(onMove)
  useEffect(() => {
    move.current = onMove
  }, [onMove])

  return useCallback(
    (e: React.PointerEvent<HTMLElement>) => {
      const el = container.current
      if (!el || e.button !== 0) return
      e.preventDefault()
      const handle = e.currentTarget
      handle.setPointerCapture(e.pointerId)
      document.body.classList.add('resizing')
      const onPointerMove = (ev: PointerEvent) => {
        const r = el.getBoundingClientRect()
        move.current({ x: ev.clientX - r.left, y: ev.clientY - r.top, width: r.width, height: r.height })
      }
      const end = (ev: PointerEvent) => {
        handle.releasePointerCapture(ev.pointerId)
        handle.removeEventListener('pointermove', onPointerMove)
        handle.removeEventListener('pointerup', end)
        handle.removeEventListener('pointercancel', end)
        document.body.classList.remove('resizing')
      }
      handle.addEventListener('pointermove', onPointerMove)
      handle.addEventListener('pointerup', end)
      handle.addEventListener('pointercancel', end)
    },
    [container],
  )
}

export { clamp }
