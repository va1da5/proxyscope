import { useEffect } from 'react'

/** Closes an open popup on Escape (focus goes back to its button) or a press outside of ref, which holds both. */
export function useDismiss(ref: React.RefObject<HTMLElement | null>, open: boolean, onClose: () => void) {
  useEffect(() => {
    if (!open) return
    const down = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) onClose()
    }
    const key = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || e.defaultPrevented) return
      e.preventDefault() // handled: App must not also close the detail pane
      ref.current?.querySelector<HTMLElement>('button, summary')?.focus()
      onClose()
    }
    window.addEventListener('mousedown', down)
    window.addEventListener('keydown', key, true)
    return () => {
      window.removeEventListener('mousedown', down)
      window.removeEventListener('keydown', key, true)
    }
  }, [ref, open, onClose])
}
