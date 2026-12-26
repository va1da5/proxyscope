import { useEffect } from 'react'

/** A message that goes away on its own, optionally with an Undo. Give it a key so a new message restarts the timer. */
export function Toast({ message, onUndo, onClose }: { message: string; onUndo?: () => void; onClose: () => void }) {
  useEffect(() => {
    const t = setTimeout(onClose, 8000)
    return () => clearTimeout(t)
    // Only on mount: parents re-render often and must not keep it open.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])
  return (
    <div className="toast" role="status">
      <span>{message}</span>
      {onUndo && (
        <button className="btn small" onClick={onUndo}>
          Undo
        </button>
      )}
      <button className="btn icon" aria-label="Dismiss" onClick={onClose}>
        ✕
      </button>
    </div>
  )
}
