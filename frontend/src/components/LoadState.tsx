/** Fills a view until its first data arrives, or says why it didn't. */
export function LoadState({ error, onRetry }: { error: string; onRetry: () => void }) {
  if (!error) return <div className="main muted pad">Loading…</div>
  return (
    <div className="main pad load-state">
      <div className="notice err" role="alert">
        {error}
      </div>
      <button className="btn small" onClick={onRetry}>
        Retry
      </button>
    </div>
  )
}
