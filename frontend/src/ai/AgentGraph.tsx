import type { AIAgent } from '../api'

const ROW = 68
const INDENT = 34
const HEAD = 26

const STATUS: Record<AIAgent['status'], string> = {
  queued: 'waits for its turn',
  working: 'working',
  waiting: 'needs you',
  done: 'finished',
  failed: 'failed',
  stopped: 'stopped',
}

/** Who asked whom: the coordinator, the agents at work on the current question, and those no longer in use. */
export function AgentGraph({ agents, question, selected, onSelect }: { agents: AIAgent[]; question: number; selected: number; onSelect: (id: number) => void }) {
  if (agents.length === 0) {
    return <p className="muted small">Agents appear here when you ask something. The coordinator asks only the ones it needs.</p>
  }
  const [lead, ...asked] = agents
  const current = asked.filter((a) => a.question === question)
  const earlier = asked.filter((a) => a.question !== question).reverse()
  const top = (i: number) => (i + 1) * ROW + (i >= current.length ? HEAD : 0)
  const rows = [...current, ...earlier]
  const height = rows.length ? top(rows.length - 1) + ROW : ROW
  const node = (a: AIAgent, y: number, x: number) => {
    const idle = a.status === 'done' || a.status === 'failed' || a.status === 'stopped'
    return (
      <li key={a.id} style={{ top: y, left: x }}>
        <button
          className={`ai-node ${a.status}${idle && a.role ? ' idle' : ''}${selected === a.id ? ' on' : ''}`}
          aria-current={selected === a.id}
          title={a.task}
          onClick={() => onSelect(a.id)}
        >
          <span className="ai-node-head">
            <span className="ai-node-dot" aria-hidden="true" />
            <strong>{a.name}</strong>
            {a.important > 0 && (
              <span className="warn-text small" title="Raised important case notes">
                ⚑ {a.important} important
              </span>
            )}
            <span className="spacer" />
            <span className="muted small">{a.tokens.toLocaleString()} tokens</span>
          </span>
          <span className="ai-node-text">{a.task ?? 'Talks to you and asks the others'}</span>
          <span className="muted ai-node-text">
            {STATUS[a.status]}
            {a.steps > 0 && ` · ${a.steps} ${a.steps === 1 ? 'step' : 'steps'}`}
            {idle && a.ms > 0 && ` · ${(a.ms / 1000).toFixed(1)} s`}
          </span>
        </button>
      </li>
    )
  }
  return (
    <div className="ai-graph" style={{ height }}>
      <svg width={INDENT} height={height} aria-hidden="true">
        {rows
          .map((a, i) => (
            <path
              key={a.id}
              className={`ai-edge ${a.status}${i >= current.length ? ' earlier' : ''}`}
              d={`M14 ${ROW - 10} V${top(i) + ROW / 2 - 14} q0 10 10 10 H${INDENT}`}
            />
          ))
          .reverse()}
      </svg>
      {earlier.length > 0 && (
        <span className="muted small ai-graph-label" style={{ top: top(current.length) - HEAD + 4 }}>
          Asked earlier, no longer in use
        </span>
      )}
      <ul aria-label="Agents">
        {node(lead, 0, 0)}
        {rows.map((a, i) => node(a, top(i), INDENT))}
      </ul>
    </div>
  )
}
