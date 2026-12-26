import type { AIState, AITask, AITool } from '../api'

const MIN_BUDGET = 20_000

/** What the user decides before the AI works on its own. */
export function TaskOptions({ task, tools, onChange }: { task: AITask; tools: AITool[]; onChange: (t: AITask) => void }) {
  const risky = tools.filter((t) => t.risky && t.on && !t.name.startsWith('tool_'))
  const shell = task.grants.includes('scratch_run')
  return (
    <fieldset className="ai-task">
      <legend className="small">Autonomous task</legend>
      <label className="small">
        Token budget{' '}
        <input
          type="number"
          required
          min={MIN_BUDGET}
          step={10_000}
          value={task.budget || ''}
          onChange={(e) => onChange({ ...task, budget: Math.floor(Number(e.target.value)) })}
        />{' '}
        <span className="muted">When it is used up, the AI sums up and asks whether to go on.</span>
      </label>
      {risky.length === 0 ? (
        <p className="muted small">No risky actions are turned on in the settings, so the AI can only look and annotate.</p>
      ) : (
        <>
          <p className="small">May do these without asking you. Everything else that is risky waits for your approval:</p>
          <div className="ai-grants">
            {risky.map((t) => (
              <label key={t.name} className="check" title={t.risk}>
                <input
                  type="checkbox"
                  checked={task.grants.includes(t.name)}
                  onChange={(e) => onChange({ ...task, grants: e.target.checked ? [...task.grants, t.name] : task.grants.filter((n) => n !== t.name) })}
                />
                {t.label}
              </label>
            ))}
          </div>
        </>
      )}
      {shell && (
        <p className="warn-text small" role="alert">
          ⚠ The AI may run any saved script as you, without asking: read, change and send your files, install software, use ProxyScope itself. Captured pages can hold text
          that tries to mislead it. Allow this only for traffic you trust, or inside a virtual machine or container.
        </p>
      )}
    </fieldset>
  )
}

/** The task at work, and the AI's record of it, which stays after the task. */
export function TaskStatus({ chat, tools }: { chat: AIState['chat']; tools: AITool[] }) {
  const { task } = chat
  const grants = task?.grants.map((n) => tools.find((t) => t.name === n)?.label ?? n).join(', ')
  return (
    <div className="ai-task-status small">
      {task && (
        <label>
          Working autonomously <meter value={task.spent} max={task.budget} high={task.budget * 0.8} /> {task.spent.toLocaleString()} of {task.budget.toLocaleString()} tokens
          <span className="muted"> · without asking: {grants || 'nothing risky'}</span>
        </label>
      )}
      {chat.progress && (
        <details>
          <summary>{task ? 'Progress' : 'Progress of the last task'}</summary>
          <pre className="code wrap">{chat.progress}</pre>
        </details>
      )}
    </div>
  )
}
