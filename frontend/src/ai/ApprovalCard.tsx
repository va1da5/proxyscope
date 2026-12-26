import { useState } from 'react'
import type { AIApproval, AITool } from '../api'

export type Choice = 'allow' | 'chat' | 'deny' | 'change' | 'answer'

/** The one action that waits for the user. */
export function ApprovalCard({ a, tool, onDecide }: { a: AIApproval; tool?: AITool; onDecide: (decision: Choice, text?: string) => void }) {
  const [change, setChange] = useState<string | null>(null)
  if (a.tool === 'ask_user') return <Question a={a} onDecide={onDecide} />
  if (a.tool === 'extend_task') {
    return (
      <div className="ai-approve plan" role="alertdialog" aria-label="More tokens">
        <strong>The task needs more tokens</strong>
        <p>{a.text}</p>
        <div className="ai-input-row">
          <button className="btn primary" onClick={() => onDecide('allow')}>
            Go on
          </button>
          <button className="btn" onClick={() => onDecide('deny')}>
            End the task
          </button>
        </div>
      </div>
    )
  }
  if (a.tool === 'propose_plan') {
    return (
      <div className="ai-approve plan" role="alertdialog" aria-label="Plan">
        <strong>The coordinator suggests this plan</strong>
        <pre className="code wrap">{a.text}</pre>
        {change === null ? (
          <div className="ai-input-row">
            <button className="btn primary" onClick={() => onDecide('allow')}>
              Start
            </button>
            <button className="btn" onClick={() => setChange('')}>
              Change…
            </button>
            <button className="btn" onClick={() => onDecide('deny')}>
              Don't do it
            </button>
          </div>
        ) : (
          <form
            onSubmit={(e) => {
              e.preventDefault()
              if (change.trim()) onDecide('change', change)
            }}
          >
            <textarea autoFocus rows={2} aria-label="What should change" placeholder="What should be different?" value={change} onChange={(e) => setChange(e.target.value)} />
            <div className="ai-input-row">
              <button className="btn primary" disabled={!change.trim()}>
                Send
              </button>
              <button type="button" className="btn" onClick={() => setChange(null)}>
                Back
              </button>
            </div>
          </form>
        )}
      </div>
    )
  }
  const label = tool?.label ?? a.tool
  const scripted = /^(run_script$|scratch_(save|run)$|tool_)/.test(a.tool)
  return (
    <div className="ai-approve" role="alertdialog" aria-label={`Approve: ${label}`}>
      <strong>
        {a.name} wants to: {label.toLowerCase()}
      </strong>
      <p className="warn-text small">⚠ {tool?.risk}</p>
      {a.text && <pre className={`code wrap${scripted ? ' ai-script' : ''}`}>{a.text}</pre>}
      {/* a script is already shown above, in a readable form */}
      {!scripted && (
        <pre className="code wrap">
          {a.tool} {prettyArgs(a.args)}
        </pre>
      )}
      <div className="ai-input-row">
        <button className="btn primary" onClick={() => onDecide('allow')}>
          Approve once
        </button>
        {!a.eachTime && (
          <button className="btn warn" onClick={() => onDecide('chat')} title={`Every further "${a.tool}" call in this chat runs without asking, whichever agent makes it`}>
            Allow for this chat
          </button>
        )}
        <button className="btn" onClick={() => onDecide('deny')}>
          Deny
        </button>
      </div>
    </div>
  )
}

/** Something only the user can decide or knows. */
function Question({ a, onDecide }: { a: AIApproval; onDecide: (decision: Choice, text?: string) => void }) {
  const [answer, setAnswer] = useState('')
  return (
    <form
      className="ai-approve plan"
      aria-label="Question from the AI"
      onSubmit={(e) => {
        e.preventDefault()
        if (answer.trim()) onDecide('answer', answer)
      }}
    >
      <strong>The AI asks</strong>
      <p className="ai-question">{a.text}</p>
      {!!a.options?.length && (
        <div className="ai-input-row ai-options">
          {a.options.map((o) => (
            <button key={o} type="button" className="btn" onClick={() => onDecide('answer', o)}>
              {o}
            </button>
          ))}
        </div>
      )}
      <textarea rows={2} aria-label="Your answer" placeholder="Your answer" value={answer} onChange={(e) => setAnswer(e.target.value)} />
      <div className="ai-input-row">
        <button className="btn primary" disabled={!answer.trim()}>
          Answer
        </button>
        <button type="button" className="btn" onClick={() => onDecide('deny')} title="The AI goes on as it thinks best, or ends the task">
          Let the AI decide
        </button>
      </div>
    </form>
  )
}

function prettyArgs(args: string): string {
  try {
    return JSON.stringify(JSON.parse(args), null, 2)
  } catch {
    return args
  }
}
