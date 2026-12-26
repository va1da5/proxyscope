import { Fragment, useCallback, useEffect, useRef, useState } from 'react'
import { api } from '../api'
import type { AIAction, AIAgent, AIEntry, AIState, AITask, AITool } from '../api'
import { LoadState } from '../components/LoadState'
import { AgentGraph } from './AgentGraph'
import { ApprovalCard } from './ApprovalCard'
import { AuditView } from './AuditView'
import { CaseNotes } from './CaseNotes'
import { ChatList } from './ChatList'
import { TaskOptions, TaskStatus } from './Task'
import { PRESETS } from './presets'

/** Captured data the user attached with "Ask AI". */
export interface AIAttachment {
  label: string
  exchanges: number[]
  /** Other data, such as a security finding. */
  note?: string
}

interface Props {
  session: string
  /** Changes whenever the server reports progress. */
  version: number
  attached: AIAttachment | null
  onDetach: () => void
  onOpenExchange: (id: number, session?: string) => void
}

const SUGGESTIONS = ['What does this application do, and which APIs does it use?', 'Which requests failed, and why?', 'Which security findings should I fix first?']

export default function AIView({ session, version, attached, onDetach, onOpenExchange }: Props) {
  const [state, setState] = useState<AIState | null>(null)
  const [error, setError] = useState('')
  // Apart from error: a good load must not hide why an action failed.
  const [loadError, setLoadError] = useState('')
  const [text, setText] = useState('')
  // Null: an ordinary question.
  const [task, setTask] = useState<AITask | null>(null)
  const [tab, setTab] = useState<'chat' | 'audit'>('chat')
  // null: open only until a provider and model are set up.
  const [settingsOpen, setSettingsOpen] = useState<boolean | null>(null)
  const [side, setSide] = useState<'agents' | 'notes' | 'chats'>('agents')
  const [selected, setSelected] = useState(0)
  const end = useRef<HTMLDivElement>(null)

  const fail = (e: Error) => setError(e.message)
  const load = useCallback(() => {
    api.ai().then(
      (s) => {
        setState(s)
        setLoadError('')
      },
      (e: Error) => setLoadError(e.message),
    )
  }, [])
  useEffect(load, [load, version])

  const count = state?.chat.entries.length ?? 0
  const waiting = state?.chat.waiting ?? 0
  useEffect(() => {
    void end.current?.scrollIntoView({ block: 'end' }) // may return a promise, which React would call as a cleanup
  }, [count, waiting, tab])

  if (!state) return <LoadState error={loadError} onRetry={load} />
  const { chat, settings, tools } = state
  const ready = !!settings.model
  const showSettings = settingsOpen ?? !ready
  const agent = chat.agents.find((a) => a.id === selected && a.role)
  const atWork = chat.agents.filter((a) => a.role && (a.status === 'working' || a.status === 'waiting'))
  const risky = tools.filter((t) => t.risky && t.on).length

  const act = (action: AIAction, body?: unknown) =>
    api.aiAction(action, body).then(() => {
      setError('')
      load()
    }, fail)
  const send = (message: string) => {
    if (!message.trim() || chat.busy || !ready) return
    // Only a click may ask for this.
    if (task && 'Notification' in window && Notification.permission === 'default') void Notification.requestPermission()
    api.aiAction('send', { session, text: message, exchanges: attached?.exchanges ?? [], note: attached?.note ?? '', task }).then(() => {
      setText('')
      setTask(null)
      setError('')
      onDetach()
      load()
    }, fail)
  }

  return (
    <div className="main ai">
      <section className="ai-chat" aria-label="Assistant">
        <div className="ai-bar">
          <span className="seg" role="group" aria-label="View">
            <button className={tab === 'chat' ? 'on' : ''} aria-pressed={tab === 'chat'} onClick={() => setTab('chat')}>
              Chat{tab === 'audit' && waiting ? ' (needs approval)' : ''}
            </button>
            <button className={tab === 'audit' ? 'on' : ''} aria-pressed={tab === 'audit'} onClick={() => setTab('audit')}>
              Audit log
            </button>
          </span>
          {ready && (
            <span className="muted small ai-bar-text">
              {presetName(settings.instructions)} · {settings.model}
            </span>
          )}
          <span className="spacer" />
          {risky > 0 && (
            <button className="link-btn small warn-text" onClick={() => setSettingsOpen(true)} title="Each use waits for your approval, unless allowed for the chat">
              ⚠ {risky} risky {risky === 1 ? 'action' : 'actions'} on
            </button>
          )}
          {settings.sendSecrets && <span className="small warn-text">⚠ Secrets are not masked</span>}
          <button className="btn small" aria-expanded={showSettings} onClick={() => setSettingsOpen(!showSettings)}>
            Settings
          </button>
        </div>
        {tab === 'audit' ? (
          <AuditView version={version} />
        ) : (
          <>
        <div className="ai-log" role="log">
          {chat.entries.length === 0 && (
            <div className="ai-empty">
              <h3>Ask about your captured traffic</h3>
              {ready ? (
                <>
                  <p className="muted">
                    What the assistant reads is sent to <span className="mono">{settings.baseUrl}</span>.
                  </p>
                  {SUGGESTIONS.map((s) => (
                    <button key={s} className="btn" onClick={() => send(s)}>
                      {s}
                    </button>
                  ))}
                </>
              ) : (
                <p className="muted">First connect a provider and choose a model in the settings. Any service with an OpenAI-compatible API works, including local ones.</p>
              )}
            </div>
          )}
          {chat.problem && <div className="notice err">{chat.problem}</div>}
          {chat.entries.map((e, i) => {
            const q = chat.questions[e.question - 1]
            if (q?.leftOut && e.role !== 'user') return null
            return (
              <Fragment key={i}>
                <Entry e={e} tool={tools.find((t) => t.name === e.tool)} onOpenExchange={onOpenExchange} />
                {e.role === 'user' && q && (
                  <div className="ai-turn small muted" role="group" aria-label={`Question ${e.question}`}>
                    {q.leftOut
                      ? `Left out, with the answer: the AI doesn't get it (~${q.tokens.toLocaleString()} tokens)`
                      : q.tokens
                        ? `~${q.tokens.toLocaleString()} tokens in context`
                        : 'Cleaned up by the AI, no longer in context'}
                    {q.tokens > 0 && (
                      <button className="link-btn small" disabled={chat.busy} onClick={() => act(q.leftOut ? 'put-back' : 'leave-out', { n: e.question })}>
                        {q.leftOut ? 'Put back' : 'Leave out'}
                      </button>
                    )}
                    <button
                      className="link-btn small"
                      disabled={chat.busy}
                      title="Start a new chat from a copy of this one up to this answer. This chat stays as it is."
                      onClick={() => act('branch', { n: e.question }).then(() => setSelected(0))}
                    >
                      Branch from here
                    </button>
                  </div>
                )}
              </Fragment>
            )
          })}
          {chat.approval && (
            <ApprovalCard
              key={chat.approval.n}
              a={chat.approval}
              tool={tools.find((t) => t.name === chat.approval?.tool)}
              onDecide={(decision, text) => act('decide', { n: waiting, decision, text })}
            />
          )}
          {chat.busy && !waiting && <p className="muted small">{atWork.length ? `${atWork.map((a) => a.name).join(', ')} working…` : 'Working…'}</p>}
          <div ref={end} />
        </div>
        {(error || loadError) && <div className="notice err" role="alert">{error || loadError}</div>}
        {(chat.task || chat.progress) && <TaskStatus chat={chat} tools={tools} />}
        <form
          className="ai-input"
          onSubmit={(e) => {
            e.preventDefault()
            send(text)
          }}
        >
          {attached && (
            <span className="pill ai-attached">
              {attached.label}
              <button type="button" className="btn icon" aria-label="Remove attachment" onClick={onDetach}>
                ✕
              </button>
            </span>
          )}
          <textarea
            value={text}
            rows={3}
            placeholder={!ready ? 'Choose a model first' : task ? 'Describe the task: the goal, the limits, and how to tell that it is done' : 'Ask a question or tell the assistant what to do'}
            aria-label="Message"
            disabled={!ready}
            onChange={(e) => setText(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
                e.preventDefault()
                send(text)
              }
            }}
          />
          {task && <TaskOptions task={task} tools={tools} onChange={setTask} />}
          <div className="ai-input-row">
            <span className="muted small" title="Counted by the provider, over all requests of all agents in this chat">
              {chat.tokens.toLocaleString()}
              {chat.tokenLimit > 0 && ` of ${chat.tokenLimit.toLocaleString()}`} tokens used
            </span>
            {chat.window > 0 && (
              <label className="muted small ai-context" title={`What the coordinator works with at once; other agents have their own. ${WINDOW_FROM[chat.windowFrom]}`}>
                Context
                <meter value={chat.context} max={chat.window} high={chat.window * 0.8} />
                {chat.context.toLocaleString()} of {chat.window.toLocaleString()}
                {chat.windowFrom === 'assumed' && ' (assumed)'}
              </label>
            )}
            <span className="spacer" />
            <label className="check" title="The AI goes on by itself until the task is done, and asks you only when it needs you">
              <input type="checkbox" checked={!!task} disabled={!ready || chat.busy} onChange={(e) => setTask(e.target.checked ? { budget: 500_000, grants: [] } : null)} />
              Work autonomously
            </label>
            <button type="button" className="btn" onClick={() => act('reset').then(() => setSelected(0))} disabled={chat.busy || chat.entries.length === 0} title="This chat stays under Chats">
              New chat
            </button>
            {chat.busy ? (
              <button type="button" className="btn warn" onClick={() => act('stop')}>
                Stop
              </button>
            ) : (
              <button className="btn primary" disabled={!ready || !text.trim()}>
                {task ? 'Start task' : 'Send'}
              </button>
            )}
          </div>
        </form>
          </>
        )}
      </section>
      {!showSettings && ready && tab === 'chat' && (
        <aside className="ai-side" aria-label="Agents and case notes">
          <div className="ai-card">
            <span className="seg" role="group" aria-label="Panel">
              <button className={side === 'agents' ? 'on' : ''} aria-pressed={side === 'agents'} onClick={() => setSide('agents')}>
                Agents
              </button>
              <button className={side === 'notes' ? 'on' : ''} aria-pressed={side === 'notes'} onClick={() => setSide('notes')}>
                Case notes
              </button>
              <button className={side === 'chats' ? 'on' : ''} aria-pressed={side === 'chats'} onClick={() => setSide('chats')}>
                Chats
              </button>
            </span>
          </div>
          <div className="ai-card">
            {side === 'chats' ? (
              <ChatList
                current={chat.id}
                busy={chat.busy}
                onOpen={(id) => void act('open', { id }).then(() => setSelected(0))}
                onDelete={(id) => act('delete', { id })}
              />
            ) : side === 'notes' ? (
              <CaseNotes key={session} session={session} version={version} />
            ) : (
              <AgentGraph agents={chat.agents} question={chat.question} selected={agent?.id ?? 0} onSelect={setSelected} />
            )}
          </div>
          {side === 'agents' && agent && <AgentSteps key={agent.id} agent={agent} version={version} tools={tools} onOpenExchange={onOpenExchange} />}
        </aside>
      )}
      {showSettings && (
        <aside className="ai-side" aria-label="Assistant settings">
          <Setup state={state} onSaved={setState} onListing={() => setSettingsOpen(true)} onDone={() => setSettingsOpen(false)} />
          <Capabilities state={state} onSaved={setState} />
        </aside>
      )}
    </div>
  )
}

const WINDOW_FROM = {
  '': '',
  set: 'The size is from your settings.',
  reported: 'The size is reported by the provider.',
  budget: 'The size is the working budget from your settings.',
  assumed: 'The provider does not report the size, so a cautious one is assumed. You can enter the right one in the settings.',
}

const presetName = (instructions = '') => PRESETS.find((p) => p.text === instructions.trim())?.name ?? 'Custom instructions'

/** Text with #123 turned into links to exchanges. */
function Linked({ text, onOpen }: { text: string; onOpen: (id: number) => void }) {
  return text.split(/(#\d+\b)/).map((part, i) =>
    i % 2 ? (
      <button key={i} className="link-btn" onClick={() => onOpen(Number(part.slice(1)))} title="Show this exchange in Traffic">
        {part}
      </button>
    ) : (
      part
    ),
  )
}

/** A tool's arguments; the model may have sent invalid ones. */
function parse(args = ''): object {
  try {
    return (JSON.parse(args) as object | null) ?? {}
  } catch {
    return { invalid: args }
  }
}

function Entry({
  e,
  tool,
  onOpenExchange,
}: {
  e: AIEntry
  tool?: AITool
  onOpenExchange: (id: number, session?: string) => void
}) {
  if (e.role === 'error') return <div className="notice err">{e.text}</div>
  if (e.role === 'context') return <p className="muted small">{e.text}</p>
  if (e.role !== 'tool') {
    return (
      <div className={`ai-msg ${e.role}`}>
        <Linked text={e.text ?? ''} onOpen={(id) => onOpenExchange(id, e.session)} />
      </div>
    )
  }
  const builtin = BUILTIN[e.tool ?? ''] // not in the list of tools
  const freed = e.tool === 'free_context'
  const args = parse(e.args) as { agent?: string; task?: string; notes?: string; steps?: { agent: string; task: string }[]; question?: string; record?: string; summary?: string }
  let detail = e.args === '{}' ? '' : e.args
  if (freed) detail = `${e.text ?? ''} · ${args.notes ?? ''}`
  else if (e.tool === 'ask_user' || e.tool === 'save_progress' || e.tool === 'finish_task') detail = args.question ?? args.record ?? args.summary
  else if (e.tool === 'ask_agent') detail = `${args.agent}: ${args.task}`
  else if (e.tool === 'propose_plan' && Array.isArray(args.steps)) detail = args.steps.map((s) => `${s.agent}: ${s.task}`).join(' · ')
  return (
    <details className={`ai-tool ${e.status}`}>
      <summary className="small">
        {builtin ?? tool?.label ?? e.tool} <span className="muted mono">{detail}</span>
        {e.status !== 'done' && <span className="ai-status"> {e.status}</span>}
      </summary>
      <pre className="code wrap">{freed ? JSON.stringify(args, null, 2) : e.text}</pre>
    </details>
  )
}

const BUILTIN: Record<string, string | undefined> = { free_context: 'Context clean-up', ask_agent: 'Asked', propose_plan: 'Plan', ask_user: 'Asked you', save_progress: 'Progress', finish_task: 'Finished' }

/** What one specialist was asked, did and answered. */
function AgentSteps({
  agent,
  version,
  tools,
  onOpenExchange,
}: {
  agent: AIAgent
  version: number
  tools: AITool[]
  onOpenExchange: Props['onOpenExchange']
}) {
  const [entries, setEntries] = useState<AIEntry[]>([])
  const [error, setError] = useState('')
  useEffect(() => {
    let current = true
    api.aiAgent(agent.id).then((e) => current && setEntries(e), (e: Error) => current && setError(e.message))
    return () => {
      current = false
    }
  }, [agent.id, version])
  return (
    <section className="ai-card ai-steps" aria-label={`Steps of ${agent.name}`}>
      <h3>{agent.name}</h3>
      <p className="small">{agent.task}</p>
      {error && <div className="notice err" role="alert">{error}</div>}
      {entries.map((e, i) => (
        <Entry key={i} e={e} tool={tools.find((t) => t.name === e.tool)} onOpenExchange={onOpenExchange} />
      ))}
    </section>
  )
}

/** Connection and instructions. onListing: models are being listed, so stay open; onDone: saved or closed. */
function Setup({ state, onSaved, onListing, onDone }: { state: AIState; onSaved: (s: AIState) => void; onListing: () => void; onDone: () => void }) {
  const { settings } = state
  const [baseUrl, setBaseUrl] = useState(settings.baseUrl)
  const [apiKey, setApiKey] = useState('')
  const [model, setModel] = useState(settings.model)
  const [limit, setLimit] = useState(settings.tokenLimit > 0 ? String(settings.tokenLimit) : '')
  const [context, setContext] = useState(settings.contextWindow ? String(settings.contextWindow) : '')
  const [budget, setBudget] = useState(settings.contextBudget ? String(settings.contextBudget) : '')
  const [question, setQuestion] = useState(settings.questionLimit > 0 ? String(settings.questionLimit) : '')
  const [secrets, setSecrets] = useState(!!settings.sendSecrets)
  const [instructions, setInstructions] = useState(settings.instructions ?? '')
  const [models, setModels] = useState<string[]>([])
  const [msg, setMsg] = useState('')
  const insecure = /^http:\/\/(?!localhost\b|127\.|\[::1\])/i.test(baseUrl)

  const saveSettings = async () => {
    const saved = await api.setAISettings({
      baseUrl,
      model: model.trim(),
      apiKey: apiKey || undefined,
      tools: settings.tools,
      sendSecrets: secrets,
      tokenLimit: Number(limit) > 0 ? Math.floor(Number(limit)) : -1,
      contextWindow: Number(context),
      contextBudget: Number(budget),
      questionLimit: Number(question) > 0 ? Number(question) : -1,
      instructions: instructions.trim(),
    })
    setApiKey('')
    onSaved(saved)
  }
  const save = (e: React.FormEvent) => {
    e.preventDefault()
    saveSettings().then(
      () => (model.trim() ? onDone() : setMsg('Saved. Now choose a model.')),
      (err: Error) => setMsg(err.message),
    )
  }
  // Listing models uses the saved connection, so save it first.
  const list = async () => {
    setMsg('Loading models…')
    onListing()
    try {
      await saveSettings()
      const names = await api.aiModels()
      setModels(names)
      setMsg(names.length ? `${names.length} models: pick one and save.` : 'The provider lists no models. Type the name.')
    } catch (err) {
      setMsg((err as Error).message)
    }
  }

  return (
    <form className="ai-card" onSubmit={save}>
      <div className="ai-input-row">
        <h3>Connection</h3>
        <span className="spacer" />
        {settings.model && (
          <button type="button" className="btn icon" aria-label="Close settings" title="Close without saving" onClick={onDone}>
            ✕
          </button>
        )}
      </div>
      <label className="field">
        <span>Base URL</span>
        <input value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} placeholder="https://api.openai.com/v1" spellCheck={false} />
      </label>
      {insecure && <p className="warn-text small">This address is not encrypted: the key and your traffic can be read on the way.</p>}
      <label className="field">
        <span>API key</span>
        <input
          type="password"
          value={apiKey}
          autoComplete="off"
          onChange={(e) => setApiKey(e.target.value)}
          placeholder={settings.hasKey ? 'Saved. Type to replace it' : 'Not needed for most local servers'}
        />
      </label>
      <label className="field">
        <span>Model</span>
        <input value={model} onChange={(e) => setModel(e.target.value)} list="ai-models" spellCheck={false} />
      </label>
      <button type="button" className="btn small ai-list" onClick={list}>
        List models
      </button>
      <datalist id="ai-models">
        {models.map((m) => (
          <option key={m} value={m} />
        ))}
      </datalist>
      <label className="field">
        <span>Token limit per chat</span>
        <input value={limit} onChange={(e) => setLimit(e.target.value.replace(/\D/g, ''))} inputMode="numeric" placeholder="No limit" />
      </label>
      <label className="field">
        <span>Token limit per question, all agents together</span>
        <input value={question} onChange={(e) => setQuestion(e.target.value.replace(/\D/g, ''))} inputMode="numeric" placeholder="No limit" />
      </label>
      <label className="field">
        <span>Working budget of each agent (tokens)</span>
        <input value={budget} onChange={(e) => setBudget(e.target.value.replace(/\D/g, ''))} inputMode="numeric" placeholder="16000" />
      </label>
      <p className="muted small">How much an agent keeps in mind. All of it is paid for with each of its steps, so a small budget is cheaper, and too small a one makes it forget.</p>
      <label className="field">
        <span>Context window (tokens)</span>
        <input value={context} onChange={(e) => setContext(e.target.value.replace(/\D/g, ''))} inputMode="numeric" placeholder="As reported by the provider, else 32000" />
      </label>
      <p className="muted small">How much the model can take at once. For local servers, enter the size the server is configured with.</p>
      <label className="check ai-check">
        <input type="checkbox" checked={!secrets} onChange={(e) => setSecrets(!e.target.checked)} />
        Mask passwords, tokens and cookies
      </label>
      <p className={secrets ? 'warn-text small' : 'muted small'}>
        {secrets
          ? '⚠ Captured credentials will be sent to the provider.'
          : 'Masking recognizes common names and formats. Other private data in your traffic is still sent.'}
      </p>
      <h3 className="ai-gap">Purpose</h3>
      <label className="field">
        <span>Preset</span>
        <select
          value={presetName(instructions)}
          onChange={(e) => setInstructions(PRESETS.find((p) => p.name === e.target.value)?.text ?? instructions)}
        >
          {PRESETS.map((p) => (
            <option key={p.name}>{p.name}</option>
          ))}
          {presetName(instructions) === 'Custom instructions' && <option>Custom instructions</option>}
        </select>
      </label>
      <label className="field">
        <span>Instructions</span>
        <textarea
          value={instructions}
          rows={8}
          maxLength={20000}
          onChange={(e) => setInstructions(e.target.value)}
          placeholder="What the assistant is for, what to focus on, and how to answer. Pick a preset to start from."
        />
      </label>
      <p className="muted small">Sent with every request, so longer text uses more tokens. Changes apply from the next message.</p>
      <details>
        <summary className="small">Built-in rules that always apply</summary>
        <pre className="code wrap">{state.rules}</pre>
      </details>
      <div className="ai-input-row ai-gap">
        <button className="btn primary">Save</button>
      </div>
      {msg && (
        <p className="small" role="status">
          {msg}
        </p>
      )}
    </form>
  )
}

function Capabilities({ state, onSaved }: { state: AIState; onSaved: (s: AIState) => void }) {
  const [error, setError] = useState('')
  const set = (names: string[], on: boolean) => {
    const { settings } = state
    const next = { ...settings.tools }
    for (const n of names) next[n] = on
    api
      .setAISettings({ ...settings, tools: next })
      .then(onSaved, (e: Error) => setError(e.message))
  }
  const group = (title: string, note: string, list: AITool[], risky: boolean) => (
    <div className={risky ? 'ai-risky' : ''}>
      <div className="ai-input-row">
        <h4>{title}</h4>
        <span className="spacer" />
        <button className="link-btn small" onClick={() => set(list.map((t) => t.name), !list.some((t) => t.on))}>
          {list.some((t) => t.on) ? 'All off' : 'All on'}
        </button>
      </div>
      <p className="muted small">{note}</p>
      {list.map((t) => (
        <label key={t.name} className="ai-cap">
          <input type="checkbox" checked={t.on} onChange={(e) => set([t.name], e.target.checked)} />
          <span>
            {t.label} <span className="muted small">{state.roles.filter((r) => r.tools.includes(t.name)).map((r) => r.label).join(', ')}</span>
            {t.risk && <span className="small ai-risk">⚠ {t.risk}</span>}
          </span>
        </label>
      ))}
    </div>
  )
  return (
    <section className="ai-card" aria-label="Capabilities">
      <h3>What the assistant may do</h3>
      <p className="muted small">
        These {state.tools.length} actions are all there are, {state.tools.filter((t) => t.risky).length} of them risky. The names behind each are the agents that have it. Asking other agents,
        proposing a plan and cleaning up the context are always possible.
      </p>
      {error && <div className="notice err" role="alert">{error}</div>}
      {group('Look and annotate', 'Runs without asking.', state.tools.filter((t) => !t.risky), false)}
      {group('Risky actions', 'Off by default. When on, each action waits for your approval.', state.tools.filter((t) => t.risky), true)}
    </section>
  )
}
