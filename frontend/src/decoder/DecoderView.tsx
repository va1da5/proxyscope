import { useEffect, useState } from 'react'
import { OPS, detect, opById } from './codecs'
import type { Step } from './codecs'
import type { DecoderStep } from './SelectionDecoder'

const STORE_KEY = 'proxyscope.decoder.v1'
const KINDS: [string, string][] = [
  ['decode', 'Decode'],
  ['encode', 'Encode'],
  ['format', 'Format'],
  ['hash', 'Hash'],
]

interface Saved {
  input: string
  steps: DecoderStep[]
}

interface Result {
  output?: string
  error?: string
}

function load(): Saved {
  try {
    const v = JSON.parse(localStorage.getItem(STORE_KEY) ?? '')
    if (typeof v?.input === 'string' && Array.isArray(v.steps)) return { input: v.input, steps: v.steps.filter((s: DecoderStep) => opById(s?.op)) }
  } catch {
    /* empty or blocked storage */
  }
  return { input: '', steps: [] }
}

function OpSelect({ value, onChange, placeholder }: { value: string; onChange: (id: string) => void; placeholder?: string }) {
  return (
    <select value={value} onChange={(e) => onChange(e.target.value)} aria-label={placeholder ?? 'Operation'}>
      {placeholder && <option value="">{placeholder}</option>}
      {KINDS.map(([k, label]) => (
        <optgroup key={k} label={label}>
          {OPS.filter((o) => o.kind === k).map((o) => (
            <option key={o.id} value={o.id}>
              {o.label}
            </option>
          ))}
        </optgroup>
      ))}
    </select>
  )
}

function CopyBtn({ text }: { text: string }) {
  const [done, setDone] = useState('')
  return (
    <button
      className="btn small"
      onClick={() =>
        navigator.clipboard.writeText(text).then(
          () => setDone('Copied'),
          () => setDone('Copy failed'),
        ).finally(() => setTimeout(() => setDone(''), 1200))
      }
    >
      {done || 'Copy'}
    </button>
  )
}

/** Chips for decodings detected in text; clicking one appends it as a step. */
function Suggest({ text, onAdd }: { text: string | undefined; onAdd: (id: string) => void }) {
  const [res, setRes] = useState<{ text: string; steps: Step[] }>()
  useEffect(() => {
    let live = true
    if (text) detect(text).then((steps) => live && setRes({ text, steps }))
    return () => {
      live = false
    }
  }, [text])
  const found = text && res?.text === text ? res.steps : []
  if (!found.length) return null
  return (
    <div className="dec-suggest">
      <span className="muted small">Detected:</span>
      {found.map((f) => (
        <button key={f.op.id} className="an-value" onClick={() => onAdd(f.op.id)} title="Add this step">
          + {f.op.label}
        </button>
      ))}
    </div>
  )
}

/** Chained transforms: input → step 1 → step 2 …, each showing its output. Kept in this browser only. */
export default function DecoderView({ seed }: { seed?: { input: string; steps: DecoderStep[]; n: number } }) {
  const [state, setState] = useState<Saved>(() => (seed ? { input: seed.input, steps: seed.steps } : load()))
  const [results, setResults] = useState<Result[]>([])
  const [seenSeed, setSeenSeed] = useState(seed?.n)
  if (seed && seed.n !== seenSeed) {
    setSeenSeed(seed.n)
    setState({ input: seed.input, steps: seed.steps })
  }
  const { input, steps } = state

  useEffect(() => {
    try {
      localStorage.setItem(STORE_KEY, JSON.stringify(state))
    } catch {
      /* storage full or blocked: the tab still works, it just won't survive a reload */
    }
  }, [state])

  useEffect(() => {
    let live = true
    ;(async () => {
      const out: Result[] = []
      let cur: string | undefined = input
      for (const s of steps) {
        if (cur === undefined) {
          out.push({})
          continue
        }
        try {
          cur = await opById(s.op)!.run(cur, s.opts ?? {})
          out.push({ output: cur })
        } catch (e) {
          out.push({ error: e instanceof Error ? e.message : String(e) })
          cur = undefined
        }
      }
      if (live) setResults(out)
    })()
    return () => {
      live = false
    }
  }, [input, steps])

  const setSteps = (f: (s: DecoderStep[]) => DecoderStep[]) => setState((st) => ({ ...st, steps: f(st.steps) }))
  const add = (op: string) => op && setSteps((s) => [...s, { op }])
  const last = steps.length ? results[steps.length - 1]?.output : input

  return (
    <div className="main decoder-view">
      <div className="dec-body">
        <section className="dec-block">
          <div className="dec-head">
            <h3>Input</h3>
            <span className="muted small">{input.length.toLocaleString()} chars</span>
            <span className="spacer" />
            <CopyBtn text={input} />
            <button className="btn small" onClick={() => setState({ input: '', steps: [] })} disabled={!input && !steps.length}>
              Clear all
            </button>
          </div>
          <textarea
            className="data-text dec-text"
            value={input}
            onChange={(e) => setState((st) => ({ ...st, input: e.target.value }))}
            placeholder="Paste a token, parameter or body…"
            spellCheck={false}
            aria-label="Decoder input"
          />
          {steps.length === 0 && <Suggest text={input} onAdd={add} />}
        </section>

        {steps.map((s, i) => {
          const op = opById(s.op)!
          const r = results[i] ?? {}
          return (
            <section key={i} className="dec-block">
              <div className="dec-head">
                <span className="dec-n">{i + 1}</span>
                <OpSelect value={s.op} onChange={(id) => setSteps((all) => all.map((x, j) => (j === i ? { op: id } : x)))} />
                {op.opts?.map((o) => (
                  <input
                    key={o.key}
                    className="dec-opt"
                    value={s.opts?.[o.key] ?? ''}
                    placeholder={o.placeholder ?? o.label}
                    aria-label={o.label}
                    title={o.label}
                    onChange={(e) =>
                      setSteps((all) => all.map((x, j) => (j === i ? { ...x, opts: { ...x.opts, [o.key]: e.target.value } } : x)))
                    }
                  />
                ))}
                <span className="spacer" />
                {r.output !== undefined && (
                  <>
                    <span className="muted small">{r.output.length.toLocaleString()} chars</span>
                    <CopyBtn text={r.output} />
                    <button
                      className="btn small"
                      onClick={() => setState({ input: r.output!, steps: [] })}
                      title="Replace the input with this output and clear the steps, e.g. to edit decoded JWT claims"
                    >
                      Use as input
                    </button>
                  </>
                )}
                <button className="btn icon" aria-label={`Remove step ${i + 1}`} onClick={() => setSteps((all) => all.filter((_, j) => j !== i))}>
                  ✕
                </button>
              </div>
              {r.error && <div className="notice err">{r.error}</div>}
              {r.output !== undefined && <textarea className="data-text dec-text" value={r.output} readOnly spellCheck={false} aria-label={`Output of step ${i + 1}`} />}
              {r.output === undefined && !r.error && i > 0 && <p className="muted small">Fix the step above first.</p>}
              {i === steps.length - 1 && <Suggest text={r.output} onAdd={add} />}
            </section>
          )
        })}

        <div className="dec-add">
          <OpSelect value="" onChange={add} placeholder={steps.length ? '+ Add step…' : '+ Add first step…'} />
          {last !== undefined && steps.length > 0 && <span className="muted small">Each step runs on the output of the one before.</span>}
        </div>
      </div>
    </div>
  )
}
