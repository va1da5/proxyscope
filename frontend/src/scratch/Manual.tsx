import { Fragment, useEffect, useState } from 'react'
import { api } from '../api'

/** The manual that the server also gives to the AI. */
export function Manual() {
  const [text, setText] = useState('')
  const [error, setError] = useState('')
  useEffect(() => {
    api.scratchManual().then(setText, (e: Error) => setError(e.message))
  }, [])
  if (error) return <div className="notice err" role="alert">{error}</div>
  const parts = blocks(text)
  const sections = parts.filter((b) => b.kind === 'h2')
  return (
    <article className="manual">
      <nav aria-label="Sections">
        {sections.map((s) => (
          <button key={s.text} className="link-btn small" onClick={() => document.getElementById(anchor(s.text))?.scrollIntoView()}>
            {s.text}
          </button>
        ))}
      </nav>
      {parts.map((b, i) => (
        <Block key={i} b={b} />
      ))}
    </article>
  )
}

interface Part {
  kind: 'h1' | 'h2' | 'h3' | 'code' | 'list' | 'p'
  text: string
}

const anchor = (title: string) => `manual-${title.toLowerCase().replace(/\W+/g, '-')}`

/** Splits the few kinds of Markdown the manual uses: headings, fenced code, "- " lists and paragraphs. */
function blocks(text: string): Part[] {
  const out: Part[] = []
  // Odd parts are what was between fences, starting with the language.
  text.split(/^```/m).forEach((chunk, i) => {
    if (i % 2) {
      out.push({ kind: 'code', text: chunk.slice(chunk.indexOf('\n') + 1).trimEnd() })
      return
    }
    for (const p of chunk.split(/\n\s*\n/)) {
      const t = p.trim()
      const h = /^(#{1,3}) (.*)$/.exec(t)
      if (h) out.push({ kind: `h${h[1].length}` as Part['kind'], text: h[2] })
      else if (t) out.push({ kind: t.startsWith('- ') ? 'list' : 'p', text: t })
    }
  })
  return out
}

function Block({ b }: { b: Part }) {
  switch (b.kind) {
    case 'h1':
      return <h2>{b.text}</h2>
    case 'h2':
      return <h3 id={anchor(b.text)}>{b.text}</h3>
    case 'h3':
      return <h4>{b.text}</h4>
    case 'code':
      return <pre className="code wrap">{b.text}</pre>
    case 'list':
      return (
        <ul>
          {b.text
            .slice(2)
            .split(/\n- /)
            .map((l, i) => (
              <li key={i}>
                <Inline text={l} />
              </li>
            ))}
        </ul>
      )
    default:
      return (
        <p>
          <Inline text={b.text} />
        </p>
      )
  }
}

function Inline({ text }: { text: string }) {
  return text.split(/(`[^`]+`|\*\*[^*]+\*\*)/).map((s, i) => (
    <Fragment key={i}>{i % 2 === 0 ? s : s[0] === '`' ? <code>{s.slice(1, -1)}</code> : <strong>{s.slice(2, -2)}</strong>}</Fragment>
  ))
}
