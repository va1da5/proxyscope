import { useMemo, useState } from 'react'
import type { BodyView } from '../api'
import { base64ToBytes, formatBytes, hexDump, textToBytes } from '../format'

type Mode = 'pretty' | 'raw' | 'hex' | 'preview'

const PRETTY_LIMIT = 2 * 1024 * 1024

function isJSON(ct: string, text: string): boolean {
  if (/json/i.test(ct)) return true
  const t = text.trimStart()
  return (t.startsWith('{') || t.startsWith('[')) && text.length < PRETTY_LIMIT
}

function isXML(ct: string): boolean {
  return /xml|html/i.test(ct)
}

function prettyXML(src: string): string {
  let indent = 0
  return src
    .replace(/>\s*</g, '>\n<')
    .split('\n')
    .map((line) => {
      const l = line.trim()
      if (/^<\//.test(l)) indent = Math.max(0, indent - 1)
      const out = '  '.repeat(indent) + l
      if (/^<[^!?/][^>]*[^/]>$/.test(l) && !/<\/[^>]+>$/.test(l)) indent++
      return out
    })
    .join('\n')
}

/** Tokenize JSON for lightweight syntax highlighting. */
function highlightJSON(src: string): React.ReactNode[] {
  const re = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g
  const out: React.ReactNode[] = []
  let last = 0
  let m: RegExpExecArray | null
  let k = 0
  while ((m = re.exec(src))) {
    if (m.index > last) out.push(src.slice(last, m.index))
    if (m[1]) {
      out.push(
        <span key={k++} className={m[2] ? 'j-key' : 'j-str'}>
          {m[1]}
        </span>,
      )
      if (m[2]) out.push(m[2])
    } else if (m[3]) {
      out.push(
        <span key={k++} className="j-lit">
          {m[3]}
        </span>,
      )
    } else {
      out.push(
        <span key={k++} className="j-num">
          {m[4]}
        </span>,
      )
    }
    last = re.lastIndex
  }
  if (last < src.length) out.push(src.slice(last))
  return out
}

interface Props {
  body: BodyView
  /** Omit to hide the Download button (e.g. repeater responses). */
  downloadURL?: string
}

export function BodyViewer({ body, downloadURL }: Props) {
  const isImage = /^image\//i.test(body.contentType) && !!body.base64
  const canPretty = body.isText && !!body.text && body.text.length < PRETTY_LIMIT && (isJSON(body.contentType, body.text) || isXML(body.contentType))
  const [mode, setMode] = useState<Mode>(isImage ? 'preview' : canPretty ? 'pretty' : body.isText ? 'raw' : 'hex')
  const [copied, setCopied] = useState(false)

  const pretty = useMemo(() => {
    if (!canPretty || !body.text) return null
    if (isJSON(body.contentType, body.text)) {
      try {
        const s = JSON.stringify(JSON.parse(body.text), null, 2)
        return { json: true, text: s }
      } catch {
        return null
      }
    }
    return { json: false, text: prettyXML(body.text) }
  }, [body, canPretty])

  const bytes = useMemo(() => {
    if (mode !== 'hex') return null
    if (body.base64) return base64ToBytes(body.base64)
    return textToBytes(body.text ?? '')
  }, [body, mode])

  if (body.skipped) {
    return (
      <div className="notice">
        Body not captured ({formatBytes(body.size)}): <code>{body.contentType.split(';')[0]}</code> is ignored by the
        capture rules.
      </div>
    )
  }
  if (body.captured === 0 && body.size === 0) {
    return <div className="body-empty">No body</div>
  }

  const modes: Mode[] = []
  if (pretty) modes.push('pretty')
  if (body.isText) modes.push('raw')
  modes.push('hex')
  if (isImage) modes.push('preview')
  const activeMode = modes.includes(mode) ? mode : modes[0]

  const copy = async () => {
    const text = activeMode === 'pretty' && pretty ? pretty.text : (body.text ?? '')
    await navigator.clipboard.writeText(text)
    setCopied(true)
    setTimeout(() => setCopied(false), 1200)
  }

  return (
    <div className="body">
      <div className="body-bar">
        <div className="seg">
          {modes.map((m) => (
            <button key={m} className={m === activeMode ? 'on' : ''} onClick={() => setMode(m)}>
              {m}
            </button>
          ))}
        </div>
        <span className="muted">
          {body.contentType || 'no content-type'} · {formatBytes(body.size)}
          {body.contentEncoding && ` · ${body.contentEncoding}${body.decoded ? ' (decoded)' : ''}`}
        </span>
        <span className="spacer" />
        {body.isText && (
          <button className="btn small" onClick={copy}>
            {copied ? 'Copied' : 'Copy'}
          </button>
        )}
        {downloadURL && (
          <a className="btn small" href={downloadURL} download>
            Download
          </a>
        )}
      </div>
      {body.truncated && (
        <div className="notice warn">
          Body truncated: captured {formatBytes(body.captured)} of {formatBytes(body.size)} (capture limit).
        </div>
      )}
      {body.decodeError && <div className="notice warn">Could not decode body: {body.decodeError}</div>}
      {body.tooLarge && <div className="notice">Showing the first part only. Download for the full body.</div>}
      {activeMode === 'pretty' && pretty && (
        <pre className="code">{pretty.json ? highlightJSON(pretty.text) : pretty.text}</pre>
      )}
      {activeMode === 'raw' && <pre className="code wrap">{body.text}</pre>}
      {activeMode === 'hex' && bytes && <pre className="code">{hexDump(bytes)}</pre>}
      {activeMode === 'preview' && isImage && (
        <div className="preview">
          <img src={`data:${body.contentType.split(';')[0]};base64,${body.base64}`} alt="response preview" />
        </div>
      )}
    </div>
  )
}
