import { useEffect, useRef, useState } from 'react'
import { CopyButton } from '../components/CopyButton'
import { editors } from './editors'
import type { EditorHandle } from './editors'
import { autoDecode, opById } from './codecs'
import type { Step } from './codecs'

/** A step in the Decoder tab: an op id plus its options. */
export interface DecoderStep {
  op: string
  opts?: Record<string, string>
}

type Target =
  | { kind: 'text' }
  | { kind: 'textarea'; el: HTMLTextAreaElement; start: number; end: number }
  | { kind: 'cm'; view: EditorHandle; from: number; to: number }

interface Sel {
  text: string
  target: Target
  x: number
  y: number
}

const MAX_SELECTION = 200_000
/** Ops offered as buttons in the popover; the Decoder tab has all of them. */
const QUICK = [
  'url-decode', 'url-encode', 'b64-decode', 'b64-encode', 'b64url-decode', 'b64url-encode', 'hex-decode', 'hex-encode',
  'html-decode', 'html-encode', 'json-unescape', 'json-escape', 'unicode-decode', 'jwt-decode', 'json-pretty',
]

function readSelection(): Omit<Sel, 'x' | 'y'> & { rect?: DOMRect } {
  const el = document.activeElement
  if (el instanceof HTMLTextAreaElement && el.selectionStart !== el.selectionEnd) {
    if (el.closest('.sel-decoder, .decoder-view')) return { text: '', target: { kind: 'text' } }
    const target: Target = el.readOnly || el.disabled ? { kind: 'text' } : { kind: 'textarea', el, start: el.selectionStart, end: el.selectionEnd }
    return { text: el.value.slice(el.selectionStart, el.selectionEnd), target }
  }
  const s = window.getSelection()
  if (!s || s.isCollapsed || !s.rangeCount) return { text: '', target: { kind: 'text' } }
  const node = s.anchorNode instanceof Element ? s.anchorNode : s.anchorNode?.parentElement
  if (!node || node.closest('.sel-decoder, .decoder-view, input')) return { text: '', target: { kind: 'text' } }
  const rect = s.getRangeAt(0).getBoundingClientRect()
  const cm = node.closest('.cm-editor')
  const view = cm ? editors.get(cm) : undefined
  if (view) {
    const { from, to } = view.selection()
    if (from === to) return { text: '', target: { kind: 'text' } }
    return { text: view.slice(from, to), target: { kind: 'cm', view, from, to }, rect }
  }
  return { text: s.toString(), target: { kind: 'text' }, rect }
}

/** Replaces the original selection with value; false when the source changed underneath. */
function replace(t: Target, original: string, value: string): boolean {
  if (t.kind === 'cm') {
    if (t.view.slice(t.from, t.to) !== original) return false
    t.view.replace(t.from, t.to, value)
    return true
  }
  if (t.kind === 'textarea') {
    if (!t.el.isConnected || t.el.value.slice(t.start, t.end) !== original) return false
    t.el.focus()
    t.el.setSelectionRange(t.start, t.end)
    // execCommand keeps native undo; React sees the input event either way.
    if (!document.execCommand('insertText', false, value)) {
      t.el.setRangeText(value, t.start, t.end, 'select')
      t.el.dispatchEvent(new Event('input', { bubbles: true }))
    }
    return true
  }
  return false
}

/**
 * Floating decoder for selected text anywhere in the app: shows a chip next to
 * the selection, which opens a panel with the auto-detected decoding and quick
 * encode/decode actions. Editable sources (CodeMirror, textareas) can be replaced in place.
 */
export function SelectionDecoder({ onOpenDecoder }: { onOpenDecoder: (input: string, steps: DecoderStep[]) => void }) {
  const [sel, setSel] = useState<Sel | null>(null)
  const [open, setOpen] = useState(false)
  const [autoRes, setAutoRes] = useState<{ text: string; steps: Step[] }>()
  const [manual, setManual] = useState<{ id: string; label: string; output?: string; error?: string } | null>(null)
  const [note, setNote] = useState('')
  const pointer = useRef({ x: 0, y: 0 })
  const openRef = useRef(open)
  const shownRef = useRef(false)
  useEffect(() => {
    openRef.current = open
    shownRef.current = sel !== null
  }, [open, sel])

  useEffect(() => {
    const update = (e: Event) => {
      if (e instanceof MouseEvent) pointer.current = { x: e.clientX, y: e.clientY }
      if ((e.target as Element | null)?.closest?.('.sel-decoder')) return
      // Let the browser and CodeMirror settle the selection first.
      setTimeout(() => {
        const r = readSelection()
        const text = r.text
        if (!text.trim() || text.length > MAX_SELECTION) {
          if (!openRef.current) setSel(null)
          return
        }
        const x = r.rect && r.rect.width ? r.rect.right : pointer.current.x
        const y = r.rect && r.rect.height ? r.rect.bottom : pointer.current.y
        setSel({ text, target: r.target, x, y })
        setOpen(false)
        setManual(null)
        setNote('')
      }, 0)
    }
    const key = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' && (e.shiftKey || e.key === 'a')) update(e)
    }
    // Always registered, so it runs before the dialogs and menus opened later.
    const escape = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || !shownRef.current) return
      e.preventDefault() // handled: what is behind the popup stays open
      setSel(null)
      setOpen(false)
    }
    const down = (e: MouseEvent) => {
      if (!(e.target as Element | null)?.closest?.('.sel-decoder')) {
        setSel(null)
        setOpen(false)
      }
    }
    const scroll = (e: Event) => !openRef.current && !(e.target as Element | null)?.closest?.('.sel-decoder') && setSel(null)
    document.addEventListener('mousedown', down)
    document.addEventListener('mouseup', update)
    document.addEventListener('keyup', key)
    window.addEventListener('keydown', escape, true)
    window.addEventListener('scroll', scroll, true)
    return () => {
      document.removeEventListener('mousedown', down)
      document.removeEventListener('mouseup', update)
      document.removeEventListener('keyup', key)
      window.removeEventListener('keydown', escape, true)
      window.removeEventListener('scroll', scroll, true)
    }
  }, [])

  useEffect(() => {
    if (!sel) return
    let live = true
    const text = sel.text
    autoDecode(text).then((steps) => live && setAutoRes({ text, steps }))
    return () => {
      live = false
    }
  }, [sel])

  if (!sel) return null
  const auto = autoRes?.text === sel.text ? autoRes.steps : null

  const close = () => {
    setSel(null)
    setOpen(false)
  }
  const editable = sel.target.kind !== 'text'
  const last = auto?.at(-1)
  const result: { label: string; output?: string; error?: string } | null = manual ?? (last ? { label: auto!.map((s) => s.op.label).join(' → '), output: last.output } : null)
  const jwt = auto?.find((s) => s.op.id === 'jwt-decode')

  const runOp = async (id: string) => {
    const op = opById(id)!
    try {
      setManual({ id, label: op.label, output: await op.run(sel.text, {}) })
    } catch (e) {
      setManual({ id, label: op.label, error: e instanceof Error ? e.message : String(e) })
    }
  }
  const flash = (msg: string) => {
    setNote(msg)
    setTimeout(() => setNote(''), 1500)
  }

  // Keep the box inside the viewport.
  const w = open ? Math.min(520, window.innerWidth - 16) : 0
  const left = Math.max(8, Math.min(sel.x + 4, window.innerWidth - (open ? w : 140) - 8))
  const top = open ? Math.max(8, Math.min(sel.y + 6, window.innerHeight - 420)) : Math.min(sel.y + 6, window.innerHeight - 36)

  if (!open) {
    return (
      <button
        className="sel-decoder sel-chip"
        style={{ left, top }}
        onMouseDown={(e) => e.preventDefault()} // keep the selection
        onClick={() => setOpen(true)}
        title="Decode / encode the selected text"
      >
        ⇄ {auto === null ? 'Decode' : last ? auto.map((s) => s.op.label.replace(/ decode$/, '')).join(' → ') : 'Encode / decode'}
      </button>
    )
  }

  return (
    <div className="sel-decoder sel-panel" style={{ left, top, width: w }} role="dialog" aria-label="Decode selection">
      <div className="sel-head">
        <span className="mono sel-preview" title={sel.text}>
          {sel.text.length > 80 ? sel.text.slice(0, 80) + '…' : sel.text}
        </span>
        <span className="muted small">{sel.text.length.toLocaleString()} chars</span>
        <button className="btn icon" aria-label="Close" onClick={close}>
          ✕
        </button>
      </div>

      <div className="sel-section">
        <div className="sel-label">
          {manual ? manual.label : auto === null ? 'Detecting…' : last ? `Detected: ${result!.label}` : 'No known encoding detected. Pick an operation below.'}
        </div>
        {result?.error && <div className="notice err">{result.error}</div>}
        {result?.output !== undefined && <pre className="code wrap sel-out">{result.output}</pre>}
        {result?.output !== undefined && (
          <div className="sel-actions">
            <CopyButton text={result.output} />
            {editable && (
              <button
                className="btn small"
                onClick={() => {
                  if (replace(sel.target, sel.text, result.output!)) close()
                  else flash('The text changed since you selected it. Select it again.')
                }}
                title="Replace the selected text in the editor with this value"
              >
                Replace selection
              </button>
            )}
            <button
              className="btn small"
              onClick={() => {
                onOpenDecoder(sel.text, manual ? [{ op: manual.id }] : auto!.map((s) => ({ op: s.op.id })))
                close()
              }}
            >
              Open in Decoder →
            </button>
            {jwt && !manual && (
              <button
                className="btn small"
                onClick={() => {
                  onOpenDecoder(jwt.output, [{ op: 'jwt-encode', opts: { secret: '' } }])
                  close()
                }}
                title="Edit the claims and re-sign the token in the Decoder tab"
              >
                Edit & re-sign JWT →
              </button>
            )}
            {note && <span className="muted small">{note}</span>}
          </div>
        )}
      </div>

      <div className="sel-ops">
        {manual && (
          <button className="an-value" onClick={() => setManual(null)}>
            ← Auto
          </button>
        )}
        {QUICK.map((id) => (
          <button key={id} className="an-value" onClick={() => runOp(id)}>
            {opById(id)!.label}
          </button>
        ))}
      </div>
    </div>
  )
}
