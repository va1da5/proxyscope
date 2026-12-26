import { useEffect, useRef, useState } from 'react'
import { EditorView, basicSetup } from 'codemirror'
import { keymap } from '@codemirror/view'
import { Compartment, EditorState, Prec } from '@codemirror/state'
import type { Extension } from '@codemirror/state'
import { javascript, javascriptLanguage } from '@codemirror/lang-javascript'
import { oneDark } from '@codemirror/theme-one-dark'
import { autocompletion, snippetCompletion } from '@codemirror/autocomplete'
import { StreamLanguage } from '@codemirror/language'
import type { LanguageDescription, StringStream } from '@codemirror/language'
import type { Completion, CompletionContext } from '@codemirror/autocomplete'
import { editors } from '../decoder/editors'

const apiCompletions: Completion[] = [
  snippetCompletion('send({ method: ${"GET"}, url: ${"https://"}, headers: {} })', {
    label: 'send',
    type: 'function',
    detail: '(request) → Promise<Response>',
    info: 'Sends a request through ProxyScope. Options: method, url, query, headers, json, form, body, bodyBase64, timeout, followRedirects, record, tags.',
  }),
  snippetCompletion('expect(${actual}).toBe(${expected})', {
    label: 'expect',
    type: 'function',
    detail: '(actual, label?) → matchers',
    info: 'toBe, toEqual, toContain, toMatch, toBeLessThan, toBeGreaterThan, toBeTruthy, toHaveLength, toHaveProperty, toHaveStatus, toHaveHeader, .not',
  }),
  snippetCompletion('log(${value})', { label: 'log', type: 'function', info: 'Writes to the item log / run log.' }),
  snippetCompletion('await sleep(${ms})', { label: 'sleep', type: 'function', detail: '(ms) → Promise' }),
  snippetCompletion('range(${start}, ${end})', {
    label: 'range',
    type: 'function',
    detail: '(start, end, step?) → number[]',
    info: 'Inclusive: range(1, 5) → [1,2,3,4,5]. range(3) → [0,1,2].',
  }),
  snippetCompletion('randomInt(${min}, ${max})', { label: 'randomInt', type: 'function', detail: 'inclusive' }),
  snippetCompletion('randomString(${8})', { label: 'randomString', type: 'function', detail: '(length = 8, alphabet?)' }),
  { label: 'uuid', type: 'function', apply: 'uuid()', detail: '() → string' },
  snippetCompletion('pick(${array})', { label: 'pick', type: 'function', detail: 'random element' }),
  { label: 'item', type: 'variable', info: 'The current data item.' },
  { label: 'ctx', type: 'variable', info: 'ctx.index, ctx.total, ctx.state (from setup), ctx.runId' },
  snippetCompletion('async function setup(ctx) {\n\t${}\n\treturn {}\n}', { label: 'setup', type: 'keyword', detail: 'runs once before all items' }),
  snippetCompletion('function* data() {\n\tfor (const i of range(1, ${10})) yield { id: i }\n}', { label: 'data', type: 'keyword', detail: 'script data source' }),
]

const memberCompletions: Completion[] = [
  'status',
  'statusText',
  'ok',
  'headers',
  'headerList',
  'header()',
  'body',
  'bodyBase64',
  'json()',
  'text()',
  'size',
  'truncated',
  'time',
  'firstByteMs',
  'error',
  'exchangeId',
  'request',
  'index',
  'total',
  'state',
  'runId',
].map((l) => ({ label: l.replace('()', ''), apply: l, type: l.endsWith('()') ? 'method' : 'property' }))

function completions(context: CompletionContext) {
  const member = context.matchBefore(/\b(?:res|response|r|ctx)\.\w*/)
  if (member) {
    const dot = member.text.indexOf('.')
    return { from: member.from + dot + 1, options: memberCompletions, validFor: /^\w*$/ }
  }
  const word = context.matchBefore(/\w+/)
  if (!word || (word.from === word.to && !context.explicit)) return null
  return { from: word.from, options: apiCompletions, validFor: /^\w*$/ }
}

// ---- raw HTTP request highlighting ----

interface HttpState {
  line: number
  inBody: boolean
}

const httpLanguage = StreamLanguage.define<HttpState>({
  name: 'http',
  startState: () => ({ line: 0, inBody: false }),
  blankLine: (s) => {
    if (s.line > 0) s.inBody = true
  },
  token(stream: StringStream, s: HttpState) {
    if (s.inBody) {
      stream.skipToEnd()
      return 'string'
    }
    if (stream.sol()) s.line++
    if (s.line === 1) {
      // Request line: METHOD target HTTP/x.y
      if (stream.sol() && stream.match(/^[A-Z][A-Z0-9_-]*/)) return 'keyword'
      if (stream.match(/^\s*HTTP\/\d(\.\d)?\s*$/)) return 'meta'
      if (stream.eatSpace()) return null
      stream.match(/^\S+/)
      return 'link'
    }
    if (stream.sol()) {
      if (stream.match(/^[^:\s][^:]*(?=:)/)) return 'propertyName'
      stream.skipToEnd()
      return 'invalid'
    }
    if (stream.eat(':')) return 'punctuation'
    stream.skipToEnd()
    return 'string.special'
  },
})

const HEADER_NAMES = [
  'Accept', 'Accept-Encoding', 'Accept-Language', 'Authorization', 'Cache-Control', 'Connection', 'Content-Encoding',
  'Content-Length', 'Content-Type', 'Cookie', 'DNT', 'Expect', 'Forwarded', 'Host', 'If-Match', 'If-Modified-Since',
  'If-None-Match', 'Origin', 'Pragma', 'Range', 'Referer', 'TE', 'Transfer-Encoding', 'Upgrade', 'User-Agent',
  'X-Forwarded-For', 'X-Forwarded-Host', 'X-Forwarded-Proto', 'X-Requested-With', 'X-HTTP-Method-Override',
]

function httpCompletions(context: CompletionContext) {
  const line = context.state.doc.lineAt(context.pos)
  if (line.number === 1) return null
  // Only in the header section (before the first blank line).
  for (let n = 2; n < line.number; n++) if (context.state.doc.line(n).text.trim() === '') return null
  const before = line.text.slice(0, context.pos - line.from)
  if (before.includes(':')) return null
  const word = context.matchBefore(/[\w-]*/)
  if (!word || (word.from === word.to && !context.explicit)) return null
  return {
    from: word.from,
    options: HEADER_NAMES.map((h) => ({ label: h, type: 'property', apply: `${h}: ` })),
    validFor: /^[\w-]*$/,
  }
}

const lightTheme = EditorView.theme({
  '&': { backgroundColor: 'var(--code-bg)', color: 'var(--fg)' },
  '.cm-gutters': { backgroundColor: 'var(--bg-2)', color: 'var(--fg-2)', borderRight: '1px solid var(--border)' },
  '.cm-activeLine': { backgroundColor: 'color-mix(in srgb, var(--sel) 45%, transparent)' },
  '.cm-activeLineGutter': { backgroundColor: 'var(--sel)' },
})

const baseTheme = EditorView.theme({
  '&': { height: '100%', fontSize: '12.5px' },
  '.cm-scroller': { fontFamily: 'var(--mono)', lineHeight: '1.5' },
  '&.cm-focused': { outline: 'none' },
})

interface Props {
  value: string
  onChange: (v: string) => void
  onRun: () => void
  /** Script editor (JavaScript), raw HTTP request editor, or any other text. */
  language?: 'javascript' | 'http' | 'text'
  /** For 'text': how to highlight it; loaded when needed. */
  syntax?: LanguageDescription | null
  label?: string
}

const isDark = () => document.documentElement.dataset.theme === 'dark'

export default function Editor({ value, onChange, onRun, language = 'javascript', syntax = null, label }: Props) {
  const host = useRef<HTMLDivElement>(null)
  const view = useRef<EditorView | null>(null)
  const [highlighting] = useState(() => new Compartment())
  const cb = useRef({ onChange, onRun })
  useEffect(() => {
    cb.current = { onChange, onRun }
  }, [onChange, onRun])

  useEffect(() => {
    const theme = new Compartment()
    const v = new EditorView({
      parent: host.current!,
      state: EditorState.create({
        doc: value,
        extensions: [
          basicSetup,
          ...(language === 'http'
            ? [httpLanguage, autocompletion({ override: [httpCompletions] }), EditorView.lineWrapping]
            : language === 'javascript'
              ? [javascript(), javascriptLanguage.data.of({ autocomplete: completions })]
              : [highlighting.of([])]),
          EditorView.contentAttributes.of(label ? { 'aria-label': label } : {}),
          Prec.highest(
            keymap.of([
              {
                key: 'Mod-Enter',
                run: () => {
                  cb.current.onRun()
                  return true
                },
              },
            ]),
          ),
          baseTheme,
          theme.of(isDark() ? oneDark : lightTheme),
          EditorView.updateListener.of((u) => {
            if (u.docChanged) cb.current.onChange(u.state.doc.toString())
          }),
        ],
      }),
    })
    view.current = v
    editors.set(v.dom, {
      selection: () => v.state.selection.main,
      slice: (from, to) => v.state.sliceDoc(from, to),
      replace: (from, to, insert) => {
        v.dispatch({ changes: { from, to, insert }, selection: { anchor: from, head: from + insert.length } })
        v.focus()
      },
    })
    // Follows the app theme (src/theme.ts), which also tracks the system setting.
    const themeWatch = new MutationObserver(() => v.dispatch({ effects: theme.reconfigure(isDark() ? oneDark : lightTheme) }))
    themeWatch.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] })
    return () => {
      themeWatch.disconnect()
      v.destroy()
      view.current = null
    }
    // The editor is created once per mount; external value changes are synced below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  useEffect(() => {
    const v = view.current
    if (!v) return
    const old = v.state.doc.toString()
    const next = value.replace(/\r\n?/g, '\n') // as the editor keeps it
    if (old === next) return
    // Only what differs, so that the cursor and the view stay where they are.
    const most = Math.min(old.length, next.length)
    let from = 0
    while (from < most && old[from] === next[from]) from++
    let end = 0
    while (end < most - from && old[old.length - 1 - end] === next[next.length - 1 - end]) end++
    v.dispatch({ changes: { from, to: old.length - end, insert: next.slice(from, next.length - end) } })
  }, [value])

  useEffect(() => {
    if (language !== 'text') return
    let current = true
    const use = (extension: Extension) => current && view.current?.dispatch({ effects: highlighting.reconfigure(extension) })
    if (syntax) void syntax.load().then(use, () => use([])) // without its colors the text can still be edited
    else use([])
    return () => {
      current = false
    }
  }, [language, syntax, highlighting])

  return <div className="editor" ref={host} />
}
