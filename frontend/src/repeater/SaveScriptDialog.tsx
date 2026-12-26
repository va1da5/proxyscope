import { useEffect, useMemo, useRef, useState } from 'react'
import { api } from '../api'
import { Modal } from '../components/Panels'
import { formatBytes } from '../format'
import { SAVED_FILE_LIMIT, repeaterStore } from './store'
import type { Tab } from './store'

// Mirrors the server-side rule in internal/scripts.
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,99}$/

function suggestName(tab: Tab): string {
  const base = (tab.savedName ?? tab.name).replace(/[^A-Za-z0-9 ._-]+/g, ' ').replace(/\s+/g, ' ').trim()
  return base.replace(/^[^A-Za-z0-9]+/, '').slice(0, 100) || 'script'
}

function nameError(name: string): string | null {
  if (!name) return 'Enter a name.'
  if (name.length > 100) return 'Use at most 100 characters.'
  if (!NAME_RE.test(name)) return 'Start with a letter or digit; then use letters, digits, spaces, ".", "_" or "-".'
  if (name.includes('..')) return 'The name cannot contain "..".'
  return null
}

interface Props {
  tab: Tab
  /** "save-as" always asks for a name; "save" is used for a first save. */
  mode: 'save' | 'save-as'
  onClose: () => void
  onSaved: (name: string) => void
}

export function SaveScriptDialog({ tab, mode, onClose, onSaved }: Props) {
  const [name, setName] = useState(() => suggestName(tab))
  const [existing, setExisting] = useState<Map<string, number> | null>(null)
  const [dir, setDir] = useState('')
  const [touched, setTouched] = useState(false)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const input = useRef<HTMLInputElement>(null)

  useEffect(() => {
    input.current?.select()
    api
      .scripts()
      .then((list) => setExisting(new Map(list.map((s) => [s.name, s.modified]))))
      .catch(() => setExisting(new Map()))
    api
      .status()
      .then((s) => setDir(s.scriptsDir ?? ''))
      .catch(() => {})
  }, [])

  const trimmed = name.trim()
  const invalid = nameError(trimmed)
  const overwriteModified = existing?.get(trimmed)
  const overwriting = overwriteModified !== undefined
  const overwritingOther = overwriting && trimmed !== tab.savedName

  const contents = useMemo(() => {
    const d = tab.data
    const requestLine = tab.raw.text.split('\n')[0].trim()
    const items: string[] = [
      `mode: ${tab.mode === 'raw' ? 'Raw' : 'Script'} (the tab reopens in this mode)`,
      `raw request: ${requestLine || '(empty)'} → ${tab.raw.target || 'no target'} (${formatBytes(tab.raw.text.length)})`,
      `the script (${tab.script.split('\n').length.toLocaleString()} lines)`,
    ]
    switch (d.source) {
      case 'none':
        items.push('data source: none (run once)')
        break
      case 'script':
        items.push('data source: the script’s data() function')
        break
      default: {
        const label = d.source === 'json' ? 'JSON' : d.source === 'csv' ? 'CSV' : 'wordlist'
        if (d.fileText !== undefined) {
          items.push(
            d.fileText.length > SAVED_FILE_LIMIT
              ? `data source: ${label} file reference only (${d.fileName}, too large to store)`
              : `data source: ${label} from ${d.fileName} (${formatBytes(d.fileText.length)})`,
          )
        } else {
          items.push(`data source: ${label} (${formatBytes(d.text.length)})`)
        }
      }
    }
    const enabled = tab.assertions.filter((a) => a.enabled).length
    items.push(
      tab.assertions.length
        ? `${tab.assertions.length} assertion rule${tab.assertions.length === 1 ? '' : 's'} (${enabled} enabled)`
        : 'no assertion rules',
    )
    const o = tab.options
    items.push(
      `run options: concurrency ${o.concurrency}, delay ${o.delayMs} ms, timeout ${o.timeoutMs} ms` +
        `${o.followRedirects ? ', follow redirects' : ''}${o.record ? ', record in capture' : ''}`,
    )
    return items
  }, [tab])

  const fileDropped = tab.data.fileText !== undefined && tab.data.fileText.length > SAVED_FILE_LIMIT
  const hasResults = !!tab.run?.rows.length

  const submit = async (e?: React.FormEvent) => {
    e?.preventDefault()
    setTouched(true)
    if (invalid || saving) return
    setSaving(true)
    setError('')
    try {
      await api.putScript(trimmed, repeaterStore.toDoc(tab))
      onSaved(trimmed)
    } catch (err) {
      setError((err as Error).message)
      setSaving(false)
    }
  }

  const title = mode === 'save-as' ? 'Save script as' : 'Save script'
  const path = `${dir || 'data/scripts'}/${trimmed || '…'}.json`

  return (
    <Modal title={title} onClose={onClose} dirty={touched}>
      <form className="save-dialog" onSubmit={submit}>
        <p className="muted">
          {mode === 'save-as' && tab.savedName ? (
            <>
              Saves a copy of this tab under a new name. The tab will then be linked to the new name, and{' '}
              <strong>{tab.savedName}</strong> stays as it is.
            </>
          ) : (
            <>Saves this tab as a reusable script on the ProxyScope host, so you can reopen it later from <strong>Saved scripts</strong>.</>
          )}
        </p>

        <label className="field">
          <span>Name</span>
          <input
            ref={input}
            value={name}
            onChange={(e) => {
              setName(e.target.value)
              setTouched(true)
            }}
            maxLength={100}
            aria-invalid={touched && !!invalid}
            aria-describedby="save-name-help"
            autoFocus
          />
        </label>
        <div id="save-name-help" className="small">
          {touched && invalid ? (
            <span className="warn-text">{invalid}</span>
          ) : (
            <span className="muted">
              Will be written to <code className="wrap-any">{path}</code>
            </span>
          )}
        </div>

        {overwriting && !invalid && (
          <div className="notice warn">
            {overwritingOther ? (
              <>
                A saved script named <strong>{trimmed}</strong> already exists (last modified{' '}
                {new Date(overwriteModified!).toLocaleString()}). Saving will <strong>replace it</strong>.
              </>
            ) : (
              <>This replaces the previously saved version of this script.</>
            )}
          </div>
        )}

        <h4>What gets saved</h4>
        <ul className="save-contents small">
          {contents.map((c) => (
            <li key={c}>{c}</li>
          ))}
        </ul>
        <p className="muted small">
          Not saved: {hasResults ? 'results of previous runs, ' : ''}raw send history, run history and logs.
          {fileDropped && ' The loaded data file is larger than 2 MiB and must be loaded again after reopening.'}
        </p>
        <p className="muted small">
          Scripts can contain credentials such as tokens or cookies copied from captured requests. The file is stored
          unencrypted, readable only by your user.
        </p>

        {error && <div className="notice err" role="alert">Could not save: {error}</div>}

        <div className="modal-actions">
          <span className="spacer" />
          <button type="button" className="btn" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className={`btn ${overwritingOther ? 'danger-solid' : 'primary'}`} disabled={saving || (touched && !!invalid)}>
            {saving ? 'Saving…' : overwritingOther ? 'Replace existing' : 'Save'}
          </button>
        </div>
      </form>
    </Modal>
  )
}
