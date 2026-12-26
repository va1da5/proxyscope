import { useCallback, useEffect, useRef, useState } from 'react'
import { api } from '../api'
import type { ModuleStatus, Status } from '../api'

const FOCUSABLE = 'a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), summary'

interface ModalProps {
  title: string
  onClose: () => void
  children: React.ReactNode
  /** Has unsaved input: a click outside no longer closes it. */
  dirty?: boolean
  small?: boolean
}

export function Modal({ title, onClose, children, dirty, small }: ModalProps) {
  const ref = useRef<HTMLDivElement>(null)
  const [opener] = useState(() => document.activeElement)

  useEffect(() => {
    const el = ref.current
    if (!el?.contains(document.activeElement)) el?.focus()
    return () => {
      if (!el?.isConnected && opener instanceof HTMLElement) opener.focus({ preventScroll: true })
    }
  }, [opener])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || e.defaultPrevented) return
      // Only the topmost dialog, e.g. a confirmation over the sessions list.
      if ([...document.querySelectorAll('.modal')].at(-1) !== ref.current) return
      e.preventDefault()
      onClose()
    }
    window.addEventListener('keydown', onKey, true)
    return () => window.removeEventListener('keydown', onKey, true)
  }, [onClose])

  // Keep Tab inside the dialog.
  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key !== 'Tab') return
    e.stopPropagation()
    const items = [...(ref.current?.querySelectorAll<HTMLElement>(FOCUSABLE) ?? [])].filter((x) => x.checkVisibility())
    const active = document.activeElement
    const wrap = e.shiftKey ? active === items[0] || active === ref.current : active === items.at(-1)
    if (!wrap) return
    e.preventDefault()
    items.at(e.shiftKey ? -1 : 0)?.focus()
  }

  return (
    <div
      className="modal-backdrop"
      onMouseDown={(e) => {
        e.stopPropagation() // may be nested in another dialog
        if (e.target === e.currentTarget && !dirty) onClose()
      }}
    >
      <div ref={ref} className={`modal${small ? ' small-modal' : ''}`} role="dialog" aria-modal="true" aria-label={title} tabIndex={-1} onKeyDown={onKeyDown}>
        <div className="modal-head">
          <h3>{title}</h3>
          <button className="btn icon" onClick={onClose} aria-label="Close">✕</button>
        </div>
        <div className="modal-body">{children}</div>
      </div>
    </div>
  )
}

export function ModulesPanel({ onClose, version }: { onClose: () => void; version: number }) {
  const [data, setData] = useState<{ dir: string; modules: ModuleStatus[] } | null>(null)
  const [err, setErr] = useState('')
  const load = useCallback(() => {
    api.modules().then(setData).catch((e) => setErr(String(e.message ?? e)))
  }, [])
  useEffect(() => {
    load()
    const t = setInterval(load, 2000)
    return () => clearInterval(t)
  }, [load, version])

  const toggle = async (m: ModuleStatus) => {
    try {
      await api.setModuleEnabled(m.name, !m.enabled)
      load()
    } catch (e) {
      setErr(String((e as Error).message))
    }
  }

  return (
    <Modal title="Modules" onClose={onClose}>
      <p className="muted">
        Drop WebAssembly modules (<code>*.wasm</code>) into <code>{data?.dir ?? '…'}</code>. Changes are picked up
        automatically.
      </p>
      {err && <div className="notice err" role="alert">{err}</div>}
      {!data && !err && <div className="muted pad">Loading…</div>}
      {data && data.modules.length === 0 && <div className="muted pad">No modules loaded.</div>}
      {data && data.modules.length > 0 && (
        <table className="modules">
          <thead>
            <tr>
              <th>On</th><th>Module</th><th>Hooks</th><th>Priority</th><th>Calls</th><th>Avg</th><th>Errors</th>
            </tr>
          </thead>
          <tbody>
            {data.modules.map((m) => (
              <tr key={m.file} className={m.error ? 'mod-failed' : ''}>
                <td>
                  {!m.error && <input type="checkbox" checked={m.enabled} onChange={() => toggle(m)} aria-label={`Enable ${m.name}`} />}
                </td>
                <td>
                  <strong>{m.name}</strong> {m.version && <span className="muted">v{m.version}</span>}
                  <div className="muted small">{m.error ? `Failed to load: ${m.error}` : m.description}</div>
                  <div className="muted small">{m.file}</div>
                </td>
                <td>{m.flags?.join(', ')}</td>
                <td>{m.error ? '' : m.priority}</td>
                <td>{m.error ? '' : m.calls}</td>
                <td>{m.error || !m.calls ? '' : `${m.avgMicros.toFixed(0)} µs`}</td>
                <td>{m.error ? '' : m.errors}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Modal>
  )
}

export function SetupPanel({ onClose, status }: { onClose: () => void; status: Status | null }) {
  const proxy = status?.proxy ?? ':8080'
  const host = proxy.startsWith(':') ? `127.0.0.1${proxy}` : proxy
  return (
    <Modal title="Setup" onClose={onClose}>
      <h4>1. Point your client at the proxy</h4>
      <p>
        Use <code>{host}</code> as the HTTP and HTTPS proxy, for example:
      </p>
      <pre className="code">{`export HTTP_PROXY=http://${host}
export HTTPS_PROXY=http://${host}
curl https://example.com`}</pre>
      <h4>2. Trust the root certificate (for HTTPS)</h4>
      <p>
        <a className="btn" href="/api/ca.pem" download>Download root certificate</a>
      </p>
      <ul className="small">
        <li>curl: <code>curl --cacert proxyscope-ca.pem …</code></li>
        <li>Fedora/RHEL: <code>sudo cp proxyscope-ca.pem /etc/pki/ca-trust/source/anchors/ && sudo update-ca-trust</code></li>
        <li>Debian/Ubuntu: <code>sudo cp proxyscope-ca.pem /usr/local/share/ca-certificates/proxyscope.crt && sudo update-ca-certificates</code></li>
        <li>macOS: open the file in Keychain Access and set it to “Always Trust”.</li>
        <li>Firefox: Settings → Certificates → Import.</li>
      </ul>
      <p className="notice warn small">
        This certificate lets ProxyScope decrypt any HTTPS traffic from clients that trust it. Install it only on
        development machines.
      </p>
      {status && (
        <>
          <h4>Status</h4>
          <table className="headers">
            <tbody>
              <tr><th>Version</th><td>{status.version}</td></tr>
              <tr><th>TLS interception</th><td>{status.mitm ? 'enabled' : 'disabled'}</td></tr>
              <tr><th>Body capture limit</th><td>{(status.maxBody / 1024 / 1024).toFixed(1)} MiB</td></tr>
              <tr><th>Capture directory</th><td>{status.captureDir}</td></tr>
              <tr><th>Modules directory</th><td>{status.modulesDir}</td></tr>
            </tbody>
          </table>
        </>
      )}
    </Modal>
  )
}
