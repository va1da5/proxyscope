import { useCallback, useEffect, useState } from 'react'
import { api } from '../api'
import type { ModuleStatus, Status } from '../api'

export function Modal({ title, onClose, children }: { title: string; onClose: () => void; children: React.ReactNode }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === 'Escape' && onClose()
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])
  return (
    <div className="modal-backdrop" onMouseDown={onClose}>
      <div className="modal" role="dialog" aria-label={title} onMouseDown={(e) => e.stopPropagation()}>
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
      {err && <div className="notice err">{err}</div>}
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
