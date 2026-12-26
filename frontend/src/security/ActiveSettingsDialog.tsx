import { useEffect, useState } from 'react'
import { api } from '../api'
import type { DiscoverySource, SecuritySettings } from '../api'
import { Modal } from '../components/Panels'

const METHODS = ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE']
const SAFE = ['GET', 'HEAD', 'OPTIONS']
const SOURCES: [DiscoverySource, string, string][] = [
  ['links', 'Follow links', 'links, forms and redirects in pages'],
  ['js', 'JavaScript routes', 'paths and API routes in scripts'],
  ['robots', 'robots.txt & sitemap', 'paths the site lists itself'],
  ['wordlist', 'Wordlist guessing', 'common names such as /admin or /backup.zip'],
]

interface ProfileDraft {
  name: string
  headers: string // "Name: value" lines
}

const toLines = (h: Record<string, string>) =>
  Object.entries(h)
    .map(([k, v]) => `${k}: ${v}`)
    .join('\n')

function fromLines(s: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const line of s.split('\n')) {
    const i = line.indexOf(':')
    if (i > 0) out[line.slice(0, i).trim()] = line.slice(i + 1).trim()
  }
  return out
}

/** Edits security.active in settings.json: targets, methods, rate and auth profiles. */
export function ActiveSettingsDialog({ onClose, onSaved }: { onClose: () => void; onSaved: () => void }) {
  const [all, setAll] = useState<SecuritySettings | null>(null)
  const [targets, setTargets] = useState('')
  const [methods, setMethods] = useState<string[]>(SAFE)
  const [rate, setRate] = useState('10')
  const [probeConc, setProbeConc] = useState('4')
  const [profiles, setProfiles] = useState<ProfileDraft[]>([])
  const [primary, setPrimary] = useState('')
  const [schemas, setSchemas] = useState('')
  const [sources, setSources] = useState<DiscoverySource[]>(SOURCES.map((s) => s[0]))
  const [depth, setDepth] = useState('3')
  const [maxReq, setMaxReq] = useState('2000')
  const [conc, setConc] = useState('4')
  const [delay, setDelay] = useState('0')
  const [wordlist, setWordlist] = useState('')
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    api.securitySettings().then((s) => {
      const a = s.active
      setAll(s)
      setTargets((a?.targets ?? []).join('\n'))
      setMethods(a?.methods?.length ? a.methods : SAFE)
      setRate(String(a?.rateLimit || 10))
      setProbeConc(String(a?.concurrency || 4))
      setProfiles(Object.entries(a?.profiles ?? {}).map(([name, h]) => ({ name, headers: toLines(h) })))
      setPrimary(a?.primary ?? '')
      setSchemas((a?.schemas ?? []).join('\n'))
      const d = a?.discovery
      setSources(d?.sources ?? SOURCES.map((x) => x[0]))
      setDepth(String(d?.depth || 3))
      setMaxReq(d?.maxRequests === undefined ? '' : String(d.maxRequests))
      setConc(String(d?.concurrency || 4))
      setDelay(String(d?.delayMs || 0))
      setWordlist(d?.wordlist ?? '')
    }, (e: Error) => setError(e.message))
  }, [])

  const save = async () => {
    if (!all) return
    const p: Record<string, Record<string, string>> = {}
    for (const d of profiles) if (d.name.trim()) p[d.name.trim()] = fromLines(d.headers)
    setSaving(true)
    try {
      await api.setSecuritySettings({
        ...all,
        active: {
          targets: targets.split('\n').map((t) => t.trim()).filter(Boolean),
          methods,
          rateLimit: Number(rate) || 0,
          concurrency: Number(probeConc) || 0,
          profiles: p,
          primary: p[primary] ? primary : '',
          schemas: schemas.split('\n').map((t) => t.trim()).filter(Boolean),
          discovery: {
            sources,
            depth: Number(depth) || 0,
            // Empty means the default (2000); only an explicit 0 turns the limit off.
            maxRequests: maxReq.trim() === '' ? undefined : Math.max(0, Number(maxReq) || 0),
            concurrency: Number(conc) || 0,
            delayMs: Number(delay) || 0,
            wordlist: wordlist.trim(),
          },
        },
      })
      onSaved()
      onClose()
    } catch (e) {
      setError((e as Error).message)
      setSaving(false)
    }
  }

  const unsafe = methods.filter((m) => !SAFE.includes(m))

  return (
    <Modal title="Active scan settings" onClose={onClose} dirty>
      <div className="sec-form">
        <label htmlFor="act-targets">Targets</label>
        <p className="muted small">
          URL prefixes probes may be sent to, one per line (e.g. <code>https://staging.example.com/api</code> or{' '}
          <code>*.staging.example.com</code>). Nothing else is ever contacted and redirects are not followed. Leave empty to turn active
          scanning off.
        </p>
        <textarea id="act-targets" className="mono" rows={3} value={targets} onChange={(e) => setTargets(e.target.value)} />

        <span className="sec-form-label">Methods</span>
        <div className="sec-methods">
          {METHODS.map((m) => (
            <label key={m} className="check">
              <input
                type="checkbox"
                checked={methods.includes(m)}
                onChange={(e) => setMethods(e.target.checked ? [...methods, m] : methods.filter((x) => x !== m))}
              />
              {m}
            </label>
          ))}
        </div>
        {unsafe.length > 0 && (
          <div className="notice warn">
            {unsafe.join(', ')} requests change data: captured ones will be replayed many times with attack payloads. Only allow them
            against disposable test data.
          </div>
        )}

        <div className="sec-numbers">
          <label>
            Requests per second
            <input type="number" min={1} max={1000} value={rate} onChange={(e) => setRate(e.target.value)} />
          </label>
          <label title="Endpoints probed at the same time. The requests-per-second limit still caps the total.">
            Parallel probe requests
            <input type="number" min={1} max={32} value={probeConc} onChange={(e) => setProbeConc(e.target.value)} />
          </label>
        </div>
        <p className="muted small">
          The rate limit decides how fast a scan can go; raise it for your own development server. Parallel requests help when the server
          is slow to answer.
        </p>

        <span className="sec-form-label">Auth profiles</span>
        <p className="muted small">
          Other users to replay requests as, to find broken access control. Paste their headers, e.g. <code>Cookie: session=…</code> or{' '}
          <code>Authorization: Bearer …</code>. Requests are also replayed without credentials. Saved in settings.json in plain text.
        </p>
        {profiles.map((d, i) => (
          <div key={i} className="sec-profile">
            <input
              aria-label="Profile name"
              placeholder="name, e.g. bob"
              value={d.name}
              onChange={(e) => setProfiles(profiles.map((x, j) => (j === i ? { ...x, name: e.target.value } : x)))}
            />
            <textarea
              aria-label={`Headers of ${d.name || 'profile'}`}
              className="mono"
              rows={2}
              placeholder="Cookie: session=…"
              value={d.headers}
              onChange={(e) => setProfiles(profiles.map((x, j) => (j === i ? { ...x, headers: e.target.value } : x)))}
            />
            <button className="btn small" onClick={() => setProfiles(profiles.filter((_, j) => j !== i))}>
              Remove
            </button>
          </div>
        ))}
        <div>
          <button className="btn small" onClick={() => setProfiles([...profiles, { name: '', headers: '' }])}>
            + Add profile
          </button>
        </div>

        <label htmlFor="act-primary">Send probes as</label>
        <select id="act-primary" value={primary} onChange={(e) => setPrimary(e.target.value)}>
          <option value="">the captured credentials</option>
          {profiles
            .filter((d) => d.name.trim())
            .map((d) => (
              <option key={d.name} value={d.name.trim()}>
                profile {d.name.trim()}
              </option>
            ))}
        </select>
        <p className="muted small">
          If the captured session expires, the scan pauses. Pick a profile here, paste a fresh token into it and resume.
        </p>

        <label htmlFor="act-schemas">API schemas</label>
        <p className="muted small">
          OpenAPI/Swagger JSON documents or GraphQL endpoints, one per line: a URL inside the targets, or a file path on this machine
          (e.g. <code>./api/openapi.json</code>). Their operations are probed too, so endpoints your tests never call are covered.
          Schemas served at <code>/openapi.json</code>, <code>/swagger.json</code>, <code>/v3/api-docs</code> or by GraphQL introspection
          are found automatically. Mutations are never generated.
        </p>
        <textarea id="act-schemas" className="mono" rows={2} value={schemas} onChange={(e) => setSchemas(e.target.value)} />

        <span className="sec-form-label">Page discovery</span>
        <p className="muted small">
          Finds pages nobody visited while capturing. Found pages are listed as findings and get every passive check and active probe.
          Only GET requests to the targets are sent.
        </p>
        <div className="sec-sources">
          {SOURCES.map(([id, label, hint]) => (
            <label key={id} className="check" title={hint}>
              <input
                type="checkbox"
                checked={sources.includes(id)}
                onChange={(e) => setSources(e.target.checked ? [...sources, id] : sources.filter((x) => x !== id))}
              />
              <span>
                {label} <span className="muted small">{hint}</span>
              </span>
            </label>
          ))}
        </div>
        {sources.length > 0 && (
          <div className="sec-numbers">
            <label>
              Depth
              <input type="number" min={1} max={10} value={depth} onChange={(e) => setDepth(e.target.value)} />
            </label>
            <label title="0 = no limit">
              Max requests per host
              <input type="number" min={0} placeholder="2000 (default)" value={maxReq} onChange={(e) => setMaxReq(e.target.value)} />
            </label>
            <label>
              Parallel requests
              <input type="number" min={1} max={32} value={conc} onChange={(e) => setConc(e.target.value)} />
            </label>
            <label>
              Delay per request (ms)
              <input type="number" min={0} max={60000} value={delay} onChange={(e) => setDelay(e.target.value)} />
            </label>
          </div>
        )}
        {sources.includes('wordlist') && (
          <>
            <label htmlFor="act-wordlist">Extra wordlist file</label>
            <p className="muted small">Optional, used together with the built-in list: one path per line, # for comments.</p>
            <input id="act-wordlist" className="mono" placeholder="./security/paths.txt" value={wordlist} onChange={(e) => setWordlist(e.target.value)} />
          </>
        )}
        {sources.length > 0 && <p className="muted small">The requests-per-second limit above applies to discovery too. Leave max requests empty for the default of 2000; 0 means no limit.</p>}

        {error && <div className="notice err" role="alert">{error}</div>}
      </div>
      <div className="modal-actions">
        <span className="spacer" />
        <button className="btn" onClick={onClose}>
          Cancel
        </button>
        <button className="btn primary" onClick={save} disabled={!all || saving}>
          {saving ? 'Saving…' : 'Save'}
        </button>
      </div>
    </Modal>
  )
}
