import type { Detail, Header } from './api'

export function formatBytes(n: number): string {
  if (n < 0) return '–'
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`
}

export function formatDuration(us: number): string {
  if (us <= 0) return '–'
  if (us < 1000) return `${us} µs`
  if (us < 1_000_000) return `${(us / 1000).toFixed(us < 10_000 ? 1 : 0)} ms`
  return `${(us / 1_000_000).toFixed(2)} s`
}

export function formatTime(ms: number): string {
  const d = new Date(ms)
  return (
    d.toLocaleTimeString(undefined, { hour12: false }) + '.' + String(d.getMilliseconds()).padStart(3, '0')
  )
}

export function formatDateTime(ms: number): string {
  return new Date(ms).toLocaleString(undefined, { hour12: false })
}

export function statusClass(status: number, error?: string): string {
  if (error && !status) return 'st-err'
  if (status >= 500) return 'st-5'
  if (status >= 400) return 'st-4'
  if (status >= 300) return 'st-3'
  if (status >= 200) return 'st-2'
  if (status >= 100) return 'st-1'
  return 'st-err'
}

function shellQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`
}

const skipCurlHeaders = new Set(['content-length', 'host', 'connection', 'accept-encoding'])

export function toCurl(d: Detail): string {
  const parts = ['curl', '-X', d.request.method, shellQuote(d.request.url)]
  for (const h of d.request.headers as Header[]) {
    if (skipCurlHeaders.has(h.name.toLowerCase())) continue
    parts.push('-H', shellQuote(`${h.name}: ${h.value}`))
  }
  const b = d.request.body
  if (b.captured > 0 && b.isText && b.text !== undefined) {
    parts.push('--data-raw', shellQuote(b.text))
  }
  parts.push('--compressed')
  return parts.join(' ')
}

export function hexDump(bytes: Uint8Array, limit = 64 * 1024): string {
  const lines: string[] = []
  const n = Math.min(bytes.length, limit)
  for (let off = 0; off < n; off += 16) {
    const row = bytes.subarray(off, Math.min(off + 16, n))
    let hex = ''
    let ascii = ''
    for (let i = 0; i < 16; i++) {
      if (i < row.length) {
        hex += row[i].toString(16).padStart(2, '0') + ' '
        ascii += row[i] >= 32 && row[i] < 127 ? String.fromCharCode(row[i]) : '.'
      } else {
        hex += '   '
      }
      if (i === 7) hex += ' '
    }
    lines.push(`${off.toString(16).padStart(8, '0')}  ${hex} |${ascii}|`)
  }
  if (bytes.length > limit) lines.push(`… ${bytes.length - limit} more bytes`)
  return lines.join('\n')
}

export function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

export function textToBytes(s: string): Uint8Array {
  return new TextEncoder().encode(s)
}

/** Saves text as a file. */
export function download(name: string, type: string, content: string) {
  const url = URL.createObjectURL(new Blob([content], { type }))
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export function csvCell(v: unknown): string {
  const s = v === undefined || v === null ? '' : String(v)
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s
}
