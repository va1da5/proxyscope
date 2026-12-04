import type { DataConfig } from './types'

/** Parses CSV (RFC 4180: quoted fields, escaped quotes, CRLF/LF). */
export function parseCSV(text: string): string[][] {
  const rows: string[][] = []
  let row: string[] = []
  let field = ''
  let i = 0
  let quoted = false
  const n = text.length
  while (i < n) {
    const c = text[i]
    if (quoted) {
      if (c === '"') {
        if (text[i + 1] === '"') {
          field += '"'
          i += 2
          continue
        }
        quoted = false
        i++
        continue
      }
      field += c
      i++
      continue
    }
    if (c === '"' && field === '') {
      quoted = true
      i++
    } else if (c === ',') {
      row.push(field)
      field = ''
      i++
    } else if (c === '\n' || c === '\r') {
      row.push(field)
      field = ''
      rows.push(row)
      row = []
      i += c === '\r' && text[i + 1] === '\n' ? 2 : 1
    } else {
      field += c
      i++
    }
  }
  if (field !== '' || row.length) {
    row.push(field)
    rows.push(row)
  }
  // Drop fully empty lines.
  return rows.filter((r) => !(r.length === 1 && r[0] === ''))
}

function csvItems(text: string, header: boolean): unknown[] {
  const rows = parseCSV(text)
  if (!header) return rows
  const [head, ...rest] = rows
  if (!head) return []
  const names = head.map((h, i) => h.trim() || `col${i + 1}`)
  return rest.map((r) => Object.fromEntries(names.map((name, i) => [name, r[i] ?? ''])))
}

function wordlistItems(text: string): string[] {
  const lines = text.split(/\r?\n/)
  while (lines.length && lines[lines.length - 1] === '') lines.pop()
  return lines
}

export class DataError extends Error {}

/**
 * Builds the item list for a data config. Returns null for the "script"
 * source (items come from the script's data() function) and [] for none.
 */
export function buildItems(cfg: DataConfig): unknown[] | null {
  const text = cfg.fileText ?? cfg.text
  switch (cfg.source) {
    case 'none':
      return []
    case 'script':
      return null
    case 'json': {
      if (!text.trim()) return []
      let v: unknown
      try {
        v = JSON.parse(text)
      } catch (e) {
        throw new DataError(`Data is not valid JSON: ${(e as Error).message}`)
      }
      return Array.isArray(v) ? v : [v]
    }
    case 'csv':
      return csvItems(text, cfg.csvHeader)
    case 'wordlist':
      return wordlistItems(text)
  }
}

/** Cheap item count for the data panel (without building objects). */
export function countItems(cfg: DataConfig): { count: number | null; error?: string } {
  try {
    if (cfg.source === 'script') return { count: null }
    const text = cfg.fileText ?? cfg.text
    if (cfg.source === 'wordlist') {
      let n = 0
      let start = 0
      for (;;) {
        const i = text.indexOf('\n', start)
        if (i < 0) break
        n++
        start = i + 1
      }
      if (start < text.length) n++
      return { count: n }
    }
    const items = buildItems(cfg)
    return { count: items ? items.length : null }
  } catch (e) {
    return { count: null, error: (e as Error).message }
  }
}

export function preview(v: unknown, max = 120): string {
  let s: string
  if (v === undefined) return ''
  if (typeof v === 'string') s = v
  else {
    try {
      s = JSON.stringify(v)
    } catch {
      s = String(v)
    }
  }
  return s.length > max ? s.slice(0, max) + '…' : s
}
