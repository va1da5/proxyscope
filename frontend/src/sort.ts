import type { Summary } from './api'

export type SortKey = 'id' | 'time' | 'method' | 'status' | 'host' | 'path' | 'type' | 'size' | 'duration'
export type SortDir = 'asc' | 'desc'
export interface Sort {
  key: SortKey
  dir: SortDir
}

/** Short type label shown in the Type column (and used for sorting by it). */
export function kindLabel(s: Summary): string {
  if (s.kind === 'websocket') return 'ws'
  if (s.kind === 'tunnel') return 'tunnel'
  const ct = s.contentType
  if (!ct) return ''
  const sub = ct.split('/')[1] ?? ct
  return sub.replace(/^x-/, '').replace(/\+.*$/, '')
}

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' })

/** Size column value: bytes for HTTP/tunnels, message count for WebSockets. */
function sizeOf(s: Summary): number {
  return s.kind === 'websocket' ? (s.frames ?? 0) : s.respSize
}

/** Errors without a status sort after every real status code. */
function statusOf(s: Summary): number {
  return s.status || (s.error ? 1000 : 999)
}

const comparators: Record<SortKey, (a: Summary, b: Summary) => number> = {
  id: (a, b) => a.id - b.id,
  time: (a, b) => a.startedAt - b.startedAt,
  method: (a, b) => collator.compare(a.method, b.method),
  status: (a, b) => statusOf(a) - statusOf(b),
  host: (a, b) => collator.compare(a.host, b.host),
  path: (a, b) => collator.compare(a.path, b.path),
  type: (a, b) => collator.compare(kindLabel(a), kindLabel(b)),
  size: (a, b) => (a.kind === 'websocket' ? 1 : 0) - (b.kind === 'websocket' ? 1 : 0) || sizeOf(a) - sizeOf(b),
  duration: (a, b) => a.durationUs - b.durationUs,
}

/** Returns a sorted copy (stable, ties broken by ID). With no sort, the input order is kept. */
export function sortItems(items: Summary[], sort: Sort | null): Summary[] {
  if (!sort) return items
  const cmp = comparators[sort.key]
  const sign = sort.dir === 'asc' ? 1 : -1
  return items.slice().sort((a, b) => sign * (cmp(a, b) || a.id - b.id))
}

/** Header click cycle: ascending → descending → capture order. */
export function nextSort(cur: Sort | null, key: SortKey): Sort | null {
  if (!cur || cur.key !== key) return { key, dir: 'asc' }
  if (cur.dir === 'asc') return { key, dir: 'desc' }
  return null
}

const keys: SortKey[] = ['id', 'time', 'method', 'status', 'host', 'path', 'type', 'size', 'duration']

export function loadSort(): Sort | null {
  try {
    const v = JSON.parse(localStorage.getItem('ps.sort') ?? 'null')
    if (v && keys.includes(v.key) && (v.dir === 'asc' || v.dir === 'desc')) return v
  } catch {
    /* storage unavailable or invalid */
  }
  return null
}

export function saveSort(s: Sort | null) {
  try {
    localStorage.setItem('ps.sort', JSON.stringify(s))
  } catch {
    /* ignore */
  }
}
