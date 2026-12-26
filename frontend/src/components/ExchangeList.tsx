import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import type { Summary } from '../api'
import { formatBytes, formatDuration, formatTime, statusClass } from '../format'
import { kindLabel } from '../sort'
import type { Sort, SortKey } from '../sort'
import { highlightForKey, highlightLabel } from '../highlight'
import type { HighlightColor } from '../highlight'

const ROW_HEIGHT = 26
const OVERSCAN = 12

/** How a click or key press changes the selection. */
export interface SelectMods {
  /** Shift: select the range from the anchor row. */
  range: boolean
  /** Ctrl/Cmd: add to or remove from the selection. */
  toggle: boolean
}

interface Props {
  items: Summary[]
  /** The focused row, shown in the detail pane. */
  selectedId: number | null
  /** All selected rows (includes selectedId). */
  selectedIds: ReadonlySet<number>
  onSelect: (id: number, mods: SelectMods) => void
  onSelectAll: () => void
  /** Number key on the list: set (or with '' clear) the selection's highlight. */
  onHighlightKey: (color: HighlightColor | '') => void
  autoScroll: boolean
  onUserScrollUp: () => void
  sort: Sort | null
  onSort: (key: SortKey) => void
  onRowContextMenu?: (s: Summary, x: number, y: number) => void
  /** Shown when there are no items. */
  empty: React.ReactNode
}

const columns: { key: SortKey; label: string; cls: string }[] = [
  { key: 'id', label: '#', cls: 'c-id' },
  { key: 'time', label: 'Time', cls: 'c-time' },
  { key: 'method', label: 'Method', cls: 'c-method' },
  { key: 'status', label: 'Status', cls: 'c-status' },
  { key: 'host', label: 'Host', cls: 'c-host' },
  { key: 'path', label: 'Path', cls: 'c-path' },
  { key: 'type', label: 'Type', cls: 'c-type' },
  { key: 'size', label: 'Size', cls: 'c-size' },
  { key: 'duration', label: 'Duration', cls: 'c-dur' },
]

export function ExchangeList({
  items,
  selectedId,
  selectedIds,
  onSelect,
  onSelectAll,
  onHighlightKey,
  autoScroll,
  onUserScrollUp,
  sort,
  onSort,
  onRowContextMenu,
  empty,
}: Props) {
  const ref = useRef<HTMLDivElement>(null)
  const [scrollTop, setScrollTop] = useState(0)
  const [height, setHeight] = useState(600)
  const lastScrollTop = useRef(0)

  useLayoutEffect(() => {
    const el = ref.current
    if (!el) return
    const ro = new ResizeObserver(() => setHeight(el.clientHeight))
    ro.observe(el)
    setHeight(el.clientHeight)
    return () => ro.disconnect()
  }, [])

  // Keep pinned to the bottom while auto-scroll is on.
  useLayoutEffect(() => {
    const el = ref.current
    if (el && autoScroll) {
      el.scrollTop = el.scrollHeight
      lastScrollTop.current = el.scrollTop
    }
  }, [items.length, autoScroll])

  const onScroll = useCallback(() => {
    const el = ref.current
    if (!el) return
    setScrollTop(el.scrollTop)
    if (el.scrollTop < lastScrollTop.current - 4 && el.scrollTop + el.clientHeight < el.scrollHeight - ROW_HEIGHT) {
      onUserScrollUp()
    }
    lastScrollTop.current = el.scrollTop
  }, [onUserScrollUp])

  // Keep the selected row visible during keyboard navigation.
  useEffect(() => {
    const el = ref.current
    if (!el || selectedId === null) return
    const idx = items.findIndex((s) => s.id === selectedId)
    if (idx < 0) return
    const top = idx * ROW_HEIGHT
    if (top < el.scrollTop) el.scrollTop = top
    else if (top + ROW_HEIGHT > el.scrollTop + el.clientHeight) el.scrollTop = top + ROW_HEIGHT - el.clientHeight
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedId])

  const onKeyDown = (e: React.KeyboardEvent) => {
    const mod = e.ctrlKey || e.metaKey
    if (mod && e.key.toLowerCase() === 'a') {
      e.preventDefault()
      onSelectAll()
      return
    }
    if (!mod && !e.altKey) {
      const color = highlightForKey(e.key)
      if (color !== undefined) {
        e.preventDefault()
        onHighlightKey(color)
        return
      }
    }
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp' && e.key !== 'Home' && e.key !== 'End') return
    e.preventDefault()
    if (!items.length) return
    let idx = items.findIndex((s) => s.id === selectedId)
    if (e.key === 'ArrowDown') idx = Math.min(items.length - 1, idx + 1)
    else if (e.key === 'ArrowUp') idx = Math.max(0, idx < 0 ? 0 : idx - 1)
    else if (e.key === 'Home') idx = 0
    else idx = items.length - 1
    onSelect(items[idx].id, { range: e.shiftKey, toggle: false })
    if (e.key === 'ArrowUp' || e.key === 'Home') onUserScrollUp()
  }

  const first = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN)
  const last = Math.min(items.length, Math.ceil((scrollTop + height) / ROW_HEIGHT) + OVERSCAN)
  const rows = []
  for (let i = first; i < last; i++) {
    const s = items[i]
    const sel = selectedIds.has(s.id)
    const focused = s.id === selectedId && selectedIds.size > 1
    rows.push(
      <div
        key={s.id}
        className={`row${sel ? ' selected' : ''}${focused ? ' focused' : ''}${s.error ? ' has-error' : ''}${s.highlight ? ` hl hl-${s.highlight}` : ''}`}
        style={{ top: i * ROW_HEIGHT }}
        onMouseDown={(e) => {
          if (e.button !== 0) return
          // Keep the browser from extending a text selection on shift-click.
          if (e.shiftKey) e.preventDefault()
          onSelect(s.id, { range: e.shiftKey, toggle: e.ctrlKey || e.metaKey })
        }}
        onContextMenu={(e) => {
          if (!onRowContextMenu) return
          e.preventDefault()
          // Right-clicking inside the selection keeps it; elsewhere it selects just that row.
          if (!selectedIds.has(s.id)) onSelect(s.id, { range: false, toggle: false })
          onRowContextMenu(s, e.clientX, e.clientY)
        }}
        title={
          s.highlight
            ? `${highlightLabel(s.highlight)} highlight${s.note ? `: ${s.note}` : ''}`
            : s.note
              ? `Note: ${s.note}`
              : undefined
        }
        role="row"
        aria-selected={sel}
      >
        <span className="c-id">{s.id}</span>
        <span className="c-time">{formatTime(s.startedAt)}</span>
        <span className={`c-method m-${s.method.toLowerCase()}`}>{s.method}</span>
        <span className={`c-status ${statusClass(s.status, s.error)}`} title={s.error || undefined}>
          {s.status || (s.error ? 'ERR' : '…')}
        </span>
        <span className="c-host" title={s.host}>
          {s.intercepted && <span className="lock" title="TLS intercepted">🔒</span>}
          {s.host}
        </span>
        <span className="c-path" title={s.url}>
          {s.note && <span className="note-chip">✎ {s.note}</span>}
          {s.path}
          {s.tags?.map((t) => (
            <span key={t} className="tag">
              {t}
            </span>
          ))}
        </span>
        <span className="c-type">{kindLabel(s)}</span>
        <span className="c-size">{s.kind === 'websocket' ? `${s.frames ?? 0} msg` : formatBytes(s.respSize)}</span>
        <span className="c-dur">{formatDuration(s.durationUs)}</span>
      </div>,
    )
  }

  return (
    <div className="list">
      <div className="row head" role="row">
        {columns.map((c) => {
          const active = sort?.key === c.key
          const dir = active ? sort.dir : undefined
          return (
            <span
              key={c.key}
              className={c.cls}
              role="columnheader"
              aria-sort={dir === 'asc' ? 'ascending' : dir === 'desc' ? 'descending' : 'none'}
            >
              <button
                type="button"
                className={`sort-btn${active ? ' active' : ''}`}
                onClick={() => onSort(c.key)}
                title={
                  !active
                    ? `Sort by ${c.label === '#' ? 'ID' : c.label.toLowerCase()}`
                    : dir === 'asc'
                      ? 'Sorted ascending: click for descending'
                      : 'Sorted descending: click to restore capture order'
                }
              >
                {c.label}
                <span className="sort-ind" aria-hidden="true">
                  {dir === 'asc' ? '▲' : dir === 'desc' ? '▼' : ''}
                </span>
              </button>
            </span>
          )
        })}
      </div>
      <div className="list-body" ref={ref} onScroll={onScroll} tabIndex={0} onKeyDown={onKeyDown} role="grid" aria-label="Captured exchanges" aria-multiselectable="true">
        {items.length === 0 ? (
          <div className="empty">{empty}</div>
        ) : (
          <div style={{ height: items.length * ROW_HEIGHT, position: 'relative' }}>{rows}</div>
        )}
      </div>
    </div>
  )
}
