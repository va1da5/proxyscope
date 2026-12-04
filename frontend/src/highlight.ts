/** Highlight palette. Must match store.HighlightColors on the backend. */
export const HIGHLIGHTS = [
  { id: 'red', label: 'Red', key: '1' },
  { id: 'orange', label: 'Orange', key: '2' },
  { id: 'yellow', label: 'Yellow', key: '3' },
  { id: 'green', label: 'Green', key: '4' },
  { id: 'blue', label: 'Blue', key: '5' },
  { id: 'purple', label: 'Purple', key: '6' },
] as const

export type HighlightColor = (typeof HIGHLIGHTS)[number]['id']

/** Key that clears the highlight of the selected entries. */
export const CLEAR_KEY = '0'

export function highlightForKey(key: string): HighlightColor | '' | undefined {
  if (key === CLEAR_KEY) return ''
  return HIGHLIGHTS.find((h) => h.key === key)?.id
}

export function highlightLabel(id: string): string {
  return HIGHLIGHTS.find((h) => h.id === id)?.label ?? id
}

/** The highlight filter value: '' (all), 'any', or comma-separated colors. */
export function parseHighlightFilter(v: string): { any: boolean; colors: string[] } {
  if (v === 'any') return { any: true, colors: [] }
  return { any: false, colors: v ? v.split(',') : [] }
}

export function matchesHighlight(color: string | undefined, filter: string): boolean {
  if (!filter) return true
  if (!color) return false
  if (filter === 'any') return true
  return filter.split(',').includes(color)
}

/** What a mark change does, sent to PUT /api/sessions/{sid}/marks. */
export interface MarkPatch {
  color?: HighlightColor | ''
  note?: string
}
