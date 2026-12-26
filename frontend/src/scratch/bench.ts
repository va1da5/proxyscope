import type { Scratch, ScratchFile } from '../api'
import type { OpenFile } from './files'

/** Stands for the script in tabs, since its file name changes with its language. No path starts with a slash. */
export const MAIN = '/'

export interface Group {
  tabs: string[]
  active: string
}

/** What is open of one script. */
export interface Bench {
  /** Stays the same when a new script gets its name. */
  id: number
  draft: Scratch
  /** What is on the server, as last seen; modified 0: not saved yet. */
  saved: Scratch
  /** Every file that has a tab. */
  files: Record<string, OpenFile>
  /** Side by side: one or two. The same file can be in both, and is edited as one. */
  groups: Group[]
  focus: number
  params: Record<string, string>
  runID: number
}

let lastID = 0
export const newBench = (s: Scratch): Bench => ({ id: ++lastID, draft: s, saved: s, files: {}, groups: [{ tabs: [MAIN], active: MAIN }], focus: 0, params: {}, runID: 0 })

export const scriptDirty = (b: Bench) => b.draft !== b.saved && JSON.stringify(b.draft) !== JSON.stringify(b.saved)
/** modified 0: it was deleted on disk and the user wants to keep it. */
export const fileDirty = (f: OpenFile) => f.text !== f.saved || f.modified === 0
export const benchDirty = (b: Bench) => scriptDirty(b) || Object.values(b.files).some(fileDirty)

// What was typed must survive whatever arrives from the server.

/** The script was read again: shown if it is newer and nothing was changed here. */
export const newerScript = (b: Bench, s: Scratch): Bench => (b.saved.modified < s.modified && !scriptDirty(b) ? { ...b, draft: s, saved: s } : b)

/** The same for a file. */
export function newerFile(b: Bench, now: OpenFile): Bench {
  const old = b.files[now.path]
  return old && !fileDirty(old) && old.modified < now.modified ? { ...b, files: { ...b.files, [now.path]: now } } : b
}

/** The script was deleted elsewhere. Unsaved work stays, and saving creates everything again. */
export function goneScript(b: Bench): Bench {
  const gone = { ...b, draft: { ...b.draft, modified: 0 }, saved: { ...b.saved, modified: 0 } }
  if (!benchDirty(b)) return { ...gone, files: {}, groups: [{ tabs: [MAIN], active: MAIN }], focus: 0 }
  return { ...gone, files: Object.fromEntries(Object.entries(b.files).map(([k, f]) => [k, { ...f, modified: 0 }])) }
}

/** The draft `sent` was saved. Typing may have gone on meanwhile. */
export const savedScript = (b: Bench, sent: Scratch, saved: Scratch): Bench => ({
  ...b,
  draft: b.draft === sent ? saved : { ...b.draft, name: saved.name, modified: saved.modified, ai: saved.ai },
  saved,
})

export function savedFile(b: Bench, sent: OpenFile, modified: number): Bench {
  const now = b.files[sent.path]
  return now ? { ...b, files: { ...b.files, [sent.path]: { ...now, saved: sent.text, modified } } } : b
}

const without = (g: Group, path: string): Group => {
  const i = g.tabs.indexOf(path)
  const tabs = g.tabs.filter((t) => t !== path)
  return { tabs, active: g.active === path ? (tabs[Math.min(i, tabs.length - 1)] ?? '') : g.active }
}

/** Drops empty groups and files without a tab. */
function tidy(b: Bench, groups: Group[], focused: Group): Bench {
  const full = groups.filter((g) => g.tabs.length)
  const kept = full.length ? full : [{ tabs: [], active: '' }]
  const files = Object.fromEntries(Object.entries(b.files).filter(([p]) => kept.some((g) => g.tabs.includes(p))))
  return { ...b, files, groups: kept, focus: Math.max(0, kept.indexOf(focused)) }
}

/**
 * Shows a tab in group `to`; one more than there are makes a second group. Given `from`, the tab moves:
 * before the tab `before`, else to the end.
 */
export function showTab(b: Bench, path: string, to = b.focus, from?: number, before?: string): Bench {
  const groups = [...b.groups]
  const at = Math.min(to, groups.length, 1)
  if (at === groups.length) groups.push({ tabs: [], active: '' })
  if (from !== undefined && from !== at) groups[from] = without(groups[from], path)
  let { tabs } = groups[at]
  if (before !== path && (from !== undefined || before || !tabs.includes(path))) {
    tabs = tabs.filter((t) => t !== path)
    const i = before ? tabs.indexOf(before) : -1
    tabs.splice(i < 0 ? tabs.length : i, 0, path)
  }
  groups[at] = { tabs, active: path }
  return tidy(b, groups, groups[at])
}

export function closeTab(b: Bench, path: string, group: number): Bench {
  const groups = b.groups.map((g, i) => (i === group ? without(g, path) : g))
  return tidy(b, groups, groups[b.focus])
}

const inside = (path: string, dir: string) => path === dir || path.startsWith(dir + '/')

/** After a file or folder was deleted. */
export function closePath(b: Bench, path: string): Bench {
  const groups = b.groups.map((g) => g.tabs.filter((t) => inside(t, path)).reduce(without, g))
  return tidy(b, groups, groups[b.focus])
}

/** After a file or folder was renamed or moved. */
export function movePath(b: Bench, from: string, to: string): Bench {
  const moved = (p: string) => (inside(p, from) ? to + p.slice(from.length) : p)
  return {
    ...b,
    files: Object.fromEntries(Object.entries(b.files).map(([p, f]) => [moved(p), { ...f, path: moved(p) }])),
    groups: b.groups.map((g) => ({ tabs: g.tabs.map(moved), active: moved(g.active) })),
  }
}

export interface Row {
  file: ScratchFile
  name: string
  level: number
}

const parent = (path: string) => path.slice(0, Math.max(0, path.lastIndexOf('/')))
export const baseName = (path: string) => path.slice(path.lastIndexOf('/') + 1)
export const folderOf = (f: ScratchFile | undefined) => (!f ? '' : f.dir ? f.path : parent(f.path))
export const join = (dir: string, name: string) => (dir ? `${dir}/${name}` : name)

/** The visible lines of the file tree: folders first, then by name. */
export function treeRows(files: ScratchFile[], expanded: ReadonlySet<string>): Row[] {
  const children = new Map<string, ScratchFile[]>()
  for (const f of files) children.set(parent(f.path), [...(children.get(parent(f.path)) ?? []), f])
  const rows: Row[] = []
  const add = (dir: string, level: number) => {
    const list = (children.get(dir) ?? []).sort((a, b) => Number(!!b.dir) - Number(!!a.dir) || a.path.localeCompare(b.path, undefined, { numeric: true }))
    for (const file of list) {
      rows.push({ file, name: baseName(file.path), level })
      if (file.dir && expanded.has(file.path)) add(file.path, level + 1)
    }
  }
  add('', 1)
  return rows
}
