import { useRef, useState } from 'react'
import { api } from '../api'
import type { ScratchFile } from '../api'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { ContextMenu } from '../components/ContextMenu'
import type { MenuEntry } from '../components/ContextMenu'
import { formatBytes } from '../format'
import { baseName, folderOf, join, treeRows } from './bench'
import { DRAG, dragged } from './files'

const LISTED = 500 // the server lists no more

// Which folders are open, by script; kept while another script or tab of the app is shown.
const opened = new Map<string, ReadonlySet<string>>()

interface Props {
  /** '' while the script isn't saved: it has no workspace yet. */
  script: string
  workspace: string
  files: ScratchFile[]
  off: boolean
  /** Path of the file in the editor. */
  current?: string
  dirty: ReadonlySet<string>
  onOpen: (path: string, side?: boolean) => void
  onMoved: (from: string, to: string) => void
  onDeleted: (path: string) => void
  onChanged: () => void
}

/** What is being named: a new file or folder in a folder, or an existing one. */
interface Naming {
  kind: 'file' | 'folder' | 'rename'
  /** The folder, or the path to rename. */
  at: string
}

/** The workspace as a tree: open, create, rename, move, upload, download and delete. */
export function Explorer({ script, workspace, files, off, current, dirty, onOpen, onMoved, onDeleted, onChanged }: Props) {
  const [expanded, setExpanded] = useState(() => opened.get(script) ?? new Set<string>())
  const [cursor, setCursor] = useState('')
  const [naming, setNaming] = useState<Naming | null>(null)
  const [menu, setMenu] = useState<{ x: number; y: number; items: MenuEntry[] } | null>(null)
  const [removing, setRemoving] = useState<ScratchFile | null>(null)
  // Uploads whose names are taken.
  const [replacing, setReplacing] = useState<{ file: File; old: ScratchFile }[]>([])
  const [over, setOver] = useState<string | null>(null)
  const [error, setError] = useState('')
  const picker = useRef<HTMLInputElement>(null)
  const uploadTo = useRef('')
  const list = useRef<HTMLDivElement>(null)

  const readOnly = off || !script
  const rows = treeRows(files, expanded)
  const at = rows.findIndex((r) => r.file.path === cursor)
  const selected = rows[at]?.file

  const expand = (path: string, open: boolean) => {
    const next = new Set(expanded)
    if (open) next.add(path)
    else next.delete(path)
    setExpanded(next)
    opened.set(script, next)
  }
  const act = async (what: () => Promise<unknown>) => {
    try {
      await what()
      setError('')
      return true
    } catch (e) {
      setError((e as Error).message)
      return false
    } finally {
      onChanged()
    }
  }
  const start = (kind: 'file' | 'folder', dir: string) => {
    if (dir) expand(dir, true)
    setNaming({ kind, at: dir })
  }
  const move = (from: string, to: string) => (from === to ? Promise.resolve(true) : act(() => api.moveScratchFile(script, from, to).then(() => onMoved(from, to))))
  const finish = async (n: Naming, name: string) => {
    setNaming(null)
    if (!name) return
    if (n.kind === 'rename') {
      const to = join(folderOf({ path: n.at, size: 0, modified: 0 }), name)
      if (await move(n.at, to)) setCursor(to)
      return
    }
    const path = join(n.at, name)
    if (await act(() => (n.kind === 'file' ? api.saveScratchFile(script, path, '', 0) : api.makeScratchFolder(script, path)))) {
      setCursor(path)
      if (n.kind === 'file') onOpen(path)
    }
  }
  const upload = async (dir: string, chosen: File[]) => {
    if (dir) expand(dir, true)
    const taken: typeof replacing = []
    await act(async () => {
      for (const file of chosen) {
        const old = files.find((f) => f.path === join(dir, file.name))
        if (old) taken.push({ file, old })
        else await api.saveScratchFile(script, join(dir, file.name), file, 0)
      }
    })
    setReplacing(taken)
  }
  const pick = (dir: string) => {
    uploadTo.current = dir
    picker.current?.click()
  }
  const download = (path: string) => {
    const a = document.createElement('a')
    a.href = api.scratchFileURL(script, path)
    a.download = baseName(path)
    a.click()
  }

  const menuItems = (file?: ScratchFile): MenuEntry[] => {
    const dir = folderOf(file)
    const add: MenuEntry[] = [
      { label: 'New file…', disabled: readOnly, onSelect: () => start('file', dir) },
      { label: 'New folder…', disabled: readOnly, onSelect: () => start('folder', dir) },
      { label: 'Upload…', disabled: readOnly, onSelect: () => pick(dir) },
    ]
    if (!file) return add
    const open: MenuEntry[] = [
      { label: 'Open', hint: 'Enter', onSelect: () => onOpen(file.path) },
      { label: 'Open to the side', onSelect: () => onOpen(file.path, true) },
      { label: 'Download', disabled: !script, onSelect: () => download(file.path), separatorBefore: true },
    ]
    return [
      ...(file.dir ? add : open),
      { label: 'Copy path', separatorBefore: file.dir, onSelect: () => void navigator.clipboard.writeText(file.path).catch((e: Error) => setError(e.message)) },
      ...(file.main
        ? []
        : [
            { label: 'Rename…', hint: 'F2', disabled: readOnly, separatorBefore: true, onSelect: () => setNaming({ kind: 'rename', at: file.path }) },
            { label: 'Delete…', hint: 'Del', danger: true, disabled: readOnly, onSelect: () => setRemoving(file) },
          ]),
    ]
  }

  const focusRow = (i: number) => list.current?.querySelectorAll<HTMLElement>('[role="treeitem"]')[Math.max(0, Math.min(i, rows.length - 1))]?.focus()
  const onKeyDown = (e: React.KeyboardEvent, i: number) => {
    const { file, level } = rows[i]
    const open = !!file.dir && expanded.has(file.path)
    const keys: Record<string, () => void> = {
      ArrowDown: () => focusRow(i + 1),
      ArrowUp: () => focusRow(i - 1),
      Home: () => focusRow(0),
      End: () => focusRow(rows.length - 1),
      ArrowRight: () => (open ? focusRow(i + 1) : file.dir && expand(file.path, true)),
      ArrowLeft: () => (open ? expand(file.path, false) : level > 1 && focusRow(rows.findLastIndex((r, n) => n < i && r.level < level))),
      Enter: () => (file.dir ? expand(file.path, !open) : onOpen(file.path)),
      ' ': () => (file.dir ? expand(file.path, !open) : onOpen(file.path)),
      F2: () => !file.main && !readOnly && setNaming({ kind: 'rename', at: file.path }),
      Delete: () => !file.main && !readOnly && setRemoving(file),
    }
    if (e.ctrlKey || e.metaKey || e.altKey || !keys[e.key]) return
    e.preventDefault()
    keys[e.key]()
  }

  // Files of the tree move, files from outside are uploaded. A tab (it has a group) does nothing here.
  const dropInto = (dir: string) => ({
    onDragOver: (e: React.DragEvent) => {
      if (readOnly || !(e.dataTransfer.types.includes(DRAG) || e.dataTransfer.types.includes('Files'))) return
      e.preventDefault()
      e.stopPropagation()
      setOver(dir)
    },
    onDrop: (e: React.DragEvent) => {
      if (readOnly) return
      e.preventDefault()
      e.stopPropagation()
      setOver(null)
      const it = dragged(e)
      const file = files.find((f) => f.path === it?.path)
      if (file && !file.main && it?.group === undefined) void move(file.path, join(dir, baseName(file.path)))
      else if (!it && e.dataTransfer.files.length) void upload(dir, [...e.dataTransfer.files])
    },
  })

  const nameRow = (n: Naming, level: number) => <NameInput key="naming" naming={n} level={level} onDone={(name) => void finish(n, name)} />
  const newIn = naming && naming.kind !== 'rename' ? naming : null

  return (
    <aside className="scratch-explorer" aria-label="Workspace files">
      <div className="scratch-explorer-head">
        <span className="an-side-title" title={workspace}>
          Files
        </span>
        <span className="spacer" />
        <button className="btn icon" disabled={readOnly} aria-label="New file" title="New file" onClick={() => start('file', folderOf(selected))}>
          +
        </button>
        <button className="btn icon" disabled={readOnly} aria-label="Upload files" title="Upload files, or drop them on the list" onClick={() => pick(folderOf(selected))}>
          ↑
        </button>
        <button className="btn icon" disabled={!script} aria-label="Refresh" title="Look for changes made by other programs" onClick={onChanged}>
          ⟳
        </button>
        <button
          className="btn icon"
          aria-label="More file actions"
          title="More"
          onClick={(e) => {
            const r = e.currentTarget.getBoundingClientRect()
            setMenu({ x: r.left, y: r.bottom + 2, items: menuItems() })
          }}
        >
          ⋯
        </button>
      </div>
      {error && <div className="notice err" role="alert">{error}</div>}
      <div
        ref={list}
        className={`scratch-tree${over === '' ? ' over' : ''}`}
        role="tree"
        aria-label="Files"
        onContextMenu={(e) => {
          e.preventDefault()
          setMenu({ x: e.clientX, y: e.clientY, items: menuItems() })
        }}
        onDragLeave={(e) => !e.currentTarget.contains(e.relatedTarget as Node | null) && setOver(null)}
        {...dropInto('')}
      >
        {newIn?.at === '' && nameRow(newIn, 1)}
        {rows.map(({ file, name, level }, i) => {
          if (naming?.kind === 'rename' && naming.at === file.path) return nameRow(naming, level)
          const open = expanded.has(file.path)
          const row = (
            <div
              key={file.path}
              role="treeitem"
              aria-level={level}
              aria-expanded={file.dir ? open : undefined}
              aria-selected={file.path === current}
              tabIndex={i === Math.max(at, 0) ? 0 : -1}
              className={`scratch-row${file.path === current ? ' on' : ''}${over && over === file.path ? ' over' : ''}`}
              style={{ paddingLeft: level * 12 - 4 }}
              title={file.dir ? file.path : `${file.path} · ${formatBytes(file.size)} · changed ${new Date(file.modified).toLocaleString()}`}
              draggable
              onDragStart={(e) => {
                e.dataTransfer.setData(DRAG, JSON.stringify({ path: file.path, dir: file.dir }))
                e.dataTransfer.effectAllowed = 'move'
              }}
              onFocus={() => setCursor(file.path)}
              onKeyDown={(e) => onKeyDown(e, i)}
              onClick={() => (file.dir ? expand(file.path, !open) : onOpen(file.path))}
              onContextMenu={(e) => {
                e.preventDefault()
                e.stopPropagation()
                e.currentTarget.focus()
                setMenu({ x: e.clientX, y: e.clientY, items: menuItems(file) })
              }}
              {...dropInto(folderOf(file))}
            >
              <span className="scratch-caret" aria-hidden="true">
                {file.dir ? (open ? '▾' : '▸') : ''}
              </span>
              <span className="scratch-row-name">{name}</span>
              {dirty.has(file.path) && <span title="Not saved">●</span>}
              {file.main && <span className="pill" title="What runs. Its name follows the language in the first line.">script</span>}
            </div>
          )
          return newIn && newIn.at === file.path ? [row, nameRow(newIn, level + 1)] : row
        })}
      </div>
      {!script && <p className="muted small pad">Save the script to add files to its workspace.</p>}
      {files.length >= LISTED && <p className="muted small pad">Only {LISTED} files and folders are listed.</p>}
      <input
        ref={picker}
        type="file"
        multiple
        hidden
        aria-label="Files to upload"
        onChange={(e) => {
          const chosen = [...(e.target.files ?? [])]
          e.target.value = '' // so that the same file can be chosen again
          void upload(uploadTo.current, chosen)
        }}
      />
      {menu && <ContextMenu x={menu.x} y={menu.y} items={menu.items} onClose={() => setMenu(null)} />}
      {removing && (
        <ConfirmDialog
          title={removing.dir ? 'Delete this folder?' : 'Delete this file?'}
          confirmLabel="Delete"
          danger
          onCancel={() => setRemoving(null)}
          onConfirm={() => {
            setRemoving(null)
            void act(() => api.deleteScratchFile(script, removing.path, removing.dir).then(() => onDeleted(removing.path)))
          }}
        >
          <p>
            <strong className="mono wrap-any">{removing.path}</strong> {removing.dir ? 'and everything in it are' : 'is'} deleted. This cannot be undone.
          </p>
        </ConfirmDialog>
      )}
      {replacing.length > 0 && (
        <ConfirmDialog
          title={replacing.length > 1 ? `Replace ${replacing.length} files?` : 'Replace this file?'}
          confirmLabel="Replace"
          danger
          onCancel={() => setReplacing([])}
          onConfirm={() => {
            setReplacing([])
            void act(async () => {
              for (const { file, old } of replacing) await api.saveScratchFile(script, old.path, file, old.modified)
            })
          }}
        >
          <p>
            <strong className="mono wrap-any">{replacing.map((r) => r.old.path).join(', ')}</strong> {replacing.length > 1 ? 'are' : 'is'} overwritten with what you upload. This cannot be undone.
          </p>
        </ConfirmDialog>
      )}
    </aside>
  )
}

function NameInput({ naming, level, onDone }: { naming: Naming; level: number; onDone: (name: string) => void }) {
  const old = naming.kind === 'rename' ? baseName(naming.at) : ''
  const done = useRef(false) // leaving the field accepts it, but Enter and Escape make it leave too
  const end = (name: string) => {
    if (done.current) return
    done.current = true
    onDone(name.trim())
  }
  return (
    <div className="scratch-row" style={{ paddingLeft: level * 12 - 4 }}>
      <span className="scratch-caret" />
      <input
        autoFocus
        placeholder={naming.kind === 'folder' ? 'Folder name' : 'File name'}
        aria-label={naming.kind === 'rename' ? `New name of ${naming.at}` : naming.kind === 'file' ? 'Name of the new file' : 'Name of the new folder'}
        defaultValue={old}
        onFocus={(e) => e.target.setSelectionRange(0, old.lastIndexOf('.') > 0 ? old.lastIndexOf('.') : old.length)}
        onBlur={(e) => end(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === 'Enter') end(e.currentTarget.value)
          else if (e.key === 'Escape') {
            e.preventDefault()
            end('')
          }
        }}
      />
    </div>
  )
}
