import { useRef, useState } from 'react'
import { SplitHandle } from '../components/SplitHandle'
import { tabKeys } from '../components/tabKeys'
import Editor from '../repeater/Editor'
import { MAIN, baseName, fileDirty, folderOf, scriptDirty } from './bench'
import type { Bench } from './bench'
import { DRAG, dragged } from './files'
import { languageOf } from './languages'

interface Props {
  bench: Bench
  /** File name of the script. */
  main: string
  /** Modified times on disk by path; null while unknown or incomplete. */
  onDisk: Map<string, number> | null
  split: number
  onSplit: (share: number) => void
  onEdit: (path: string, text: string) => void
  onRun: () => void
  onFocus: (group: number) => void
  /** Shows a tab in a group; from: moves it out of that one. */
  onShow: (path: string, to: number, from?: number, before?: string) => void
  onClose: (path: string, group: number) => void
  onReload: (path: string) => void
  /** Deleted on disk: let it be saved again. */
  onKeep: (path: string) => void
}

/** One or two groups of tabs side by side. */
export function Editors({ bench, main, onDisk, split, onSplit, onEdit, onRun, onFocus, onShow, onClose, onReload, onKeep }: Props) {
  const box = useRef<HTMLDivElement>(null)
  const [over, setOver] = useState('')
  const two = bench.groups.length > 1
  const pathOf = (tab: string) => (tab === MAIN ? main : tab)
  const dirty = (tab: string) => (tab === MAIN ? scriptDirty(bench) : fileDirty(bench.files[tab]))
  const names = bench.groups.flatMap((g) => g.tabs).filter((t, i, all) => all.indexOf(t) === i).map((t) => baseName(pathOf(t)))

  /** target: names the place, to highlight it. */
  const dropOn = (target: string, to: number, before?: string) => {
    const onDragOver = (e: React.DragEvent) => {
      if (!e.dataTransfer.types.includes(DRAG)) return
      e.preventDefault()
      e.stopPropagation()
      setOver(target)
    }
    const onDragLeave = (e: React.DragEvent) => !e.currentTarget.contains(e.relatedTarget as Node | null) && setOver('')
    const onDrop = (e: React.DragEvent) => {
      const it = dragged(e)
      if (!it) return
      e.preventDefault()
      e.stopPropagation()
      setOver('')
      if (it.dir) return
      // On the right half of a single group: beside it.
      const r = e.currentTarget.getBoundingClientRect()
      const beside = !two && target.startsWith('body') && e.clientX > r.left + r.width / 2
      onShow(it.path === main ? MAIN : it.path, beside ? 1 : to, it.group, before)
    }
    // Before the editor gets it, which would insert the text.
    return target.startsWith('body') ? { onDragOverCapture: onDragOver, onDropCapture: onDrop, onDragLeave } : { onDragOver, onDrop, onDragLeave }
  }

  return (
    <div className="scratch-groups" ref={box}>
      {bench.groups.map((g, i) => {
        const file = bench.files[g.active]
        const disk = onDisk?.get(g.active)
        return [
          i > 0 && <SplitHandle key="handle" orientation="vertical" label="Resize the editors" container={box} value={split} range={{ min: 0.15, max: 0.85 }} initial={0.5} onChange={onSplit} />,
          <section
            key={i}
            className={`scratch-group${two && bench.focus === i ? ' focused' : ''}`}
            style={two && i === 0 ? { flex: `0 0 ${split * 100}%` } : undefined}
            aria-label={two ? `Editor group ${i + 1}` : 'Editor'}
            onFocusCapture={() => bench.focus !== i && onFocus(i)}
          >
            <div className="scratch-tabbar">
              <div className={`scratch-tabs${over === `strip${i}` ? ' over' : ''}`} role="tablist" aria-label="Open files" onKeyDown={tabKeys} {...dropOn(`strip${i}`, i)}>
                {g.tabs.map((tab) => {
                  const path = pathOf(tab)
                  const name = baseName(path)
                  const on = tab === g.active
                  return (
                    <div
                      key={tab}
                      className={`scratch-tab${on ? ' on' : ''}${over === `tab${i}${tab}` ? ' over' : ''}`}
                      title={path}
                      draggable
                      onDragStart={(e) => {
                        e.dataTransfer.setData(DRAG, JSON.stringify({ path, group: i }))
                        e.dataTransfer.effectAllowed = 'move'
                      }}
                      onAuxClick={(e) => e.button === 1 && onClose(tab, i)}
                      {...dropOn(`tab${i}${tab}`, i, tab)}
                    >
                      <button role="tab" aria-selected={on} tabIndex={on ? 0 : -1} onClick={() => onShow(tab, i)}>
                        {name}
                        {names.filter((n) => n === name).length > 1 && <span className="muted"> {folderOf({ path, size: 0, modified: 0 }) || '.'}</span>}
                        {dirty(tab) && <span title="Not saved"> ●</span>}
                      </button>
                      <button className="scratch-tab-close" aria-label={`Close ${path}`} title="Close" onClick={() => onClose(tab, i)}>
                        ✕
                      </button>
                    </div>
                  )
                })}
              </div>
              {g.active && (
                <button className="btn icon" aria-label={two ? 'Show in the other group' : 'Split editor'} title={two ? 'Show in the other group' : 'Split: show this file side by side'} onClick={() => onShow(g.active, two ? 1 - i : 1)}>
                  ◫
                </button>
              )}
            </div>
            {file && onDisk && disk === undefined && file.modified > 0 && (
              <div className="notice warn banner">
                {file.path} was deleted.{' '}
                <button className="link-btn" onClick={() => onKeep(file.path)}>
                  Keep it, to save it again
                </button>
              </div>
            )}
            {file && disk !== undefined && file.modified > 0 && disk > file.modified && fileDirty(file) && (
              <div className="notice warn banner">
                {file.path} was changed on disk.{' '}
                <button className="link-btn" onClick={() => onReload(file.path)}>
                  Load that version and lose your changes
                </button>
              </div>
            )}
            <div className={`scratch-editor${over === `body${i}` ? ' over' : ''}`} {...dropOn(`body${i}`, i)}>
              {g.tabs.map((tab) => {
                const text = tab === MAIN ? bench.draft.code : bench.files[tab].text
                return (
                  // All stay, so that each keeps its undo history, cursor and scroll position.
                  <div key={tab} className={`scratch-doc${tab === g.active ? '' : ' away'}`}>
                    <Editor language="text" syntax={languageOf(tab === MAIN ? '' : tab, text)} label={pathOf(tab)} value={text} onChange={(t) => onEdit(tab, t)} onRun={onRun} />
                  </div>
                )
              })}
              {!g.active && <p className="muted pad">Open a file from the list, or drop it here.</p>}
            </div>
          </section>,
        ]
      })}
    </div>
  )
}
