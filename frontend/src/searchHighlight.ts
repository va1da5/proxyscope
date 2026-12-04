import { useCallback, useEffect, useRef, useState } from 'react'
import type { RefObject } from 'react'

const NAME = 'search-match'
const CURRENT = 'search-current'
// Each match is a Range; past this many the page gets sluggish and more marks don't help.
const MAX_MATCHES = 5000
// Text blocks searched separately, so a match never spans e.g. two header cells.
const BLOCKS = '.detail-url, td, pre'

/** Ranges of every match of re (needs the g flag) in the text of block, across element boundaries. */
function findIn(block: Element, re: RegExp, out: Range[]) {
  const nodes: Text[] = []
  const starts: number[] = []
  let text = ''
  const walk = document.createTreeWalker(block, NodeFilter.SHOW_TEXT)
  for (let n = walk.nextNode(); n; n = walk.nextNode()) {
    nodes.push(n as Text)
    starts.push(text.length)
    text += (n as Text).data
  }
  if (!text) return
  // Node holding text offset off; for an end offset prefer the node it closes.
  const at = (off: number, end: boolean): [Text, number] => {
    let lo = 0
    let hi = nodes.length - 1
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1
      if (starts[mid] < off || (!end && starts[mid] === off)) lo = mid
      else hi = mid - 1
    }
    return [nodes[lo], off - starts[lo]]
  }
  re.lastIndex = 0
  for (let m = re.exec(text); m && out.length < MAX_MATCHES; m = re.exec(text)) {
    if (!m[0]) {
      re.lastIndex++ // empty match (e.g. "a*"): nothing to mark, move on
      continue
    }
    const r = new Range()
    r.setStart(...at(m.index, false))
    r.setEnd(...at(m.index + m[0].length, true))
    out.push(r)
  }
}

/** Centres r in every scrollable ancestor (block and inline), so long lines and nested scrollers work. */
function scrollToRange(r: Range) {
  for (let el = r.startContainer.parentElement; el; el = el.parentElement) {
    const st = getComputedStyle(el)
    if (/auto|scroll/.test(st.overflowY) && el.scrollHeight > el.clientHeight) {
      el.scrollTop += r.getBoundingClientRect().top - el.getBoundingClientRect().top - el.clientHeight / 2
    }
    if (/auto|scroll/.test(st.overflowX) && el.scrollWidth > el.clientWidth) {
      el.scrollLeft += r.getBoundingClientRect().left - el.getBoundingClientRect().left - el.clientWidth / 2
    }
  }
}

export interface SearchMatches {
  count: number
  /** Index of the current match (0-based). */
  index: number
  /** Moves to the next (1) or previous (-1) match, wrapping around, and scrolls to it. */
  go: (delta: number) => void
}

/**
 * Marks matches of re inside root with the CSS Custom Highlight API (no DOM changes, so syntax
 * colouring stays), plus the current one more strongly. Re-runs as root's content changes,
 * ignoring changes inside [data-search-ignore]; scrolls to the first match once per key.
 */
export function useSearchHighlight(root: RefObject<HTMLElement | null>, re: RegExp | null, key: string): SearchMatches {
  const [count, setCount] = useState(0)
  const [index, setIndex] = useState(0)
  const ranges = useRef<Range[]>([])
  const indexRef = useRef(0)

  const select = useCallback((i: number, scroll: boolean) => {
    const r = ranges.current[i]
    indexRef.current = i
    setIndex(i)
    if (!r || !CSS.highlights) return
    const cur = new Highlight(r)
    cur.priority = 1
    CSS.highlights.set(CURRENT, cur)
    if (scroll) scrollToRange(r)
  }, [])

  useEffect(() => {
    const el = root.current
    if (!el || !re || typeof Highlight === 'undefined' || !CSS.highlights) return
    let scrolled = false
    let frame = 0
    const apply = () => {
      frame = 0
      const found: Range[] = []
      for (const b of el.querySelectorAll(BLOCKS)) {
        if (found.length >= MAX_MATCHES) break
        if (!b.closest('[data-search-ignore]')) findIn(b, re, found)
      }
      const changed = found.length !== ranges.current.length
      ranges.current = found
      setCount(found.length)
      CSS.highlights.set(NAME, new Highlight(...found))
      if (!found.length) {
        CSS.highlights.delete(CURRENT)
        return
      }
      const first = !scrolled
      scrolled = true
      select(changed ? 0 : Math.min(indexRef.current, found.length - 1), first)
    }
    frame = requestAnimationFrame(apply)
    const mo = new MutationObserver((muts) => {
      if (muts.every((m) => (m.target instanceof Element ? m.target : m.target.parentElement)?.closest('[data-search-ignore]'))) return
      if (!frame) frame = requestAnimationFrame(apply)
    })
    mo.observe(el, { childList: true, subtree: true, characterData: true })
    return () => {
      mo.disconnect()
      cancelAnimationFrame(frame)
      ranges.current = []
      CSS.highlights.delete(NAME)
      CSS.highlights.delete(CURRENT)
    }
  }, [root, re, key, select])

  const n = re ? count : 0
  const go = useCallback(
    (delta: number) => {
      const len = ranges.current.length
      if (len) select((indexRef.current + delta + len) % len, true)
    },
    [select],
  )
  return { count: n, index: n ? Math.min(index, n - 1) : 0, go }
}
