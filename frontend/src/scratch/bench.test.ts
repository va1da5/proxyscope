/// <reference types="node" />
import { test } from 'node:test'
import assert from 'node:assert/strict'
import type { Bench } from './bench.ts'
import { MAIN, benchDirty, closePath, closeTab, goneScript, movePath, newBench, newerFile, newerScript, savedFile, savedScript, scriptDirty, showTab, treeRows } from './bench.ts'

const file = (path: string) => ({ path, text: 'x', saved: 'x', modified: 1, crlf: false })
const open = (b: Bench, path: string, ...at: [number?, number?, string?]) => showTab({ ...b, files: { ...b.files, [path]: file(path) } }, path, ...at)
const look = (b: Bench) => `${b.groups.map((g) => g.tabs.map((t) => (t === g.active ? `[${t}]` : t)).join(' ')).join(' | ')} @${b.focus}`

test('tabs open, split, move and close', () => {
  let b = newBench({ name: 's', code: '', modified: 1 })
  b = open(open(b, 'a'), 'b')
  assert.equal(look(b), '/ a [b] @0')
  assert.equal(look(showTab(b, 'a')), '/ [a] b @0') // already there: stays in its place
  const split = showTab(b, 'b', 1)
  assert.equal(look(split), '/ a [b] | [b] @1')
  assert.equal(look(showTab(split, 'a', 2)), '/ a [b] | b [a] @1') // never a third group
  assert.equal(look(showTab(split, 'a', 1, 0, 'b')), '/ [b] | [a] b @1')
  assert.equal(look(showTab(b, 'b', 0, 0, MAIN)), '[b] / a @0')
  assert.equal(look(showTab(b, 'a', 0, 0, 'a')), '/ [a] b @0') // dropped on itself
  assert.equal(look(showTab(showTab(b, MAIN), MAIN, 0, 0)), 'a b [/] @0')
  // The file stays while the other group shows it.
  b = closeTab(split, 'b', 0)
  assert.equal(look(b), '/ [a] | [b] @1')
  assert.deepEqual(Object.keys(b.files), ['a', 'b'])
  b = closeTab(b, 'b', 1)
  assert.equal(look(b), '/ [a] @0')
  assert.deepEqual(Object.keys(b.files), ['a'])
  b = closeTab(closeTab(b, 'a', 0), MAIN, 0)
  assert.equal(look(b), ' @0')
  assert.equal(look(showTab(b, MAIN)), '[/] @0')
})

test('unsaved changes survive what comes from the server', () => {
  const v1 = { name: 's', code: 'one', modified: 1 }
  const v2 = { name: 's', code: 'theirs', modified: 2 }
  const clean = open(newBench(v1), 'a')
  assert.equal(newerScript(clean, v2).draft.code, 'theirs')
  assert.equal(newerScript(newerScript(clean, v2), v1).draft.code, 'theirs') // an older answer that came late
  assert.equal(newerFile(clean, { ...file('a'), text: 'y', saved: 'y', modified: 2 }).files.a.text, 'y')

  const sent = { ...v1, code: 'mine' }
  const dirty: Bench = { ...clean, draft: sent, files: { a: { ...file('a'), text: 'mine' } } }
  assert.equal(newerScript(dirty, v2), dirty)
  assert.equal(newerFile(dirty, { ...file('a'), text: 'y', saved: 'y', modified: 2 }), dirty)

  const saved = { ...sent, modified: 3 }
  assert.equal(benchDirty(savedFile(savedScript(dirty, sent, saved), dirty.files.a, 3)), false)
  // Typed while it was being saved.
  const typed: Bench = { ...dirty, draft: { ...sent, code: 'mine too' }, files: { a: { ...file('a'), text: 'mine too' } } }
  const after = savedFile(savedScript(typed, sent, saved), dirty.files.a, 3)
  assert.deepEqual([after.draft.code, after.draft.modified, after.files.a.text, after.files.a.saved, after.files.a.modified], ['mine too', 3, 'mine too', 'mine', 3])
  assert.equal(scriptDirty(after), true)
  assert.equal(after.id, clean.id)
})

test('a script deleted elsewhere keeps only unsaved work', () => {
  const clean = open(newBench({ name: 's', code: 'one', modified: 1 }), 'a')
  const left = goneScript(clean)
  assert.deepEqual([benchDirty(left), look(left), left.files], [false, '[/] @0', {}])
  const gone = goneScript({ ...clean, draft: { ...clean.draft, code: 'mine' } })
  assert.deepEqual([gone.draft.code, gone.draft.modified, gone.saved.modified, gone.files.a.modified, look(gone)], ['mine', 0, 0, 0, '/ [a] @0'])
  assert.equal(scriptDirty(gone), true)
})

test('tabs follow renamed and deleted folders', () => {
  let b = newBench({ name: 's', code: '', modified: 1 })
  b = open(open(open(b, 'd/x'), 'dd/y', 1), 'd/z', 1)
  b = movePath(b, 'd', 'e/f')
  assert.equal(look(b), '/ [e/f/x] | dd/y [e/f/z] @1')
  assert.equal(b.files['e/f/x'].path, 'e/f/x')
  assert.equal(look(closePath(b, 'e')), '[/] | [dd/y] @1')
})

test('the tree shows folders first and only what is expanded', () => {
  const files = ['script.py', 'f10', 'f9', 'data/in', 'data/sub/deep'].map((path) => ({ path, size: 1, modified: 1 }))
  const dirs = ['data', 'data/sub'].map((path) => ({ path, size: 0, modified: 1, dir: true }))
  const show = (...expanded: string[]) => treeRows([...files, ...dirs], new Set(expanded)).map((r) => '-'.repeat(r.level) + r.name).join(' ')
  assert.equal(show(), '-data -f9 -f10 -script.py')
  assert.equal(show('data', 'data/sub'), '-data --sub ---deep --in -f9 -f10 -script.py')
})
