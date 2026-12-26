/// <reference types="node" />
import { registerHooks } from 'node:module'
import { test } from 'node:test'
import assert from 'node:assert/strict'

// The store's imports leave out .ts, as Vite allows; Node needs it.
registerHooks({ resolve: (spec, ctx, next) => next(/^\.{1,2}\/(?!.*\.ts$)/.test(spec) ? `${spec}.ts` : spec, ctx) })
const { repeaterStore } = await import('./store.ts')

test('closed tabs reopen where they were, with their edits', () => {
  for (const name of ['a', 'b', 'c']) {
    repeaterStore.openBlank()
    const id = repeaterStore.getState().activeId!
    repeaterStore.patch(id, { name, script: `script ${name}` })
    repeaterStore.patchRaw(id, { text: `raw ${name}` })
  }
  const tabs = () => repeaterStore.getState().tabs
  const before = tabs().map((t) => [t.id, t.name, t.script, t.raw.text])
  const [, b, c] = tabs()

  repeaterStore.close(b.id)
  repeaterStore.close(c.id) // now at index 1
  assert.deepEqual(tabs().map((t) => t.name), ['a'])

  repeaterStore.reopen(c, 1)
  repeaterStore.reopen(b, 1)
  assert.deepEqual(tabs().map((t) => [t.id, t.name, t.script, t.raw.text]), before)
  assert.equal(repeaterStore.getState().activeId, b.id)
})
