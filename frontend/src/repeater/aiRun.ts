import { mfetch } from '../api'
import { repeaterStore } from './store'
import type { RunState, ScriptDoc } from './store'

/** What the assistant gets to see of a run. */
function summary(run?: RunState) {
  if (!run) return { status: 'stopped', message: 'the user closed the script tab' }
  return {
    status: run.status,
    message: run.message,
    total: run.total ?? 0,
    passed: run.passed,
    failed: run.failed,
    errors: run.errors,
    logs: run.logs.map((l) => l.text),
    rows: run.rows.map((r) => ({
      item: r.itemPreview === 'undefined' ? '' : r.itemPreview,
      status: r.status,
      timeMs: r.timeMs,
      pass: r.pass,
      error: r.error,
      checks: r.assertions.filter((a) => !a.pass).map((a) => (a.message ? `${a.name}: ${a.message}` : a.name)),
      exchangeId: r.exchangeId,
      returned: r.returned,
      logs: r.logs,
    })),
  }
}

/** Runs a script the user approved, unless another tab was faster, and sends its output back. */
export async function runAIScript(id: string) {
  const path = `/api/ai/scripts/${encodeURIComponent(id)}`
  const res = await mfetch(`${path}/run`, { method: 'POST' })
  if (!res.ok || !res.body) return
  const finish = (result: unknown) =>
    mfetch(`${path}/result`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(result) })
  if (import.meta.env.DEV) {
    // Only the built server keeps the worker off the network.
    await finish({ status: 'error', message: 'scripts of the assistant run only in the built UI, not in the development server' })
    return
  }
  const reader = res.body.getReader()
  const dec = new TextDecoder()
  let text = ''
  while (!text.includes('\n')) {
    const { value, done } = await reader.read()
    if (done) return
    text += dec.decode(value, { stream: true })
  }
  const { name, doc } = JSON.parse(text) as { name: string; doc: ScriptDoc }
  let ended = false
  let over = false // the server no longer wants a result
  const tab = repeaterStore.runForAI(name, doc, id, (run) => {
    ended = true
    if (!over) void finish(summary(run)).catch(() => {}) // the server notices when this tab is gone
  })
  // The answer stays open until the server ends the run: finished, stopped by the user, or out of time.
  await reader.read().catch(() => {})
  over = true
  if (!ended) repeaterStore.stop(tab)
}
