import { mfetch } from '../api'
import type { SendRequest, SendResult } from './types'

const BATCH_MAX = 200

const failed = (error: string): SendResult => ({ status: 0, headers: [], size: 0, timeMs: 0, firstByteMs: 0, error })

/**
 * Batches send() calls into streaming POST /api/repeat/send requests. Browsers
 * allow only ~6 HTTP/1.1 connections per host, so one request per send() would
 * cap concurrency; batches stream results back (NDJSON) as each completes.
 */
export class Dispatcher {
  private queue: { req: SendRequest; resolve: (r: SendResult) => void }[] = []
  private scheduled = false
  private controllers = new Set<AbortController>()
  private closed = false
  private path: string

  /** script: the assistant's script run whose limits apply. */
  constructor(script?: string) {
    this.path = '/api/repeat/send' + (script ? `?script=${encodeURIComponent(script)}` : '')
  }

  send(req: SendRequest): Promise<SendResult> {
    if (this.closed) return Promise.resolve(failed('stopped'))
    return new Promise((resolve) => {
      this.queue.push({ req, resolve })
      if (this.queue.length >= BATCH_MAX) this.flush()
      else if (!this.scheduled) {
        this.scheduled = true
        setTimeout(() => {
          this.scheduled = false
          this.flush()
        }, 2)
      }
    })
  }

  private flush() {
    while (this.queue.length) void this.post(this.queue.splice(0, BATCH_MAX))
  }

  private async post(batch: { req: SendRequest; resolve: (r: SendResult) => void }[]) {
    const ac = new AbortController()
    this.controllers.add(ac)
    const done = new Set<number>()
    let error = 'no response from ProxyScope'
    try {
      const res = await mfetch(this.path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ requests: batch.map((b) => b.req) }),
        signal: ac.signal,
      })
      if (!res.ok || !res.body) {
        let msg = `${res.status} ${res.statusText}`
        try {
          msg = (await res.json()).error ?? msg
        } catch {
          /* not JSON */
        }
        throw new Error(msg)
      }
      const reader = res.body.getReader()
      const dec = new TextDecoder()
      let buf = ''
      for (;;) {
        const { value, done: eof } = await reader.read()
        if (eof) break
        buf += dec.decode(value, { stream: true })
        let nl: number
        while ((nl = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, nl)
          buf = buf.slice(nl + 1)
          if (!line.trim()) continue
          const { i, result } = JSON.parse(line) as { i: number; result: SendResult }
          if (!done.has(i) && batch[i]) {
            done.add(i)
            batch[i].resolve(result)
          }
        }
      }
    } catch (e) {
      error = ac.signal.aborted ? 'stopped' : `ProxyScope request failed: ${(e as Error).message}`
    } finally {
      this.controllers.delete(ac)
      batch.forEach((b, i) => {
        if (!done.has(i)) b.resolve(failed(error))
      })
    }
  }

  /** Cancels queued and in-flight batches. */
  close() {
    this.closed = true
    this.queue.splice(0).forEach((q) => q.resolve(failed('stopped')))
    this.controllers.forEach((c) => c.abort())
  }
}
