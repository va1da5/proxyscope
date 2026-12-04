import type { BodyView } from '../api'
import type { SendResult } from './types'

/** Adapts a repeater response to the BodyViewer's input. */
export function bodyView(res: SendResult): BodyView {
  const ct = res.headers.find((h) => h.name.toLowerCase() === 'content-type')?.value ?? ''
  const text = res.body
  return {
    size: res.size,
    captured: text !== undefined ? text.length : res.bodyBase64 ? Math.floor((res.bodyBase64.length * 3) / 4) : 0,
    truncated: !!res.truncated,
    contentType: ct,
    decoded: true,
    isText: res.bodyBase64 === undefined,
    text,
    base64: res.bodyBase64,
  }
}
