import { api } from '../api'

/** A workspace file in the editor. */
export interface OpenFile {
  path: string
  text: string
  /** The text as it is on disk. */
  saved: string
  /** Version: saving is refused when it is no longer the current one. */
  modified: number
  /** Lines end with CRLF on disk; the editor knows only LF. */
  crlf: boolean
}

const MAX_EDIT = 1 << 20

export async function openFile(script: string, path: string): Promise<OpenFile> {
  const { data, modified } = await api.scratchFile(script, path)
  const refuse = (why: string) => new Error(`${path} can't be edited here: ${why}. Download it instead.`)
  if (data.byteLength > MAX_EDIT) throw refuse('it is larger than 1 MiB')
  let raw: string
  try {
    raw = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(data)
  } catch {
    throw refuse('it is not text')
  }
  if (raw.includes('\0')) throw refuse('it is not text')
  const crlf = raw.includes('\r\n')
  const text = crlf ? raw.replaceAll('\r\n', '\n') : raw
  // The editor would change these without anybody noticing.
  if (text.includes('\r') || (crlf && text.replaceAll('\n', '\r\n') !== raw)) throw refuse('it mixes different line endings')
  return { path, text, saved: text, modified, crlf }
}

export const fileBody = (f: OpenFile) => (f.crlf ? f.text.replaceAll('\n', '\r\n') : f.text)

/** Type of what is dragged from the file tree or a tab. */
export const DRAG = 'application/x-proxyscope-file'

/** What was dropped; group: the tab group it comes from. */
export function dragged(e: React.DragEvent): { path: string; group?: number; dir?: boolean } | null {
  const data = e.dataTransfer.getData(DRAG)
  return data ? JSON.parse(data) : null
}
