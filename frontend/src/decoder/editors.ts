/** Minimal handle on a code editor, so the selection decoder can read and replace its selection without importing CodeMirror. */
export interface EditorHandle {
  selection(): { from: number; to: number }
  slice(from: number, to: number): string
  replace(from: number, to: number, text: string): void
}

/** Editors keyed by their root element (the `.cm-editor` node). */
export const editors = new WeakMap<Element, EditorHandle>()
