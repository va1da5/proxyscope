import { LanguageDescription } from '@codemirror/language'
import { languages } from '@codemirror/language-data'

const PROGRAMS: Record<string, string> = { node: 'javascript', deno: 'typescript', bun: 'typescript', dash: 'shell', ksh: 'shell', pwsh: 'powershell', rscript: 'r' }

/** How to highlight a file: by its name, else by the program its first line asks for. */
export function languageOf(path: string, text: string): LanguageDescription | null {
  const byName = LanguageDescription.matchFilename(languages, path.slice(path.lastIndexOf('/') + 1))
  if (byName) return byName
  const program = /^#!\s*(?:\S*\/env\s+(?:-S\s+)?)?(\S+)/.exec(text)?.[1].split('/').pop()?.toLowerCase().replace(/[\d.]+$/, '')
  return program ? LanguageDescription.matchLanguageName(languages, PROGRAMS[program] ?? program, false) : null
}
