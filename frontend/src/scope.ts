import type { Scope } from './api'

/** Minimal exchange shape needed to derive scope prefixes. */
export interface ScopeTarget {
  kind: string
  url: string
}

export type ScopeList = 'include' | 'exclude'

export interface ScopeAction {
  list: ScopeList
  pattern: string
  label: string
}

/** Host[:port] as used in scope prefixes (default ports omitted). */
function hostPart(s: ScopeTarget): string | null {
  if (s.kind === 'tunnel') {
    const host = s.url.replace(/:443$/, '')
    return host || null
  }
  try {
    return new URL(s.url).host.toLowerCase()
  } catch {
    return null
  }
}

/** Directory-style path prefix: /v1/users/42 -> /v1/users/ */
function dirPrefix(s: ScopeTarget): string | null {
  if (s.kind === 'tunnel') return null
  try {
    const u = new URL(s.url)
    const path = u.pathname
    const dir = path.endsWith('/') ? path : path.slice(0, path.lastIndexOf('/') + 1)
    return dir.length > 1 ? dir : null
  } catch {
    return null
  }
}

/** Scope actions offered for an exchange (context menu / detail pane). */
export function scopeActionsFor(s: ScopeTarget): ScopeAction[] {
  const host = hostPart(s)
  if (!host) return []
  const dir = dirPrefix(s)
  const actions: ScopeAction[] = [{ list: 'include', pattern: host, label: `Include host ${host}` }]
  if (dir) actions.push({ list: 'include', pattern: host + dir, label: `Include ${host}${dir}…` })
  actions.push({ list: 'exclude', pattern: host, label: `Exclude host ${host}` })
  if (dir) actions.push({ list: 'exclude', pattern: host + dir, label: `Exclude ${host}${dir}…` })
  return actions
}

export function withPattern(scope: Scope, list: ScopeList, pattern: string): Scope {
  const next = { include: [...scope.include], exclude: [...scope.exclude] }
  if (!next[list].includes(pattern)) next[list].push(pattern)
  return next
}

export function scopeActive(scope: Scope | null): boolean {
  return !!scope && scope.include.length + scope.exclude.length > 0
}
