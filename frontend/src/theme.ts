export type Theme = 'system' | 'light' | 'dark'

const KEY = 'ps.theme'
const darkQuery = window.matchMedia('(prefers-color-scheme: dark)')

export function loadTheme(): Theme {
  try {
    const t = localStorage.getItem(KEY)
    if (t === 'light' || t === 'dark') return t
  } catch {
    /* storage unavailable */
  }
  return 'system'
}

/** Resolves the choice onto <html data-theme="light|dark">, which the CSS and editors follow. Mirrored by the inline script in index.html. */
function apply(t: Theme) {
  document.documentElement.dataset.theme = t === 'system' ? (darkQuery.matches ? 'dark' : 'light') : t
}

export function setTheme(t: Theme) {
  try {
    if (t === 'system') localStorage.removeItem(KEY)
    else localStorage.setItem(KEY, t)
  } catch {
    /* storage unavailable: applies to this tab only */
  }
  apply(t)
}

darkQuery.addEventListener('change', () => apply(loadTheme()))
apply(loadTheme())
