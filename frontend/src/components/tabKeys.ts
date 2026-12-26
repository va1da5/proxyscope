/** onKeyDown for a role="tablist": arrows, Home and End move between its tabs. */
export function tabKeys(e: React.KeyboardEvent<HTMLElement>) {
  const tabs = [...e.currentTarget.querySelectorAll<HTMLElement>('[role="tab"]')]
  const i = tabs.indexOf(document.activeElement as HTMLElement)
  if (i < 0) return
  const n = { ArrowRight: i + 1, ArrowLeft: i - 1 + tabs.length, Home: 0, End: tabs.length - 1 }[e.key]
  if (n === undefined) return
  e.preventDefault()
  const next = tabs[n % tabs.length]
  next.focus()
  next.click()
}
