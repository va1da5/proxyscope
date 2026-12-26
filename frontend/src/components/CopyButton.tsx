import { useState } from 'react'

interface Props {
  /** A function when building the text is costly. */
  text: string | (() => string)
  label?: string
  title?: string
  className?: string
  'aria-label'?: string
}

/** Copies text and says whether it worked: browsers refuse the clipboard on plain-HTTP remote addresses. */
export function CopyButton({ text, label = 'Copy', className = 'btn small', ...rest }: Props) {
  const [state, setState] = useState<'' | 'ok' | 'err'>('')
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(typeof text === 'function' ? text() : text)
      setState('ok')
    } catch {
      setState('err')
    }
    setTimeout(() => setState(''), 1500)
  }
  return (
    <button type="button" className={className} onClick={copy} {...rest}>
      <span aria-live="polite">{state === 'ok' ? 'Copied' : state === 'err' ? 'Copy failed' : label}</span>
    </button>
  )
}
