import type { AssertionOutcome, AssertionRule, AssertOp, SendResult } from './types'

export const targetLabels: Record<AssertionRule['target'], string> = {
  status: 'Status code',
  body: 'Body',
  header: 'Header',
  headers: 'Any header line',
  size: 'Size (bytes)',
  time: 'Time (ms)',
}

export const opLabels: Record<AssertOp, string> = {
  equals: 'equals',
  'not-equals': 'does not equal',
  contains: 'contains',
  'not-contains': 'does not contain',
  matches: 'matches regex',
  'not-matches': 'does not match regex',
  lt: '<',
  lte: '≤',
  gt: '>',
  gte: '≥',
  exists: 'exists',
  'not-exists': 'does not exist',
}

/** Operators that make sense for each target. */
export function opsFor(target: AssertionRule['target']): AssertOp[] {
  switch (target) {
    case 'status':
    case 'size':
    case 'time':
      return ['equals', 'not-equals', 'lt', 'lte', 'gt', 'gte']
    case 'header':
      return ['exists', 'not-exists', 'equals', 'not-equals', 'contains', 'not-contains', 'matches', 'not-matches']
    default:
      return ['contains', 'not-contains', 'matches', 'not-matches', 'equals', 'not-equals']
  }
}

/** Parses "/pattern/flags" or a bare pattern. */
export function parseRegex(src: string): RegExp {
  const m = /^\/(.*)\/([dgimsuvy]*)$/s.exec(src)
  return m ? new RegExp(m[1], m[2]) : new RegExp(src)
}

function headerValue(res: SendResult, name: string): string | undefined {
  const n = name.toLowerCase()
  const vals = res.headers.filter((h) => h.name.toLowerCase() === n).map((h) => h.value)
  return vals.length ? vals.join(', ') : undefined
}

function bodyText(res: SendResult): string {
  if (res.body !== undefined) return res.body
  if (res.bodyBase64) {
    try {
      return atob(res.bodyBase64)
    } catch {
      return ''
    }
  }
  return ''
}

export function describeRule(r: AssertionRule): string {
  const t = r.target === 'header' ? `header ${r.header || '?'}` : targetLabels[r.target].toLowerCase()
  if (r.op === 'exists' || r.op === 'not-exists') return `${t} ${opLabels[r.op]}`
  return `${t} ${opLabels[r.op]} ${JSON.stringify(r.value)}`
}

export function evaluateRule(r: AssertionRule, res: SendResult): AssertionOutcome {
  const name = describeRule(r)
  const out = (pass: boolean, message?: string): AssertionOutcome => ({ name, pass, message, source: 'rule' })
  let actual: string | number | undefined
  switch (r.target) {
    case 'status':
      actual = res.status
      break
    case 'size':
      actual = res.size
      break
    case 'time':
      actual = Math.round(res.timeMs)
      break
    case 'body':
      actual = bodyText(res)
      break
    case 'header':
      actual = headerValue(res, r.header ?? '')
      break
    case 'headers':
      actual = res.headers.map((h) => `${h.name}: ${h.value}`).join('\n')
      break
  }
  if (r.op === 'exists') return out(actual !== undefined, actual === undefined ? 'header is missing' : undefined)
  if (r.op === 'not-exists') return out(actual === undefined, actual !== undefined ? `header is present: ${actual}` : undefined)
  if (actual === undefined) return out(false, 'header is missing')

  const numeric = typeof actual === 'number'
  const num = Number(r.value)
  switch (r.op) {
    case 'equals':
      return out(numeric ? actual === num : actual === r.value, `actual: ${short(actual)}`)
    case 'not-equals':
      return out(numeric ? actual !== num : actual !== r.value, `actual: ${short(actual)}`)
    case 'contains':
      return out(String(actual).includes(r.value))
    case 'not-contains':
      return out(!String(actual).includes(r.value))
    case 'matches':
    case 'not-matches': {
      let re: RegExp
      try {
        re = parseRegex(r.value)
      } catch (e) {
        return out(false, `invalid regex: ${(e as Error).message}`)
      }
      const hit = re.test(String(actual))
      return out(r.op === 'matches' ? hit : !hit)
    }
    case 'lt':
      return out(Number(actual) < num, `actual: ${actual}`)
    case 'lte':
      return out(Number(actual) <= num, `actual: ${actual}`)
    case 'gt':
      return out(Number(actual) > num, `actual: ${actual}`)
    case 'gte':
      return out(Number(actual) >= num, `actual: ${actual}`)
  }
  return out(false, 'unknown operator')
}

function short(v: unknown): string {
  const s = String(v)
  return s.length > 80 ? s.slice(0, 80) + '…' : s
}
