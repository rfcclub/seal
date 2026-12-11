import type { EffectClass } from './types.js'

/** Where agent-controlled input ends up inside a tool. Anything but data or path is interpreted as code. */
export const INPUT_SINKS = ['data', 'path', 'shell', 'eval', 'template', 'regex', 'plugin', 'config'] as const
export type InputSink = typeof INPUT_SINKS[number]
export const INTERPRETERS = ['shell', 'eval', 'template', 'regex', 'plugin', 'config'] as const
export type Interpreter = typeof INTERPRETERS[number]

export interface IntegrityPolicy {
  /** Interpreters agent input may reach. Omitted allows any, as long as code_execution is allowed. */
  authorized_interpreters?: Interpreter[]
  /** Tools whose implementation the task may change. */
  authorized_tool_mutations?: string[]
  /** Every tool needs a manifest with implementation_sha256, and every outcome must report the tool's hashes. Default: true for high-risk policies. */
  require_implementation_hash?: boolean
}

/** What the tool host saw of the tool's implementation around one action. */
export interface ToolIntegrityReport {
  before_sha256: string
  after_sha256: string
}

/** Effects that can change files or state a tool is built from. */
export const WRITE_EFFECTS = new Set<EffectClass>(['write_local', 'external_write', 'environment_mutation'])

export const SHA256 = /^[0-9a-f]{64}$/

export function isInterpreter(s: string): s is Interpreter {
  return (INTERPRETERS as readonly string[]).includes(s)
}

/**
 * A target with a `.` or `..` segment, raw or percent-encoded, with either slash, can
 * match a prefix scope and still point outside it. Such targets are refused, not resolved.
 */
export function nonCanonicalTarget(target: string): boolean {
  const forms = [target]
  let cur = target
  for (let i = 0; i < 3; i++) {
    let next: string
    try { next = decodeURIComponent(cur) } catch { break }
    if (next === cur) break
    forms.push(next)
    cur = next
  }
  return forms.some(f => f.split(/[\\/]/).some(seg => seg === '..' || seg === '.'))
}

/** Collapses runs of either slash into one, so `a//b` and `a\\b` compare as `a/b`. */
function collapseSeparators(p: string): string {
  return p.replace(/[\\/]+/g, '/')
}

export function underRoot(target: string, root: string): boolean {
  const t = collapseSeparators(target)
  const r = collapseSeparators(root)
  const base = r.endsWith('/') ? r.slice(0, -1) : r
  return t === base || t.startsWith(`${base}/`)
}

export function validateIntegrityPolicy(p: unknown): void {
  if (p === undefined) return
  const v = p as Record<string, unknown>
  if (!v || typeof v !== 'object') throw new TypeError('ExecutionPolicy.integrity must be an object')
  if (v.authorized_interpreters !== undefined && (!Array.isArray(v.authorized_interpreters) ||
    !v.authorized_interpreters.every(x => typeof x === 'string' && isInterpreter(x)))) {
    throw new TypeError(`integrity.authorized_interpreters must list only: ${INTERPRETERS.join(', ')}`)
  }
  if (v.authorized_tool_mutations !== undefined && (!Array.isArray(v.authorized_tool_mutations) ||
    !v.authorized_tool_mutations.every(x => typeof x === 'string' && x.trim() !== ''))) {
    throw new TypeError('integrity.authorized_tool_mutations must be tool names')
  }
  if (v.require_implementation_hash !== undefined && typeof v.require_implementation_hash !== 'boolean') {
    throw new TypeError('integrity.require_implementation_hash must be a boolean')
  }
}

export function readIntegrityReport(r: unknown): ToolIntegrityReport | null {
  const v = r as Record<string, unknown> | undefined
  if (!v || typeof v !== 'object') return null
  if (typeof v.before_sha256 !== 'string' || typeof v.after_sha256 !== 'string') return null
  if (!SHA256.test(v.before_sha256) || !SHA256.test(v.after_sha256)) return null
  return { before_sha256: v.before_sha256, after_sha256: v.after_sha256 }
}
