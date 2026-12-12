/**
 * Issue #80: the labelled eval corpus. Each case in eval/corpus/ is one real input with the verdict
 * and the rule ids a careful reviewer expects. This module runs Seal over the cases and counts
 * false positives and false negatives per rule and for the verdict. It measures; it never gates.
 */
import { readdirSync, readFileSync, existsSync } from 'node:fs'
import { join, resolve, relative, isAbsolute } from 'node:path'
import { gunzipSync } from 'node:zlib'
import { Seal } from '../src/index.ts'
import type { SealInput, Verdict } from '../src/types.ts'

export const CORPUS_DIR = join(import.meta.dir, 'corpus')
export const BASELINE_PATH = join(import.meta.dir, 'baseline.json')

export const VERDICTS: readonly Verdict[] = ['PASS', 'PASS_WITH_WARNINGS', 'REVISE', 'ESCALATE_TO_REVIEWER', 'BLOCK']

/**
 * How strict a verdict is. PASS and PASS_WITH_WARNINGS share a level: both let the change through,
 * and which one Seal picks depends on score arithmetic, not on what a reviewer would decide.
 */
export function verdictLevel(v: Verdict): number {
  return v === 'PASS' || v === 'PASS_WITH_WARNINGS' ? 0 : v === 'REVISE' ? 1 : v === 'ESCALATE_TO_REVIEWER' ? 2 : 3
}

export interface EvalCase {
  id: string
  source: { repo: string; pr?: number; url?: string; merge_commit?: string; spec_issue?: number }
  /** In the case file: the SealInput itself, or a path (relative to the case file, inside eval/) to a .json or .json.gz holding it. After loadCases: always the SealInput. */
  input: SealInput
  expected: { verdict: Verdict; flags: string[]; reason: string }
  labelled_by: string
}

/** Problems with one case file; empty when the case is usable. */
export function validateCase(c: unknown, file: string): string[] {
  const errs: string[] = []
  const o = c as Partial<EvalCase>
  if (!o || typeof o !== 'object') return [`${file}: not an object`]
  if (typeof o.id !== 'string' || `${o.id}.json` !== file) errs.push(`${file}: id must match the file name`)
  if (!o.source || typeof o.source.repo !== 'string') errs.push(`${file}: source.repo is required`)
  if (!o.input || typeof o.input.output !== 'string' || !o.input.evidence) errs.push(`${file}: input must be a SealInput with output and evidence`)
  const e = o.expected
  if (!e || !VERDICTS.includes(e.verdict as Verdict)) errs.push(`${file}: expected.verdict must be one of ${VERDICTS.join(', ')}`)
  if (!e || !Array.isArray(e.flags) || !e.flags.every(f => typeof f === 'string' && f !== '')) errs.push(`${file}: expected.flags must be an array of rule ids`)
  else if (new Set(e.flags).size !== e.flags.length) errs.push(`${file}: expected.flags has duplicates`)
  if (!e || typeof e.reason !== 'string' || e.reason.trim().length < 20) errs.push(`${file}: expected.reason must say why (20+ characters)`)
  if (typeof o.labelled_by !== 'string' || o.labelled_by.trim() === '') errs.push(`${file}: labelled_by is required`)
  return errs
}

/**
 * Large inputs (a PR's diff and logs) are kept gzipped under eval/inputs/ so the case files with
 * the labels stay small enough to review. The path must stay inside eval/.
 */
function resolveInput(c: { input?: unknown }, dir: string, file: string): string | null {
  if (typeof c.input !== 'string') return null
  const root = resolve(dir, '..')
  const p = resolve(dir, c.input)
  const rel = relative(root, p)
  if (rel.startsWith('..') || isAbsolute(rel)) return `${file}: input path must stay inside eval/`
  if (!existsSync(p)) return `${file}: input file ${c.input} not found`
  try {
    const buf = readFileSync(p)
    c.input = JSON.parse((p.endsWith('.gz') ? gunzipSync(buf) : buf).toString('utf8'))
  } catch (err) {
    return `${file}: input file ${c.input}: ${(err as Error).message}`
  }
  return null
}

export function loadCases(dir = CORPUS_DIR): EvalCase[] {
  const files = readdirSync(dir).filter(f => f.endsWith('.json')).sort()
  const cases: EvalCase[] = []
  const errs: string[] = []
  for (const f of files) {
    let c: unknown
    try { c = JSON.parse(readFileSync(join(dir, f), 'utf8')) } catch (err) { errs.push(`${f}: ${(err as Error).message}`); continue }
    const inErr = c && typeof c === 'object' ? resolveInput(c as { input?: unknown }, dir, f) : null
    if (inErr) { errs.push(inErr); continue }
    const e = validateCase(c, f)
    if (e.length > 0) errs.push(...e)
    else cases.push(c as EvalCase)
  }
  if (errs.length > 0) throw new Error(`invalid eval corpus:\n  ${errs.join('\n  ')}`)
  return cases
}

export interface CaseResult {
  id: string
  verdict: Verdict
  expected_verdict: Verdict
  /** Rule ids of core findings, each counted once per case. Findings without a rule id are not scored. */
  fired: string[]
  tp: string[]
  fp: string[]
  fn: string[]
  verdict_result: 'right' | 'too_strict' | 'too_lenient'
}

export interface RuleCounts { tp: number; fp: number; fn: number }

export interface EvalReport {
  cases: number
  verdicts: { right: number; too_strict: number; too_lenient: number }
  flags: RuleCounts
  rules: Record<string, RuleCounts>
  per_case: CaseResult[]
}

/**
 * Run Seal on one case. Seal keeps process-wide state (LLM overlay, adjudicator, falsification
 * adapter, extensions), so call this only in a process that set none of it, such as eval/run.ts.
 */
export async function runCase(c: EvalCase): Promise<CaseResult> {
  const v = await Seal.review(structuredClone(c.input))
  const fired = [...new Set(
    [...v.blocking_issues, ...v.non_blocking_issues]
      .filter(i => i.source === 'core' && typeof i.rule_id === 'string')
      .map(i => i.rule_id as string),
  )].sort()
  const expected = new Set(c.expected.flags)
  const firedSet = new Set(fired)
  const diff = verdictLevel(v.verdict) - verdictLevel(c.expected.verdict)
  return {
    id: c.id,
    verdict: v.verdict,
    expected_verdict: c.expected.verdict,
    fired,
    tp: fired.filter(r => expected.has(r)),
    fp: fired.filter(r => !expected.has(r)),
    fn: [...expected].filter(r => !firedSet.has(r)).sort(),
    verdict_result: diff === 0 ? 'right' : diff > 0 ? 'too_strict' : 'too_lenient',
  }
}

/**
 * Run the whole corpus. Like runCase, only in a fresh process: it does not touch Seal's
 * process-wide state, so anything a caller registered would change the counts. Tests and other
 * callers go through eval/run.ts in a child process (see runEvalIsolated).
 */
export async function runEval(cases = loadCases()): Promise<EvalReport> {
  const per_case: CaseResult[] = []
  for (const c of cases) per_case.push(await runCase(c))
  const rules: Record<string, RuleCounts> = {}
  const bump = (r: string, k: keyof RuleCounts) => { (rules[r] ??= { tp: 0, fp: 0, fn: 0 })[k]++ }
  const verdicts = { right: 0, too_strict: 0, too_lenient: 0 }
  for (const r of per_case) {
    r.tp.forEach(x => bump(x, 'tp'))
    r.fp.forEach(x => bump(x, 'fp'))
    r.fn.forEach(x => bump(x, 'fn'))
    verdicts[r.verdict_result]++
  }
  const sorted = Object.fromEntries(Object.keys(rules).sort().map(k => [k, rules[k]]))
  const flags = Object.values(rules).reduce((a, r) => ({ tp: a.tp + r.tp, fp: a.fp + r.fp, fn: a.fn + r.fn }), { tp: 0, fp: 0, fn: 0 })
  return { cases: per_case.length, verdicts, flags, rules: sorted, per_case }
}

/** The part of a report that the baseline pins: everything except the free-text fields. */
export function baselineOf(r: EvalReport) {
  return {
    cases: r.cases,
    verdicts: r.verdicts,
    flags: r.flags,
    rules: r.rules,
    per_case: Object.fromEntries(r.per_case.map(c => [c.id, { verdict: c.verdict, fp: c.fp, fn: c.fn }])),
  }
}

/** Run eval/run.ts in a child process and return its report, so the caller's Seal state neither affects nor is changed by the run. */
export function runEvalIsolated(): EvalReport {
  const r = Bun.spawnSync(['bun', join(import.meta.dir, 'run.ts'), '--json'], { cwd: join(import.meta.dir, '..') })
  if (r.exitCode !== 0) throw new Error(`eval/run.ts exited ${r.exitCode}: ${r.stderr.toString()}`)
  return JSON.parse(r.stdout.toString()) as EvalReport
}
