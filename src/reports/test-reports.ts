import { createHash } from 'node:crypto'

/**
 * Machine-readable test reports as evidence: JUnit XML (including Godot GUT's export)
 * and .NET TRX. A report is read only when the SHA-256 given with it matches its content;
 * anything else is refused whole, never half-read. That hash only shows the content arrived
 * intact: whoever wrote the report could compute it too. A report counts as coverage only
 * when the calling application attests it (see TestReportAttestor).
 */
export const TEST_REPORT_FORMATS = ['junit', 'trx'] as const
export type TestReportFormat = typeof TEST_REPORT_FORMATS[number]

export interface TestReportInput {
  format: TestReportFormat
  /** The report file's text. */
  content: string
  /** SHA-256 of the content, recorded when the tests ran. */
  sha256: string
  label?: string
}

export type TestOutcome = 'passed' | 'failed' | 'error' | 'skipped'

export interface TestCaseResult {
  name: string
  suite?: string
  outcome: TestOutcome
  /** Assertions counted by the runner. GUT reports them; TRX does not, so it stays undefined. */
  assertions?: number
  duration_ms?: number
  message?: string
  /** Scenario and criterion ids in the test's name or class, such as SC-0001 or AC-2. */
  ids: string[]
}

export interface TestReport {
  format: TestReportFormat
  sha256: string
  label?: string
  cases: TestCaseResult[]
  totals: Record<TestOutcome, number>
}

/** What the attestor is asked: this report, for the revision and the spec under review. */
export interface TestReportQuestion {
  format: TestReportFormat
  sha256: string
  label?: string
  /** The revision under review, from the calling application (ReviewOptions.reviewedRevision). */
  revision: string
  /** SHA-256 of the spec under review, whose criteria the report would cover. */
  spec_sha256: string
}

/**
 * A host adapter backed by something the reviewed input cannot write, such as what the CI job
 * recorded for the reports it wrote. It answers true only for a report that job produced by
 * running the revision under review against the spec under review; integrity alone is not coverage.
 */
export type TestReportAttestor = (report: Readonly<TestReportQuestion>) => boolean

/** One report a trusted CI job wrote: its digest, and the revision and spec it ran for. */
export interface TestReportRecord {
  format: TestReportFormat
  sha256: string
  revision: string
  spec_sha256: string
  run_id?: string
}

/** Builds an attestor from what a trusted CI job recorded. Format, digest, revision and spec must all match. */
export function attestTestReportsByDigest(list: ReadonlyArray<TestReportRecord>): TestReportAttestor {
  if (!Array.isArray(list)) throw new TypeError('test report records must be an array')
  const keys = new Set(list.map(d => {
    if (!d || typeof d !== 'object' || !(TEST_REPORT_FORMATS as readonly unknown[]).includes(d.format) || typeof d.sha256 !== 'string' || !HEX64.test(d.sha256) ||
      typeof d.revision !== 'string' || d.revision.trim() === '' || typeof d.spec_sha256 !== 'string' || !HEX64.test(d.spec_sha256)) {
      throw new TypeError('each test report record needs a known format, a SHA-256 hex digest, the revision it ran on and the SHA-256 of the spec')
    }
    return JSON.stringify([d.format, d.sha256, d.revision, d.spec_sha256])
  }))
  return r => keys.has(JSON.stringify([r.format, r.sha256, r.revision, r.spec_sha256]))
}

/** Asks the attestor. A throw or any answer but true attests nothing. */
export function isAttested(attest: TestReportAttestor | undefined, report: TestReport, binding: { revision: string; spec_sha256: string }): boolean {
  if (!attest) return false
  try {
    return attest(Object.freeze({
      format: report.format, sha256: report.sha256, ...(report.label !== undefined ? { label: report.label } : {}),
      revision: binding.revision, spec_sha256: binding.spec_sha256,
    })) === true
  } catch { return false }
}

export type TestReportError = { code: 'UNSUPPORTED_FORMAT' | 'HASH_MISSING' | 'HASH_MISMATCH' | 'MALFORMED' | 'TOO_LARGE'; message: string }

export const MAX_REPORT_BYTES = 32 * 1024 * 1024
const HEX64 = /^[0-9a-f]{64}$/
const PASS_STATUSES = new Set(['pass', 'passed', 'success', 'ok'])

// ── A small XML reader. No DTDs and no external entities: a report that declares one is refused. ──

interface XmlElement { name: string; attrs: Record<string, string>; children: XmlElement[]; text: string }

const ENTITIES: Record<string, string> = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" }

function decode(s: string): string {
  return s.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|[a-zA-Z]+);/g, (whole, ref: string) => {
    if (ref[0] === '#') {
      const code = ref[1] === 'x' ? parseInt(ref.slice(2), 16) : parseInt(ref.slice(1), 10)
      return Number.isFinite(code) && code <= 0x10ffff ? String.fromCodePoint(code) : whole
    }
    const v = ENTITIES[ref]
    if (v === undefined) throw new Error(`unknown entity &${ref};`)
    return v
  })
}

const localName = (n: string) => n.includes(':') ? n.slice(n.indexOf(':') + 1) : n

function parseXml(src: string): XmlElement {
  if (/<!DOCTYPE|<!ENTITY/i.test(src)) throw new Error('a document type declaration is not allowed')
  const root: XmlElement = { name: '#document', attrs: {}, children: [], text: '' }
  const stack: XmlElement[] = [root]
  let i = 0
  const n = src.length
  while (i < n) {
    const lt = src.indexOf('<', i)
    if (lt < 0) {
      stack[stack.length - 1].text += decode(src.slice(i))
      break
    }
    if (lt > i) stack[stack.length - 1].text += decode(src.slice(i, lt))
    if (src.startsWith('<!--', lt)) {
      const end = src.indexOf('-->', lt + 4)
      if (end < 0) throw new Error('unclosed comment')
      i = end + 3
    } else if (src.startsWith('<![CDATA[', lt)) {
      const end = src.indexOf(']]>', lt + 9)
      if (end < 0) throw new Error('unclosed CDATA section')
      stack[stack.length - 1].text += src.slice(lt + 9, end)
      i = end + 3
    } else if (src.startsWith('<?', lt)) {
      const end = src.indexOf('?>', lt + 2)
      if (end < 0) throw new Error('unclosed processing instruction')
      i = end + 2
    } else if (src.startsWith('</', lt)) {
      const end = src.indexOf('>', lt + 2)
      if (end < 0) throw new Error('unclosed end tag')
      const name = localName(src.slice(lt + 2, end).trim())
      const open = stack.pop()
      if (!open || open === root || open.name !== name) throw new Error(`unexpected </${name}>`)
      i = end + 1
    } else {
      const m = /^<([A-Za-z_][\w.:-]*)((?:\s+[A-Za-z_][\w.:-]*\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*(\/?)>/.exec(src.slice(lt, Math.min(n, lt + 65536)))
      if (!m) throw new Error(`malformed tag at offset ${lt}`)
      const attrs: Record<string, string> = {}
      for (const a of m[2].matchAll(/([A-Za-z_][\w.:-]*)\s*=\s*("([^"]*)"|'([^']*)')/g)) attrs[localName(a[1])] = decode(a[3] ?? a[4] ?? '')
      const el: XmlElement = { name: localName(m[1]), attrs, children: [], text: '' }
      stack[stack.length - 1].children.push(el)
      if (!m[3]) stack.push(el)
      i = lt + m[0].length
    }
  }
  if (stack.length !== 1) throw new Error(`unclosed <${stack[stack.length - 1].name}>`)
  const elements = root.children
  if (elements.length !== 1) throw new Error('a report needs exactly one root element')
  return elements[0]
}

function* walk(el: XmlElement): Generator<XmlElement> {
  yield el
  for (const c of el.children) yield* walk(c)
}

// ── Ids and formats ──

// Test names often join words with underscores (test_sc_0001_door_opens), so an underscore may sit on either side.
const ID = /(?<![A-Za-z0-9])(SC|AC|REQ|CRITERION)[-_]?(\d{1,8})(?![0-9])/gi

/** Scenario and criterion ids in a text, normalized to upper case with a hyphen: SC_0001 → SC-0001. */
export function idsIn(text: string): string[] {
  const out = new Set<string>()
  for (const m of text.matchAll(ID)) out.add(`${m[1].toUpperCase()}-${m[2]}`)
  return [...out]
}

const num = (v: string | undefined): number | undefined => {
  if (v === undefined || v.trim() === '') return undefined
  const x = Number(v)
  return Number.isFinite(x) ? x : undefined
}

function junitCases(root: XmlElement): TestCaseResult[] {
  if (root.name !== 'testsuites' && root.name !== 'testsuite') throw new Error(`a JUnit report starts with <testsuites> or <testsuite>, not <${root.name}>`)
  const cases: TestCaseResult[] = []
  const visit = (el: XmlElement, suite: string | undefined) => {
    for (const c of el.children) {
      if (c.name === 'testsuite') visit(c, c.attrs.name ?? suite)
      else if (c.name === 'testcase') cases.push(junitCase(c, suite))
    }
  }
  if (root.name === 'testsuite') visit({ name: '#', attrs: {}, children: [root], text: '' }, undefined)
  else visit(root, root.attrs.name)
  return cases
}

function junitCase(c: XmlElement, suite: string | undefined): TestCaseResult {
  const name = c.attrs.name
  if (!name) throw new Error('a <testcase> has no name')
  const child = (n: string) => c.children.find(x => x.name === n)
  const failure = child('failure'), error = child('error'), skipped = child('skipped')
  // GUT writes status="pass" | "fail" | "pending" | "risky" as well as the usual child elements.
  // No status is plain JUnit and passes; an explicit status passes only when it says so. Risky,
  // or anything unknown, did not run to a clear pass and counts as skipped.
  const status = c.attrs.status?.toLowerCase()
  const outcome: TestOutcome = failure || status === 'fail' || status === 'failed' || status === 'failure' ? 'failed'
    : error || status === 'error' ? 'error'
      : skipped || (status !== undefined && !PASS_STATUSES.has(status)) ? 'skipped'
        : 'passed'
  const detail = failure ?? error ?? skipped
  const message = detail ? (detail.attrs.message ?? detail.text.trim()).slice(0, 500) : undefined
  const time = num(c.attrs.time)
  const assertions = num(c.attrs.assertions)
  const classname = c.attrs.classname
  return {
    name, ...(suite || classname ? { suite: classname ?? suite } : {}), outcome,
    ...(assertions !== undefined ? { assertions } : {}),
    ...(time !== undefined ? { duration_ms: Math.round(time * 1000) } : {}),
    ...(message ? { message } : {}),
    ids: idsIn(`${name} ${classname ?? ''}`),
  }
}

/** TRX durations are hh:mm:ss.fffffff. */
function trxDuration(d: string | undefined): number | undefined {
  const m = d ? /^(\d+):(\d{2}):(\d{2}(?:\.\d+)?)$/.exec(d) : null
  return m ? Math.round(((+m[1] * 60 + +m[2]) * 60 + +m[3]) * 1000) : undefined
}

function trxCases(root: XmlElement): TestCaseResult[] {
  if (root.name !== 'TestRun') throw new Error(`a TRX report starts with <TestRun>, not <${root.name}>`)
  const classOf = new Map<string, string>()
  for (const el of walk(root)) {
    if (el.name === 'UnitTest' && el.attrs.id) {
      const tm = el.children.find(x => x.name === 'TestMethod')
      if (tm?.attrs.className) classOf.set(el.attrs.id, tm.attrs.className)
    }
  }
  const cases: TestCaseResult[] = []
  for (const el of walk(root)) {
    if (el.name !== 'UnitTestResult') continue
    const name = el.attrs.testName
    if (!name) throw new Error('a <UnitTestResult> has no testName')
    const o = (el.attrs.outcome ?? '').toLowerCase()
    // Only Passed counts as passed. NotExecuted, Inconclusive, Pending and the like did not run to a result.
    const outcome: TestOutcome = o === 'passed' ? 'passed' : o === 'failed' ? 'failed'
      : o === 'error' || o === 'timeout' || o === 'aborted' ? 'error' : 'skipped'
    const suite = el.attrs.testId ? classOf.get(el.attrs.testId) : undefined
    const msg = [...walk(el)].find(x => x.name === 'Message')?.text.trim()
    const duration_ms = trxDuration(el.attrs.duration)
    cases.push({
      name, ...(suite ? { suite } : {}), outcome,
      ...(duration_ms !== undefined ? { duration_ms } : {}),
      ...(msg ? { message: msg.slice(0, 500) } : {}),
      ids: idsIn(`${name} ${suite ?? ''}`),
    })
  }
  return cases
}

/** Reads one report. The hash is checked before anything in the report is believed. */
export function readTestReport(input: TestReportInput): { report: TestReport } | { error: TestReportError } {
  if (!input || !(TEST_REPORT_FORMATS as readonly unknown[]).includes(input.format)) {
    return { error: { code: 'UNSUPPORTED_FORMAT', message: `format must be one of ${TEST_REPORT_FORMATS.join(', ')}` } }
  }
  if (typeof input.sha256 !== 'string' || !HEX64.test(input.sha256)) {
    return { error: { code: 'HASH_MISSING', message: 'the report has no SHA-256 recorded when the tests ran' } }
  }
  if (typeof input.content !== 'string') return { error: { code: 'MALFORMED', message: 'the report content is not text' } }
  if (Buffer.byteLength(input.content) > MAX_REPORT_BYTES) return { error: { code: 'TOO_LARGE', message: `the report is larger than ${MAX_REPORT_BYTES} bytes` } }
  const actual = createHash('sha256').update(input.content).digest('hex')
  if (actual !== input.sha256) {
    return { error: { code: 'HASH_MISMATCH', message: 'the report does not match the SHA-256 recorded for it; it changed after the run or belongs to another run' } }
  }
  let cases: TestCaseResult[]
  try {
    const root = parseXml(input.content)
    cases = input.format === 'junit' ? junitCases(root) : trxCases(root)
  } catch (e) {
    return { error: { code: 'MALFORMED', message: e instanceof Error ? e.message : String(e) } }
  }
  const totals: Record<TestOutcome, number> = { passed: 0, failed: 0, error: 0, skipped: 0 }
  for (const c of cases) totals[c.outcome]++
  return { report: { format: input.format, sha256: input.sha256, ...(input.label ? { label: input.label } : {}), cases, totals } }
}

// ── Binding scenario ids to executed tests ──

export type ScenarioStatus = 'passed' | 'failed' | 'no_assertions' | 'not_run' | 'missing'

export interface ScenarioBinding {
  id: string
  status: ScenarioStatus
  cases: Array<{ report_sha256: string; name: string; outcome: TestOutcome; assertions?: number }>
}

/**
 * What the reports say about each id. A failure anywhere wins. A pass counts only if the
 * runner counted at least one assertion, or does not count them (TRX). Skipped tests did not run.
 */
export function bindScenarios(reports: readonly TestReport[], ids: readonly string[]): ScenarioBinding[] {
  return ids.map(raw => {
    const id = idsIn(raw)[0] ?? raw
    const cases = reports.flatMap(r => r.cases.filter(c => c.ids.includes(id)).map(c => ({
      report_sha256: r.sha256, name: c.name, outcome: c.outcome, ...(c.assertions !== undefined ? { assertions: c.assertions } : {}),
    })))
    const passedWithChecks = cases.some(c => c.outcome === 'passed' && (c.assertions === undefined || c.assertions > 0))
    const status: ScenarioStatus = cases.length === 0 ? 'missing'
      : cases.some(c => c.outcome === 'failed' || c.outcome === 'error') ? 'failed'
        : passedWithChecks ? 'passed'
          : cases.some(c => c.outcome === 'passed') ? 'no_assertions'
            : 'not_run'
    return { id, status, cases }
  })
}
