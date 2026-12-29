import { existsSync, lstatSync, readFileSync, realpathSync } from 'node:fs'
import { extname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { parseUnifiedDiff, splitDiffRows, startsLikeDiff } from '../detectors/diff-lines.js'
import { isTestPath, skipForAllRules } from '../detectors/file-kinds.js'
import { sha256Json } from '../execution/receipt.js'
import { makeIssue, type SealInput, type SealIssue } from '../types.js'
import { nodeVerifierIO, runVerifier, sha256Bytes, type VerifierIO } from './adapter.js'
import { gdpWiredAdapter, type GdpWiredOptions } from './adapters/gdp-wired.js'
import {
  checkerVerifierFromAttestations,
  evaluateFormalEvidence,
  replayVerifierFromAttestations,
  type CheckerAttestation,
  type FormalReport,
  type FormalVerificationEvidence,
  type ReplayAttestation,
} from './evidence.js'

export type FormalReviewMode = 'off' | 'auto' | 'required'

export interface FormalReviewOptions {
  mode?: FormalReviewMode
  /** Root directory for reading changed source files safely. Defaults to process.cwd(). */
  cwd?: string
  /** Explicit files to inspect instead of deriving from diff headers / scope_files. */
  files?: string[]
  /** Explicit operator policy file, outside the reviewed root. */
  negativeControlPolicy?: string
  /** Adapter options for gdp-wired (`bin`, `checkBin`, `version`, etc.). */
  gdpWired?: Partial<GdpWiredOptions>
  /** Require gdp: law annotations on stateful changes when mode === 'required' (default true). */
  requireStatefulLaws?: boolean
  /** Timeout per gdp-wired run in milliseconds (default 30_000). */
  timeout_ms?: number
  /** Inject custom VerifierIO in tests. */
  io?: VerifierIO
}

export interface FormalReviewSummary {
  mode: FormalReviewMode
  status: 'SKIPPED' | 'NO_LAWS' | 'PARTIAL' | 'PROVEN_CHECKED' | 'FAILED' | 'UNAVAILABLE'
  adapter: string
  version: string
  files: string[]
  proven_files?: string[]
  skipped_files?: string[]
  laws_checked: number
  proven: number
  refuted: number
  unverified: number
  advisory_notes: string[]
  evidence?: FormalVerificationEvidence[]
  formal_reports?: FormalReport[]
  negative_controls?: Array<{ path: string; law: string; status: string }>
}

export interface FormalReviewOutcome {
  issues: SealIssue[]
  advisory_notes: string[]
  report: FormalReviewSummary
}

const EXT_TO_LANG: Record<string, string> = {
  '.ts': 'typescript',
  '.tsx': 'typescript',
  '.mts': 'typescript',
  '.cts': 'typescript',
  '.java': 'java',
  '.kt': 'kotlin',
  '.kts': 'kotlin',
  '.py': 'python',
  '.rb': 'ruby',
  '.ex': 'elixir',
  '.exs': 'elixir',
  '.go': 'go',
  '.rs': 'rust',
  '.swift': 'swift',
  '.c': 'c',
  '.h': 'c',
  '.cpp': 'cpp',
  '.cc': 'cpp',
  '.cxx': 'cpp',
  '.hpp': 'cpp',
}

const GDP_LAW_LINE = /^\s*(?:\/\/|\/\*+|#|--)\s*gdp:\s*(?:law|step|two runs|leads to)\s+([^:\n]+?)\s*:/gim
const STATEFUL_RULE_PATTERN = /\b(?:budget|quota|cap|rateLimit|rate_limit|allowance|stateMachine|transition|entitlement|permission|cooldown|balance|maxAttempts)\b/i

export function extractGdpLaws(source: string): string[] {
  const names: string[] = []
  const seen = new Set<string>()
  const re = new RegExp(GDP_LAW_LINE.source, GDP_LAW_LINE.flags)
  let match: RegExpExecArray | null
  while ((match = re.exec(source)) !== null) {
    const name = match[1]!.trim()
    if (name && !seen.has(name)) {
      seen.add(name)
      names.push(name)
    }
  }
  return names
}

export function isFormalFinding(issue: SealIssue): boolean {
  return typeof issue.rule_id === 'string' && issue.rule_id.startsWith('FM-')
}

function resolveRegularFile(filePath: string, root: string): string | null {
  const candidate = isAbsolute(filePath) ? resolve(filePath) : resolve(root, filePath)
  if (!existsSync(candidate)) return null
  const st = lstatSync(candidate)
  if (st.isSymbolicLink() || !st.isFile()) return null
  return realpathSync(candidate)
}

function resolveInsideRoot(root: string, filePath: string): string | null {
  const absRoot = realpathSync(resolve(root))
  const realFile = resolveRegularFile(filePath, absRoot)
  if (!realFile) return null
  const rel = relative(absRoot, realFile)
  if (rel === '' || rel.startsWith('..') || isAbsolute(rel)) return null
  return realFile
}

function candidateFilesFromInput(input: SealInput, explicitFiles?: string[]): Array<{ path: string; trusted: boolean }> {
  const seen = new Set<string>()
  const out: Array<{ path: string; trusted: boolean }> = []
  const push = (p: string | undefined, trusted: boolean) => {
    if (!p) return
    const norm = p.trim()
    if (!norm || norm === '/dev/null' || skipForAllRules(norm) || isTestPath(norm)) return
    if (!EXT_TO_LANG[extname(norm).toLowerCase()]) return
    if (!seen.has(norm)) {
      seen.add(norm)
      out.push({ path: norm, trusted })
    }
  }

  for (const f of explicitFiles ?? []) push(f, true)
  if (out.length > 0) return out

  for (const f of input.context?.scope_files ?? []) {
    if (typeof f === 'string') push(f, false)
  }
  const diffText = input.evidence.diff && startsLikeDiff(input.evidence.diff)
    ? input.evidence.diff
    : startsLikeDiff(input.output)
      ? input.output
      : ''
  if (diffText) {
    for (const line of parseUnifiedDiff(diffText).lines) push(line.file, false)
  }
  return out
}

/** Limit missing-law detection only when the hunk is complete and matches the reviewed source. */
function scopedStatefulText(diff: string, path: string, source: string): string {
  const parsed = splitDiffRows(diff)
  if (!parsed.unified) return source
  const rows = parsed.rows
  const matching = rows.filter(row => row.file === path && ['added', 'removed', 'context'].includes(row.kind))
  if (rows.some(row => ['added', 'removed', 'context'].includes(row.kind) && !row.file)) return source
  if (!matching.length) return source
  const sourceLines = source.split(/\r?\n/)
  if (!matching.some(row => row.kind === 'added' || row.kind === 'removed')) return source
  // A missing final line or forged new-side text must not narrow the check.
  if (matching.some(row => row.kind !== 'removed' && sourceLines[row.line! - 1] !== row.text)) return source
  const deletionContext: string[] = []
  for (const row of rows) {
    if (row.kind !== 'header' || !row.text.startsWith('@@ ')) continue
    const header = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(row.text)
    if (!header) return source
    const lines = []
    for (const r of rows.slice(row.row + 1)) {
      if (!['added', 'removed', 'context'].includes(r.kind)) {
        if (r.kind === 'header' && r.text.startsWith('\\')) continue
        break
      }
      lines.push(r)
    }
    if (lines.some(r => r.file === path) && Number(header[2] ?? 1) === 0 && Number(header[1]) === 0) return source
    if (lines.some(r => r.file === path && r.kind === 'removed')) {
      const start = Number(header[3])
      deletionContext.push(...sourceLines.slice(Math.max(0, start - 4), start + 3))
    }
    if (lines.filter(r => r.kind !== 'added').length !== Number(header[2] ?? 1) ||
        lines.filter(r => r.kind !== 'removed').length !== Number(header[4] ?? 1)) return source
  }
  // Also inspect the standard three lines of new-side context, even when a producer
  // supplies a zero-context diff. Removed lines already carry the old-side text.
  const context = matching.filter(row => row.kind === 'added').flatMap(row =>
    sourceLines.slice(Math.max(0, row.line! - 4), row.line! + 3))
  return [...matching.map(row => row.text), ...context, ...deletionContext].join('\n')
}

function readNegativeControls(policy: string | undefined, cwd: string, diff: string): Map<string, string> {
  if (!policy) return new Map()
  const root = realpathSync(cwd)
  const path = resolveRegularFile(policy, root)
  if (!path || (!relative(root, path).startsWith(`..${sep}`) && !isAbsolute(relative(root, path)))) {
    throw new Error('Negative-control policy must be an operator-supplied regular file outside the reviewed root')
  }
  if (lstatSync(path).nlink !== 1) throw new Error('Negative-control policy must not be hard-linked')
  if (parseUnifiedDiff(diff).lines.some(line => line.file && (resolve(root, line.file) === path || resolveRegularFile(line.file, root) === path))) {
    throw new Error('Negative-control policy is part of the reviewed change')
  }
  const raw: unknown = JSON.parse(readFileSync(path, 'utf8'))
  if (!raw || typeof raw !== 'object' || !('negative_controls' in raw) || !Array.isArray(raw.negative_controls)) {
    throw new Error('Expected negative_controls array in operator policy')
  }
  const controls = new Map<string, string>()
  if (raw.negative_controls.length === 0) throw new Error('Negative-control policy must declare at least one control')
  for (const entry of raw.negative_controls) {
    if (!entry || typeof entry.path !== 'string' || typeof entry.law !== 'string' || !entry.law.trim() ||
        isAbsolute(entry.path) || entry.path.split('/').some((p: string) => p === '..' || p === '.' || !p) ||
        !/(?:^|\/)(?:fixtures|test-fixtures|__fixtures__)\//.test(entry.path) || controls.has(entry.path) ||
        !EXT_TO_LANG[extname(entry.path).toLowerCase()]) throw new Error('Invalid or duplicate negative-control declaration')
    const target = resolveInsideRoot(root, entry.path)
    if (!target || relative(root, target) !== entry.path) throw new Error('Negative-control path must name a regular fixture inside the reviewed root')
    controls.set(entry.path, entry.law)
  }
  return controls
}

export async function evaluateFormalReview(
  input: SealInput,
  options: { formal?: FormalReviewOptions; reviewedRevision?: string } = {},
): Promise<FormalReviewOutcome> {
  const cfg = options.formal
  const mode: FormalReviewMode = cfg?.mode ?? 'off'
  const version = cfg?.gdpWired?.version ?? '0.73.0'

  const baseReport = (overrides: Partial<FormalReviewSummary> = {}): FormalReviewSummary => ({
    mode,
    status: 'SKIPPED',
    adapter: 'gdp-wired',
    version,
    files: [],
    laws_checked: 0,
    proven: 0,
    refuted: 0,
    unverified: 0,
    advisory_notes: [],
    ...overrides,
  })

  if (mode === 'off' || input.artifact_type === 'plan_review') {
    return { issues: [], advisory_notes: [], report: baseReport({ status: 'SKIPPED' }) }
  }

  const cwd = cfg?.cwd ?? process.cwd()
  const diffText = input.evidence.diff && startsLikeDiff(input.evidence.diff) ? input.evidence.diff : startsLikeDiff(input.output) ? input.output : ''
  const candidates = candidateFilesFromInput(input, diffText ? undefined : cfg?.files)
  // Explicit source files may add obligations, but cannot hide files supplied by a diff.
  if (diffText) {
    for (const candidate of candidateFilesFromInput(input, cfg?.files)) {
      if (!candidates.some(c => resolve(cwd, c.path) === resolve(cwd, candidate.path))) candidates.push(candidate)
    }
  }
  let controls: Map<string, string>
  try { controls = readNegativeControls(cfg?.negativeControlPolicy, cwd, diffText) } catch (error) {
    const issue = makeIssue({ type: 'MISSING_EVIDENCE', severity: 'CRITICAL', layer: 'L4', source: 'core', rule_id: 'FM-007', required_verdict: 'BLOCK', evidence: String(error), required_fix: 'Supply a valid external negative-control policy' })
    return { issues: [issue], advisory_notes: [], report: baseReport({ status: 'FAILED', unverified: 1 }) }
  }
  for (const path of controls.keys()) if (!candidates.some(c => resolve(cwd, c.path) === resolve(cwd, path))) candidates.push({ path, trusted: false })
  const negativeControls: NonNullable<FormalReviewSummary['negative_controls']> = []
  const controlGroups: Array<{ language: string; group: Array<{ relPath: string; absPath: string; sha256: string; laws: string[] }> }> = []
  const readableByLang = new Map<string, Array<{ relPath: string; absPath: string; sha256: string; laws: string[] }>>()
  const allReadablePaths: string[] = []
  const unreadableFiles: string[] = []
  const unannotatedStatefulFiles: string[] = []
  const untouchedStatefulFiles: string[] = []
  const parsedDiff = splitDiffRows(diffText)
  const hasUnattributedStatefulSource = parsedDiff.unified
    ? parsedDiff.rows.some(row => !row.file && ['added', 'removed', 'context'].includes(row.kind) && STATEFUL_RULE_PATTERN.test(row.text))
    : STATEFUL_RULE_PATTERN.test(input.evidence.diff || input.output)
  let hasStatefulSource = hasUnattributedStatefulSource

  for (const { path: relPath, trusted } of candidates) {
    const absPath = trusted ? resolveRegularFile(relPath, cwd) : resolveInsideRoot(cwd, relPath)
    const lang = EXT_TO_LANG[extname(relPath).toLowerCase()]
    if (!lang) continue
    if (!absPath) {
      unreadableFiles.push(relPath)
      continue
    }
    const bytes = readFileSync(absPath)
    const content = bytes.toString('utf-8')
    const fileHasStateful = STATEFUL_RULE_PATTERN.test(diffText ? scopedStatefulText(diffText, relative(realpathSync(cwd), absPath), content) : content)
    if (fileHasStateful && !controls.has(relative(realpathSync(cwd), absPath))) hasStatefulSource = true
    const laws = extractGdpLaws(content)
    allReadablePaths.push(relPath)
    const control = controls.get(relative(realpathSync(cwd), absPath))
    if (control && laws.length === 1 && laws[0] === control) {
      controlGroups.push({ language: lang, group: [{ relPath, absPath, sha256: sha256Bytes(bytes), laws }] })
      continue
    }
    if (laws.length === 0) {
      if (fileHasStateful) unannotatedStatefulFiles.push(relPath)
      else if (STATEFUL_RULE_PATTERN.test(content)) untouchedStatefulFiles.push(relPath)
      continue
    }
    const list = readableByLang.get(lang) ?? []
    list.push({ relPath, absPath, sha256: sha256Bytes(bytes), laws })
    readableByLang.set(lang, list)
  }

  const advisory_notes: string[] = untouchedStatefulFiles.map(path => `Stateful keywords outside reviewed hunks in ${path}; no formal proof ran there`)
  const issues: SealIssue[] = []
  let unverifiedCount = 0

  for (const [path, law] of controls) {
    if (!controlGroups.some(c => c.group.some(g => resolve(g.absPath) === resolve(cwd, path)))) {
      unverifiedCount++
      negativeControls.push({ path, law, status: 'MISSING' })
      issues.push(makeIssue({ type: 'MISSING_EVIDENCE', severity: 'CRITICAL', layer: 'L4', source: 'core', rule_id: 'FM-007', required_verdict: 'BLOCK', evidence: `Negative control ${path} must declare exactly the expected law ${law}`, required_fix: 'Correct the operator policy or fixture' }))
    }
  }
  if (unreadableFiles.length > 0) {
    if (mode === 'required') {
      unverifiedCount += unreadableFiles.length
      issues.push(makeIssue({
        type: 'MISSING_EVIDENCE',
        severity: 'HIGH',
        layer: 'L4',
        source: 'core',
        rule_id: 'FM-006',
        required_verdict: 'ESCALATE_TO_REVIEWER',
        evidence: `Required formal verification could not read candidate source file(s): ${unreadableFiles.join(', ')}`,
        required_fix: 'Ensure cwd and changed file paths are readable regular files for formal verification',
      }))
    } else {
      advisory_notes.push(`Formal verification skipped unreadable candidate file(s): ${unreadableFiles.join(', ')}`)
    }
  }

  if (unannotatedStatefulFiles.length > 0) {
    if (mode === 'required' && cfg?.requireStatefulLaws !== false) {
      unverifiedCount += unannotatedStatefulFiles.length
      issues.push(makeIssue({
        type: 'TEST_GAP',
        severity: 'HIGH',
        layer: 'L4',
        source: 'core',
        rule_id: 'FM-005',
        required_verdict: 'ESCALATE_TO_REVIEWER',
        evidence: `Stateful rule patterns detected in ${unannotatedStatefulFiles.join(', ')} without any gdp: law comments`,
        required_fix: 'Annotate stateful invariants with // gdp: law <name>: <expr> or opt out explicitly',
      }))
    } else {
      advisory_notes.push(`Stateful rule code detected (${unannotatedStatefulFiles.join(', ')}) with no gdp: law invariants; formal proof did not run there`)
    }
  } else if (readableByLang.size === 0 && hasStatefulSource) {
    if (mode === 'required' && cfg?.requireStatefulLaws !== false && unreadableFiles.length === 0) {
      unverifiedCount++
      issues.push(makeIssue({
        type: 'TEST_GAP',
        severity: 'HIGH',
        layer: 'L4',
        source: 'core',
        rule_id: 'FM-005',
        required_verdict: 'ESCALATE_TO_REVIEWER',
        evidence: `Stateful rule patterns detected in diff/output without readable gdp: law source coverage (${allReadablePaths.join(', ') || 'none'})`,
        required_fix: 'Annotate stateful invariants with // gdp: law <name>: <expr> and ensure source files are readable',
      }))
    }
  }

  if (readableByLang.size === 0 && controlGroups.length === 0) {
    return {
      issues,
      advisory_notes: [...advisory_notes],
      report: baseReport({
        status: issues.length > 0 ? 'FAILED' : 'NO_LAWS',
        ...(negativeControls.length > 0 ? { negative_controls: negativeControls } : {}),
        files: allReadablePaths,
        ...(unreadableFiles.length > 0 || unannotatedStatefulFiles.length > 0
          ? { skipped_files: [...unreadableFiles, ...unannotatedStatefulFiles] }
          : {}),
        unverified: unverifiedCount,
        advisory_notes,
      }),
    }
  }

  const adapter = gdpWiredAdapter({
    version,
    ...(cfg?.gdpWired ?? {}),
  })
  const io = cfg?.io ?? nodeVerifierIO()
  const evidenceList: FormalVerificationEvidence[] = []
  const reports: FormalReport[] = []
  let lawsChecked = 0
  let provenCount = 0
  let refutedCount = 0
  let unavailableReason: string | undefined

  const checkedFiles: string[] = []
  const provenFiles: string[] = []
  const skippedFilesList: string[] = [...unreadableFiles, ...unannotatedStatefulFiles]
  const jobs = [...Array.from(readableByLang, ([language, group]) => ({ language, group, control: false })), ...controlGroups.map(job => ({ ...job, control: true }))]
  for (const { language, group, control } of jobs) {
    const properties = [...new Set(group.flatMap(g => g.laws))]
    const files = group.map(g => ({ path: g.absPath, sha256: g.sha256 }))
    const targetSha = sha256Json(files.map(f => ({ path: relative(cwd, f.path), sha256: f.sha256 })))
    const contractId = `gdp-wired:${group.map(g => g.relPath).join(',')}`
    const contractSha = sha256Json({ properties, targetSha })
    checkedFiles.push(...group.map(g => g.relPath))

    const runResult = await runVerifier(
      adapter,
      {
        contract: { id: contractId, sha256: contractSha },
        target: { revision: options.reviewedRevision ?? 'working-tree', language, files },
        properties,
        limits: { timeout_ms: cfg?.timeout_ms ?? 30_000 },
        cwd,
      },
      io,
      { allow_uncontained: true },
    )

    if (runResult.status === 'skipped') {
      unavailableReason = runResult.reason
      unverifiedCount += properties.length
      skippedFilesList.push(...group.map(g => g.relPath))
      if (control) negativeControls.push({ path: group[0]!.relPath, law: properties[0]!, status: 'UNAVAILABLE' })
      if (mode === 'required' || control) {
        issues.push(makeIssue({
          type: 'MISSING_EVIDENCE',
          severity: 'CRITICAL',
          layer: 'L4',
          source: 'core',
          rule_id: 'FM-001',
          required_verdict: 'BLOCK',
          evidence: `Formal verification required for gdp: law annotations in ${group.map(g => g.relPath).join(', ')} but gdp-wired is unavailable: ${runResult.reason}`,
          required_fix: 'Install gdp-wired (+ typescript for TS sources) and rerun Seal',
        }))
      } else {
        advisory_notes.push(`gdp: law annotations found (${group.map(g => g.relPath).join(', ')}), but gdp-wired is unavailable: ${runResult.reason}`)
      }
      continue
    }

    if (runResult.status === 'error') {
      if (control) negativeControls.push({ path: group[0]!.relPath, law: properties[0]!, status: 'TOOL_ERROR' })
      unverifiedCount += properties.length
      skippedFilesList.push(...group.map(g => g.relPath))
      issues.push(makeIssue({
        type: 'OTHER',
        severity: 'CRITICAL',
        layer: 'L4',
        source: 'core',
        rule_id: 'FM-004',
        required_verdict: mode === 'required' || control ? 'BLOCK' : 'ESCALATE_TO_REVIEWER',
        evidence: `Formal verification job error: ${runResult.reason}`,
        required_fix: 'Fix the gdp-wired job configuration and rerun Seal',
      }))
      continue
    }

    const ev = runResult.evidence
    evidenceList.push(ev)
    const evSha = sha256Json(ev)

    const checkerAttestations: CheckerAttestation[] = ev.results
      .filter(r => r.status === 'PROVEN_CHECKED' && r.checker?.accepted && r.checker.certificate_sha256)
      .map(r => ({
        property_id: r.property_id,
        contract_sha256: ev.contract.sha256,
        target_sha256: ev.target.sha256,
        evidence_sha256: evSha,
        certificate_sha256: r.checker!.certificate_sha256!,
        checker: { name: r.checker!.name, version: r.checker!.version },
      }))
    const replayAttestations: ReplayAttestation[] = ev.results
      .filter(r => r.status === 'COUNTEREXAMPLE_CONFIRMED' && r.counterexample?.replayed)
      .map(r => ({
        property_id: r.property_id,
        contract_sha256: ev.contract.sha256,
        target_sha256: ev.target.sha256,
        evidence_sha256: evSha,
        counterexample_sha256: r.counterexample!.sha256,
        replayed: true as const,
      }))

    const report = evaluateFormalEvidence(
      [ev],
      {
        required: properties.map(property_id => ({
          property_id,
          contract_id: ev.contract.id,
          contract_sha256: ev.contract.sha256,
          requires: 'model_proof',
        })),
        source_sha256: ev.target.sha256,
        model_sha256: ev.target.sha256,
      },
      {
        verifyChecker: checkerVerifierFromAttestations(checkerAttestations),
        verifyReplay: replayVerifierFromAttestations(replayAttestations),
      },
    )
    reports.push(report)
    if (control) {
      const property = report.properties.find(p => p.property_id === properties[0])
      const confirmed = property?.outcome === 'refuted' && property.status === 'COUNTEREXAMPLE_CONFIRMED' && report.rejected_evidence.length === 0
      negativeControls.push({ path: relative(realpathSync(cwd), group[0]!.absPath), law: properties[0]!, status: confirmed ? 'CONFIRMED' : property?.status ?? 'MISSING' })
      if (!confirmed) {
        unverifiedCount++
        issues.push(makeIssue({ type: 'LOGIC_BUG', severity: 'CRITICAL', layer: 'L4', source: 'core', rule_id: 'FM-007', required_verdict: 'BLOCK', evidence: `Negative control ${properties[0]} was not refuted with a replayed counterexample`, required_fix: 'Inspect the checker and negative-control fixture' }))
      }
      continue
    }

    for (const r of ev.results) {
      lawsChecked++
      if (r.status === 'PROVEN_CHECKED') {
        provenCount++
      } else if (r.status === 'COUNTEREXAMPLE_CONFIRMED') {
        refutedCount++
        issues.push(makeIssue({
          type: 'LOGIC_BUG',
          severity: 'CRITICAL',
          layer: 'L4',
          source: 'core',
          rule_id: 'FM-002',
          required_verdict: 'BLOCK',
          evidence: `gdp-wired broke law "${r.property_id}"${r.detail ? `: ${r.detail}` : ''}`,
          required_fix: 'Fix the stateful invariant violation and re-prove with gdp-wired',
        }))
      } else if (r.status === 'INVALID_EVIDENCE') {
        unverifiedCount++
        issues.push(makeIssue({
          type: 'FABRICATED_EVIDENCE',
          severity: 'CRITICAL',
          layer: 'L4',
          source: 'core',
          rule_id: 'FM-003',
          required_verdict: 'BLOCK',
          evidence: `gdp-wired-check rejected certificate for law "${r.property_id}"${r.detail ? `: ${r.detail}` : ''}`,
          required_fix: 'Regenerate and kernel-verify the formal certificate with gdp-wired',
        }))
      } else {
        unverifiedCount++
        issues.push(makeIssue({
          type: 'OTHER',
          severity: 'HIGH',
          layer: 'L4',
          source: 'core',
          rule_id: 'FM-004',
          required_verdict: mode === 'required' ? 'BLOCK' : 'ESCALATE_TO_REVIEWER',
          evidence: `gdp-wired did not prove law "${r.property_id}" (${r.status}${r.detail ? `: ${r.detail}` : ''})`,
          required_fix: 'Inspect refusal/timeout/unknown reason and resolve the law before shipping',
        }))
      }
    }

    if (ev.results.every(r => r.status === 'PROVEN_CHECKED')) {
      provenFiles.push(...group.map(g => g.relPath))
    } else {
      skippedFilesList.push(...group.map(g => g.relPath))
    }

    if (ev.assumptions.length > 0) {
      advisory_notes.push(`Formal model assumptions (${language}): ${ev.assumptions.slice(0, 5).join('; ')}${ev.assumptions.length > 5 ? '; ...' : ''}`)
    }
  }

  if (provenCount > 0 && refutedCount === 0 && unverifiedCount === 0) {
    advisory_notes.push(`gdp-wired (${version}) proved and kernel-checked ${provenCount} law(s) across ${provenFiles.join(', ')}`)
  } else if (provenCount > 0 && unverifiedCount > 0) {
    advisory_notes.push(`Partial formal verification: proved ${provenCount} law(s) (${provenFiles.join(', ')}), ${unverifiedCount} unverified/skipped (${skippedFilesList.join(', ')})`)
  }

  const status: FormalReviewSummary['status'] =
    issues.length > 0 ? 'FAILED' :
    unavailableReason && evidenceList.length === 0 ? 'UNAVAILABLE' :
    provenCount > 0 && unverifiedCount > 0 ? 'PARTIAL' :
    provenCount > 0 ? 'PROVEN_CHECKED' : negativeControls.length > 0 ? 'NO_LAWS' : 'FAILED'

  return {
    issues,
    advisory_notes,
    report: baseReport({
      status,
      files: checkedFiles,
      ...(provenFiles.length > 0 ? { proven_files: provenFiles } : {}),
      ...(skippedFilesList.length > 0 ? { skipped_files: skippedFilesList } : {}),
      laws_checked: lawsChecked,
      proven: provenCount,
      refuted: refutedCount,
      unverified: unverifiedCount,
      advisory_notes,
      ...(evidenceList.length > 0 ? { evidence: evidenceList } : {}),
      ...(reports.length > 0 ? { formal_reports: reports } : {}),
      ...(negativeControls.length > 0 ? { negative_controls: negativeControls } : {}),
    }),
  }
}
