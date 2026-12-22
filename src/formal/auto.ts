import { existsSync, lstatSync, readFileSync, realpathSync } from 'node:fs'
import { extname, isAbsolute, join, relative, resolve } from 'node:path'
import { parseUnifiedDiff, startsLikeDiff } from '../detectors/diff-lines.js'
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
  const candidates = candidateFilesFromInput(input, cfg?.files)
  const readableByLang = new Map<string, Array<{ relPath: string; absPath: string; sha256: string; laws: string[] }>>()
  const allReadablePaths: string[] = []
  const unreadableFiles: string[] = []
  const unannotatedStatefulFiles: string[] = []
  let hasStatefulSource = STATEFUL_RULE_PATTERN.test(input.evidence.diff || input.output)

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
    const fileHasStateful = STATEFUL_RULE_PATTERN.test(content)
    if (fileHasStateful) hasStatefulSource = true
    const laws = extractGdpLaws(content)
    allReadablePaths.push(relPath)
    if (laws.length === 0) {
      if (fileHasStateful) unannotatedStatefulFiles.push(relPath)
      continue
    }
    const list = readableByLang.get(lang) ?? []
    list.push({ relPath, absPath, sha256: sha256Bytes(bytes), laws })
    readableByLang.set(lang, list)
  }

  const advisory_notes: string[] = []
  const issues: SealIssue[] = []
  let unverifiedCount = 0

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

  if (readableByLang.size === 0) {
    return {
      issues,
      advisory_notes: [...advisory_notes],
      report: baseReport({
        status: issues.length > 0 ? 'FAILED' : 'NO_LAWS',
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
  for (const [language, group] of readableByLang.entries()) {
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
      if (mode === 'required') {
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
      unverifiedCount += properties.length
      skippedFilesList.push(...group.map(g => g.relPath))
      issues.push(makeIssue({
        type: 'OTHER',
        severity: 'CRITICAL',
        layer: 'L4',
        source: 'core',
        rule_id: 'FM-004',
        required_verdict: mode === 'required' ? 'BLOCK' : 'ESCALATE_TO_REVIEWER',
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
    provenCount > 0 ? 'PROVEN_CHECKED' : 'FAILED'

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
    }),
  }
}
