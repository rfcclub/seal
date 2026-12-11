import { sha256Json } from '../execution/receipt.js'
import type { Verdict } from '../types.js'

export const FORMAL_EVIDENCE_SCHEMA = 'seal.formal-evidence/1'

/** Normalized outcome of one property. Only PROVEN_CHECKED can count as proof. */
export const FORMAL_STATUSES = [
  'PROVEN_CHECKED', 'COUNTEREXAMPLE_CONFIRMED', 'UNKNOWN', 'TIMEOUT', 'UNSUPPORTED', 'TOOL_ERROR', 'INVALID_EVIDENCE',
] as const
export type FormalStatus = typeof FORMAL_STATUSES[number]

/**
 * What was verified. A model proof is about a model, not the code built from it; an API
 * test is evidence of behavior, not a proof. Neither satisfies a source-proof requirement.
 */
export const FORMAL_EVIDENCE_KINDS = ['source_proof', 'model_proof', 'api_test'] as const
export type FormalEvidenceKind = typeof FORMAL_EVIDENCE_KINDS[number]

export interface Digest { sha256: string }

export interface FormalPropertyResult {
  property_id: string
  status: FormalStatus
  /**
   * The checker the run claims accepted the proof. Required for PROVEN_CHECKED, but only a claim:
   * a proof counts once a trusted verifier (see CheckerVerifier) confirms it.
   */
  checker?: { name: string; version: string; accepted: boolean; certificate_sha256?: string }
  /** Required for COUNTEREXAMPLE_CONFIRMED: the artifact and whether it was replayed against the target. */
  counterexample?: { artifact_ref: string; sha256: string; replayed: boolean }
  detail?: string
}

export interface FormalVerificationEvidence {
  schema: typeof FORMAL_EVIDENCE_SCHEMA
  evidence_kind: FormalEvidenceKind
  contract: { id: string; sha256: string }
  /** The code (or, for a model proof, the model) the run checked. */
  target: { revision: string; sha256: string; language?: string }
  prover: { name: string; version: string; configuration_sha256: string }
  invocation: { command: string; args: string[]; timeout_ms?: number }
  /** What the result depends on: axioms, library models, bounds, ignored features. */
  assumptions: string[]
  scope: { properties: string[]; files?: string[]; excluded?: string[] }
  results: FormalPropertyResult[]
  reproducibility: { replay_command?: string; environment_sha256?: string; seed?: number; artifacts?: Array<{ ref: string; sha256: string }> }
  /** Required for a model proof: what separates the model from the implementation. */
  trust_boundary?: { implementation_gap: string }
}

/** What the gate requires, from trusted configuration, never from the evidence. */
export interface FormalPolicy {
  required: Array<{
    property_id: string
    contract_id: string
    contract_sha256: string
    /** source_proof: only a checked proof of the code counts. model_proof: a checked proof of the model counts too. */
    requires: 'source_proof' | 'model_proof'
  }>
  /** The hash of the code under review now. */
  source_sha256: string
  /** The hash of the model under review now, if model proofs are accepted. */
  model_sha256?: string
}

export type PropertyOutcome = 'proven' | 'refuted' | 'not_proven'

/**
 * What a trusted verifier is asked about one claimed proof. The contract and target hashes are
 * the policy's, so an answer can never be about other code; the evidence digest pins the run.
 */
export interface CheckerBinding {
  property_id: string
  contract_id: string
  contract_sha256: string
  target_sha256: string
  evidence_kind: 'source_proof' | 'model_proof'
  prover: { name: string; version: string; configuration_sha256: string }
  certificate_sha256?: string
  /** The checker the evidence claims accepted the proof. */
  claim: { name: string; version: string }
  evidence_sha256: string
}

/** The checker a trusted source confirms accepted this proof. */
export interface VerifiedChecker { name: string; version: string }

/**
 * A host adapter backed by something the evidence cannot write, such as the attestations of a
 * checker step that CI runs itself. Return null when the proof is not confirmed.
 */
export type CheckerVerifier = (binding: Readonly<CheckerBinding>) => VerifiedChecker | null | undefined

/** What a trusted replay step is asked about one reported counterexample. */
export interface ReplayBinding {
  property_id: string
  contract_id: string
  contract_sha256: string
  target_sha256: string
  evidence_kind: 'source_proof' | 'model_proof'
  counterexample: { artifact_ref: string; sha256: string }
  evidence_sha256: string
}

/**
 * A host adapter backed by a replay the host ran itself on the target. Return `{ replayed: true }`
 * when the counterexample reproduced, null otherwise.
 */
export type ReplayVerifier = (binding: Readonly<ReplayBinding>) => { replayed: true } | null | undefined

export interface FormalEvaluationOptions {
  /** Without it no proof counts: a claimed proof reads CHECKER_UNVERIFIED. */
  verifyChecker?: CheckerVerifier
  /** Without it no counterexample is confirmed: a reported one reads REPLAY_UNVERIFIED, which still stops a pass. */
  verifyReplay?: ReplayVerifier
}

/**
 * One record written by a trusted checker step: this certificate was accepted for this property,
 * contract and target, in exactly this evidence (its digest covers the prover, its configuration,
 * the assumptions and the evidence kind).
 */
export interface CheckerAttestation {
  property_id: string
  contract_sha256: string
  target_sha256: string
  evidence_sha256: string
  certificate_sha256: string
  checker: VerifiedChecker
}

/** One record written by a trusted replay step: this counterexample, from exactly this evidence, reproduced on the target. */
export interface ReplayAttestation {
  property_id: string
  contract_sha256: string
  target_sha256: string
  evidence_sha256: string
  counterexample_sha256: string
  replayed: true
}

export interface FormalPropertyVerdict {
  property_id: string
  requires: 'source_proof' | 'model_proof'
  outcome: PropertyOutcome
  /**
   * The status after the gate's checks: a claimed proof that fails them reads INVALID_EVIDENCE,
   * one no trusted verifier confirmed reads CHECKER_UNVERIFIED, and a counterexample no trusted
   * replay confirmed reads REPLAY_UNVERIFIED.
   */
  status: FormalStatus | 'MISSING' | 'CHECKER_UNVERIFIED' | 'REPLAY_UNVERIFIED'
  /** The checker the trusted verifier confirmed, for a proven property. */
  checker?: VerifiedChecker
  evidence_kind?: FormalEvidenceKind
  prover?: string
  assumptions: string[]
  reasons: string[]
  implementation_gap?: string
}

export interface FormalReport {
  schema: 'seal.formal-report/1'
  verdict: Verdict
  properties: FormalPropertyVerdict[]
  /** Evidence that was not readable, with why. */
  rejected_evidence: Array<{ index: number; reason: string }>
  /** API tests and other evidence that was considered but proves nothing. */
  tested_only: Array<{ property_id: string; evidence_kind: FormalEvidenceKind; status: FormalStatus }>
  /** Counterexamples and artifacts to keep for replay. */
  artifacts: Array<{ ref: string; sha256: string }>
  policy_sha256: string
  evidence_sha256: string[]
  report_sha256: string
}

const HEX64 = /^[0-9a-f]{64}$/
const str = (v: unknown): v is string => typeof v === 'string' && v.trim() !== ''
const strArr = (v: unknown): v is string[] => Array.isArray(v) && v.every(str)
const obj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v)

/** Reads one piece of evidence. Anything that does not match the schema is refused whole. */
export function parseFormalEvidence(raw: unknown): { evidence: FormalVerificationEvidence } | { error: string } {
  if (!obj(raw)) return { error: 'evidence is not an object' }
  if (raw.schema !== FORMAL_EVIDENCE_SCHEMA) return { error: `schema must be ${FORMAL_EVIDENCE_SCHEMA}` }
  if (!(FORMAL_EVIDENCE_KINDS as readonly unknown[]).includes(raw.evidence_kind)) return { error: 'unknown evidence_kind' }
  const c = raw.contract, t = raw.target, p = raw.prover, inv = raw.invocation, sc = raw.scope, rep = raw.reproducibility
  if (!obj(c) || !str(c.id) || typeof c.sha256 !== 'string' || !HEX64.test(c.sha256)) return { error: 'contract needs id and sha256' }
  if (!obj(t) || !str(t.revision) || typeof t.sha256 !== 'string' || !HEX64.test(t.sha256)) return { error: 'target needs revision and sha256' }
  if (!obj(p) || !str(p.name) || !str(p.version) || typeof p.configuration_sha256 !== 'string' || !HEX64.test(p.configuration_sha256)) {
    return { error: 'prover needs name, version and configuration_sha256' }
  }
  if (!obj(inv) || !str(inv.command) || !strArr(inv.args)) return { error: 'invocation needs command and args' }
  if (!Array.isArray(raw.assumptions) || !raw.assumptions.every(x => typeof x === 'string')) return { error: 'assumptions must be strings' }
  if (!obj(sc) || !strArr(sc.properties)) return { error: 'scope needs properties' }
  if (!obj(rep)) return { error: 'reproducibility is required' }
  if (raw.evidence_kind === 'model_proof' && !(obj(raw.trust_boundary) && str(raw.trust_boundary.implementation_gap))) {
    return { error: 'a model proof must state its implementation gap' }
  }
  if (!Array.isArray(raw.results) || raw.results.length === 0) return { error: 'results are required' }
  for (const r of raw.results) {
    if (!obj(r) || !str(r.property_id) || !(FORMAL_STATUSES as readonly unknown[]).includes(r.status)) return { error: 'each result needs property_id and a known status' }
    if (!sc.properties.includes(r.property_id)) return { error: `result for ${String(r.property_id)} is outside the declared scope` }
  }
  return { evidence: structuredClone(raw) as unknown as FormalVerificationEvidence }
}

/** Why a claimed status cannot stand, given what the policy expects. */
function problems(e: FormalVerificationEvidence, r: FormalPropertyResult, req: FormalPolicy['required'][number], policy: FormalPolicy): string[] {
  const out: string[] = []
  if (e.contract.id !== req.contract_id) out.push(`evidence is for contract ${e.contract.id}, not ${req.contract_id}`)
  if (e.contract.sha256 !== req.contract_sha256) out.push('contract hash does not match the contract under review')
  const expected = e.evidence_kind === 'model_proof' ? policy.model_sha256 : policy.source_sha256
  if (expected === undefined) out.push('the policy names no model hash, so a model proof cannot be matched')
  else if (e.target.sha256 !== expected) out.push(`${e.evidence_kind === 'model_proof' ? 'model' : 'source'} hash does not match the revision under review`)
  if (r.status === 'PROVEN_CHECKED') {
    const ch = r.checker
    if (!ch || !str(ch.name) || !str(ch.version) || ch.accepted !== true) out.push('no independent checker accepted the proof')
    else if (ch.certificate_sha256 !== undefined && !HEX64.test(ch.certificate_sha256)) out.push('checker certificate hash is malformed')
  }
  if (r.status === 'COUNTEREXAMPLE_CONFIRMED') {
    const cx = r.counterexample
    if (!cx || !str(cx.artifact_ref) || typeof cx.sha256 !== 'string' || !HEX64.test(cx.sha256)) out.push('a confirmed counterexample needs its artifact and hash')
    else if (cx.replayed !== true) out.push('the counterexample was not replayed against the target')
  }
  return out
}

/**
 * Decides formal-proof requirements from evidence. Deterministic: the same evidence and
 * policy always give the same report. Only a checker-accepted proof of the right kind,
 * for the same contract and the same code or model, passes. A confirmed, replayed
 * counterexample blocks. Invalid evidence blocks. Anything else is not proven.
 */
export function evaluateFormalEvidence(rawEvidence: readonly unknown[], policy: FormalPolicy, options: FormalEvaluationOptions = {}): FormalReport {
  validatePolicy(policy)
  const evidenceSha = rawEvidence.map(e => sha256Json(e ?? null))
  const parsed: Array<{ index: number; e: FormalVerificationEvidence }> = []
  const rejected: FormalReport['rejected_evidence'] = []
  rawEvidence.forEach((raw, index) => {
    const r = parseFormalEvidence(raw)
    if ('error' in r) rejected.push({ index, reason: r.error })
    else parsed.push({ index, e: r.evidence })
  })

  const tested: FormalReport['tested_only'] = []
  const artifacts = new Map<string, string>()
  const properties: FormalPropertyVerdict[] = policy.required.map(req => {
    const candidates: FormalPropertyVerdict[] = []
    for (const { index, e } of parsed) {
      for (const r of e.results.filter(x => x.property_id === req.property_id)) {
        if (e.evidence_kind === 'api_test') {
          tested.push({ property_id: r.property_id, evidence_kind: e.evidence_kind, status: r.status })
          continue
        }
        const reasons = problems(e, r, req, policy)
        if (e.evidence_kind === 'model_proof' && req.requires === 'source_proof' && r.status === 'PROVEN_CHECKED') {
          reasons.push('a model proof does not verify the implementation; this property requires a source proof')
        }
        let status: FormalPropertyVerdict['status'] = r.status
        let outcome: PropertyOutcome = 'not_proven'
        let verified: VerifiedChecker | undefined
        if (!reasons.length && r.status === 'PROVEN_CHECKED') {
          const check = confirmChecker(options.verifyChecker, {
            property_id: req.property_id, contract_id: req.contract_id, contract_sha256: req.contract_sha256,
            target_sha256: (e.evidence_kind === 'model_proof' ? policy.model_sha256 : policy.source_sha256)!,
            evidence_kind: e.evidence_kind as 'source_proof' | 'model_proof',
            prover: { name: e.prover.name, version: e.prover.version, configuration_sha256: e.prover.configuration_sha256 },
            ...(r.checker!.certificate_sha256 !== undefined ? { certificate_sha256: r.checker!.certificate_sha256 } : {}),
            claim: { name: r.checker!.name, version: r.checker!.version },
            evidence_sha256: evidenceSha[index],
          })
          if (check === 'mismatch') reasons.push('the trusted verifier names a different checker than the evidence claims')
          else if (check === null) { status = 'CHECKER_UNVERIFIED'; reasons.push('no trusted checker verified the proof') }
          else verified = check
        }
        if (!reasons.length && r.status === 'COUNTEREXAMPLE_CONFIRMED' && !confirmReplay(options.verifyReplay, {
          property_id: req.property_id, contract_id: req.contract_id, contract_sha256: req.contract_sha256,
          target_sha256: (e.evidence_kind === 'model_proof' ? policy.model_sha256 : policy.source_sha256)!,
          evidence_kind: e.evidence_kind as 'source_proof' | 'model_proof',
          counterexample: { artifact_ref: r.counterexample!.artifact_ref, sha256: r.counterexample!.sha256 },
          evidence_sha256: evidenceSha[index],
        })) {
          status = 'REPLAY_UNVERIFIED'
          reasons.push('no trusted replay confirmed the counterexample')
        }
        if (status === 'CHECKER_UNVERIFIED' || status === 'REPLAY_UNVERIFIED') {
          // not proven, and not invalid: nothing contradicts the claim, nothing trusted confirms it
        } else if (reasons.length && (r.status === 'PROVEN_CHECKED' || r.status === 'COUNTEREXAMPLE_CONFIRMED')) {
          status = 'INVALID_EVIDENCE'
        } else if (r.status === 'PROVEN_CHECKED') {
          outcome = 'proven'
        } else if (r.status === 'COUNTEREXAMPLE_CONFIRMED') {
          outcome = 'refuted'
          artifacts.set(r.counterexample!.artifact_ref, r.counterexample!.sha256)
        }
        for (const a of e.reproducibility.artifacts ?? []) if (str(a?.ref) && typeof a.sha256 === 'string') artifacts.set(a.ref, a.sha256)
        candidates.push({
          property_id: req.property_id, requires: req.requires, outcome, status,
          evidence_kind: e.evidence_kind, prover: `${e.prover.name} ${e.prover.version}`, assumptions: [...e.assumptions],
          reasons: outcome === 'proven' ? [] : reasons.length ? reasons : [`the prover reported ${r.status}`],
          ...(verified ? { checker: verified } : {}),
          ...(e.trust_boundary ? { implementation_gap: e.trust_boundary.implementation_gap } : {}),
        })
      }
    }
    // A refutation outranks everything, and invalid evidence or an unconfirmed refutation is never hidden behind another run's proof.
    return candidates.find(c => c.outcome === 'refuted') ??
      candidates.find(c => c.status === 'INVALID_EVIDENCE') ??
      candidates.find(c => c.status === 'REPLAY_UNVERIFIED') ??
      candidates.find(c => c.outcome === 'proven') ??
      candidates[0] ?? {
        property_id: req.property_id, requires: req.requires, outcome: 'not_proven', status: 'MISSING', assumptions: [],
        reasons: ['no evidence for this property'],
      }
  })

  // Evidence the gate could not read is invalid evidence: it blocks, whatever else passed.
  const verdict: Verdict =
    rejected.length > 0 || properties.some(p => p.outcome === 'refuted' || p.status === 'INVALID_EVIDENCE') ? 'BLOCK'
      : properties.every(p => p.outcome === 'proven') ? 'PASS'
        : 'ESCALATE_TO_REVIEWER'

  const body = {
    schema: 'seal.formal-report/1' as const,
    verdict,
    properties,
    rejected_evidence: rejected,
    tested_only: tested,
    artifacts: [...artifacts].map(([ref, sha256]) => ({ ref, sha256 })).sort((a, b) => a.ref.localeCompare(b.ref)),
    policy_sha256: sha256Json(policy),
    evidence_sha256: evidenceSha,
  }
  return { ...body, report_sha256: sha256Json(body) }
}

/** Asks the verifier. A throw or a malformed answer counts as not confirmed. */
function confirmChecker(verify: CheckerVerifier | undefined, binding: CheckerBinding): VerifiedChecker | null | 'mismatch' {
  if (!verify) return null
  let answer: unknown
  try { answer = verify(Object.freeze(structuredClone(binding))) } catch { return null }
  if (!obj(answer) || !str(answer.name) || !str(answer.version)) return null
  if (answer.name !== binding.claim.name || answer.version !== binding.claim.version) return 'mismatch'
  return { name: answer.name, version: answer.version }
}

/** Asks the replay verifier. Only an exact `{ replayed: true }` confirms; a throw or anything else does not. */
function confirmReplay(verify: ReplayVerifier | undefined, binding: ReplayBinding): boolean {
  if (!verify) return false
  try {
    const answer: unknown = verify(Object.freeze(structuredClone(binding)))
    return obj(answer) && answer.replayed === true
  } catch { return false }
}

const hex = (...hs: unknown[]) => hs.every(h => typeof h === 'string' && HEX64.test(h))

/**
 * Builds a verifier from a trusted checker step's attestations. A proof is confirmed only when an
 * attestation names the same property, contract hash, target hash, evidence digest and certificate hash.
 */
export function checkerVerifierFromAttestations(list: readonly CheckerAttestation[]): CheckerVerifier {
  if (!Array.isArray(list)) throw new TypeError('checker attestations must be an array')
  const records = list.map(a => {
    if (!obj(a) || !str(a.property_id) || !obj(a.checker) || !str(a.checker.name) || !str(a.checker.version) ||
      !hex(a.contract_sha256, a.target_sha256, a.evidence_sha256, a.certificate_sha256)) {
      throw new TypeError('each checker attestation needs property_id, contract_sha256, target_sha256, evidence_sha256, certificate_sha256 and checker name and version')
    }
    return structuredClone(a) as unknown as CheckerAttestation
  })
  return b => {
    const hit = records.find(a => a.property_id === b.property_id && a.contract_sha256 === b.contract_sha256 &&
      a.target_sha256 === b.target_sha256 && a.evidence_sha256 === b.evidence_sha256 &&
      b.certificate_sha256 !== undefined && a.certificate_sha256 === b.certificate_sha256)
    return hit ? { name: hit.checker.name, version: hit.checker.version } : null
  }
}

/**
 * Builds a replay verifier from a trusted replay step's attestations. A counterexample is confirmed
 * only when an attestation names the same property, contract hash, target hash, evidence digest and artifact hash.
 */
export function replayVerifierFromAttestations(list: readonly ReplayAttestation[]): ReplayVerifier {
  if (!Array.isArray(list)) throw new TypeError('replay attestations must be an array')
  const records = list.map(a => {
    if (!obj(a) || !str(a.property_id) || a.replayed !== true || !hex(a.contract_sha256, a.target_sha256, a.evidence_sha256, a.counterexample_sha256)) {
      throw new TypeError('each replay attestation needs property_id, contract_sha256, target_sha256, evidence_sha256, counterexample_sha256 and replayed: true')
    }
    return structuredClone(a) as unknown as ReplayAttestation
  })
  return b => records.some(a => a.property_id === b.property_id && a.contract_sha256 === b.contract_sha256 &&
    a.target_sha256 === b.target_sha256 && a.evidence_sha256 === b.evidence_sha256 && a.counterexample_sha256 === b.counterexample.sha256)
    ? { replayed: true } : null
}

function validatePolicy(p: FormalPolicy): void {
  if (!obj(p) || !Array.isArray(p.required) || p.required.length === 0) {
    throw new TypeError('FormalPolicy.required must name at least one property; a policy that requires nothing would pass anything')
  }
  if (typeof p.source_sha256 !== 'string' || !HEX64.test(p.source_sha256)) throw new TypeError('FormalPolicy.source_sha256 must be a SHA-256 hex digest')
  if (p.model_sha256 !== undefined && (typeof p.model_sha256 !== 'string' || !HEX64.test(p.model_sha256))) {
    throw new TypeError('FormalPolicy.model_sha256 must be a SHA-256 hex digest')
  }
  const ids = new Set<string>()
  for (const r of p.required) {
    if (!obj(r) || !str(r.property_id) || !str(r.contract_id) || typeof r.contract_sha256 !== 'string' || !HEX64.test(r.contract_sha256) ||
      (r.requires !== 'source_proof' && r.requires !== 'model_proof')) {
      throw new TypeError('each required property needs property_id, contract_id, contract_sha256 and requires')
    }
    if (ids.has(r.property_id)) throw new TypeError(`property ${r.property_id} is required twice`)
    ids.add(r.property_id)
  }
}

/** Plain-text summary for a CI log: what was proven, under which assumptions, and what was only tested. */
export function formatFormalSummary(report: FormalReport): string {
  const lines = [`Formal verification: ${report.verdict}`]
  for (const p of report.properties) {
    const head = p.outcome === 'proven' ? 'PROVEN' : p.outcome === 'refuted' ? 'REFUTED' : 'NOT PROVEN'
    lines.push(`- ${p.property_id}: ${head} (${p.status}${p.evidence_kind ? `, ${p.evidence_kind}` : ''}${p.prover ? `, ${p.prover}` : ''})`)
    if (p.outcome === 'proven') {
      lines.push(`    proven ${p.evidence_kind === 'model_proof' ? 'for the model only, not the implementation' : 'for this source revision'}`)
      if (p.assumptions.length) lines.push(`    assuming: ${p.assumptions.join('; ')}`)
    }
    if (p.implementation_gap) lines.push(`    model-to-implementation gap: ${p.implementation_gap}`)
    for (const r of p.reasons) lines.push(`    ${r}`)
  }
  if (report.tested_only.length) {
    lines.push('Tested, not proven:')
    for (const t of report.tested_only) lines.push(`- ${t.property_id}: ${t.evidence_kind} ${t.status}`)
  }
  for (const r of report.rejected_evidence) lines.push(`Rejected evidence #${r.index}: ${r.reason}`)
  if (report.artifacts.length) lines.push(`Artifacts kept for replay: ${report.artifacts.map(a => a.ref).join(', ')}`)
  lines.push(`report sha256 ${report.report_sha256}`)
  return lines.join('\n')
}

