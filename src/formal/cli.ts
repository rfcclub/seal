import { readFileSync, statSync } from 'node:fs'
import {
  checkerVerifierFromAttestations, evaluateFormalEvidence, formatFormalSummary, replayVerifierFromAttestations,
  type CheckerAttestation, type FormalPolicy, type ReplayAttestation,
} from './evidence.js'

export interface FormalCliIo { log: (s: string) => void; error: (s: string) => void }

/**
 * `seal formal <evidence.json>... --policy <policy.json> [--checker-attestations <file>] [--replay-attestations <file>] [--json]`.
 * Without checker attestations, written by a checker step CI runs itself, no proof counts; without
 * replay attestations no counterexample is confirmed (a reported one still stops a pass).
 * Exit code: 0 when every required property is proven, 1 otherwise, 2 when the input cannot be used.
 */
export function runFormalCommand(files: string[], flags: Record<string, string | boolean>, io: FormalCliIo = { log: console.log, error: console.error }): number {
  const readJson = (path: string, what: string): unknown => {
    if (!statSync(path, { throwIfNoEntry: false })?.isFile()) throw new Error(`${what} file not found: ${path}`)
    try { return JSON.parse(readFileSync(path, 'utf-8')) } catch (e) { throw new Error(`${what} file is not valid JSON: ${path} (${(e as Error).message})`) }
  }
  try {
    const policyPath = flags['policy']
    if (typeof policyPath !== 'string' || policyPath === '') throw new Error('--policy <file> is required')
    if (!files.length) throw new Error('name at least one evidence file')
    const policy = readJson(policyPath, '--policy') as FormalPolicy
    const evidence = files.flatMap(f => {
      const v = readJson(f, 'evidence')
      return Array.isArray(v) ? v : [v]
    })
    const optional = <T>(flag: string, build: (v: unknown) => T): T | undefined => {
      const path = flags[flag]
      if (path === undefined) return undefined
      if (typeof path !== 'string' || path === '') throw new Error(`--${flag} needs a file`)
      try { return build(readJson(path, `--${flag}`)) } catch (e) { throw new Error(`--${flag}: ${(e as Error).message}`) }
    }
    const verifyChecker = optional('checker-attestations', v => checkerVerifierFromAttestations(v as CheckerAttestation[]))
    const verifyReplay = optional('replay-attestations', v => replayVerifierFromAttestations(v as ReplayAttestation[]))
    const report = evaluateFormalEvidence(evidence, policy, { verifyChecker, verifyReplay })
    io.log(flags['json'] ? JSON.stringify(report, null, 2) : formatFormalSummary(report))
    return report.verdict === 'PASS' ? 0 : 1
  } catch (e) {
    io.error(`Error: ${(e as Error).message}. Nothing was judged.`)
    return 2
  }
}
