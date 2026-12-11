import { readFileSync, statSync } from 'node:fs'
import { checkerVerifierFromAttestations, evaluateFormalEvidence, formatFormalSummary, type CheckerAttestation, type FormalPolicy } from './evidence.js'

export interface FormalCliIo { log: (s: string) => void; error: (s: string) => void }

/**
 * `seal formal <evidence.json>... --policy <policy.json> [--checker-attestations <file>] [--json]`.
 * Without checker attestations, written by a checker step CI runs itself, no proof counts.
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
    const attestPath = flags['checker-attestations']
    if (attestPath !== undefined && (typeof attestPath !== 'string' || attestPath === '')) throw new Error('--checker-attestations needs a file')
    let verifyChecker
    if (typeof attestPath === 'string') {
      try { verifyChecker = checkerVerifierFromAttestations(readJson(attestPath, '--checker-attestations') as CheckerAttestation[]) } catch (e) {
        throw new Error(`--checker-attestations: ${(e as Error).message}`)
      }
    }
    const report = evaluateFormalEvidence(evidence, policy, { verifyChecker })
    io.log(flags['json'] ? JSON.stringify(report, null, 2) : formatFormalSummary(report))
    return report.verdict === 'PASS' ? 0 : 1
  } catch (e) {
    io.error(`Error: ${(e as Error).message}. Nothing was judged.`)
    return 2
  }
}
