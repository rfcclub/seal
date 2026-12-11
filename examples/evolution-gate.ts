/**
 * Offline example for the evolution evidence gate (issue #24).
 *
 *   bun examples/evolution-gate.ts <contract.json> <receipt.json> [diff-file]
 *
 * In real use the verifier checks the runner's signature or attestation and returns the receipt
 * only if it is authentic; here it trusts the synthetic receipt file, which is the one thing a real
 * deployment must not do. The contract stays in trusted code or config, never in the agent's input.
 * Prints the verdict, the experiment report and the EV findings as JSON, and exits 1 unless the
 * verdict is PASS or PASS_WITH_WARNINGS.
 */
import { readFileSync } from 'node:fs'
import { Seal, type ExperimentContract } from '../src/index.ts'

const [contractPath, receiptPath, diffPath] = process.argv.slice(2)
if (!contractPath || !receiptPath) {
  console.error('usage: bun examples/evolution-gate.ts <contract.json> <receipt.json> [diff-file]')
  process.exit(2)
}
const contract: ExperimentContract = JSON.parse(readFileSync(contractPath, 'utf8'))
const receipt: unknown = JSON.parse(readFileSync(receiptPath, 'utf8'))
const now = process.env.SEAL_EXAMPLE_NOW ? Date.parse(process.env.SEAL_EXAMPLE_NOW) : Date.now()

const verdict = await Seal.review({
  artifact_type: 'code_diff', spec: null, output: `Candidate for experiment ${contract.experiment_id}.`,
  evidence: { test_log: 'tests passed', build_log: 'Build passed', diff: diffPath ? readFileSync(diffPath, 'utf8') : '', references: [] },
  risk_hint: 'LOW',
}, {
  experimentEvidence: { contract, now: () => now, verifier: async () => receipt },
})

console.log(JSON.stringify({
  verdict: verdict.verdict,
  experiment_evidence: verdict.experiment_evidence,
  findings: verdict.deterministic_findings.filter(f => f.rule_id?.startsWith('EV')).map(f => ({ rule_id: f.rule_id, evidence: f.evidence })),
}, null, 2))
process.exit(verdict.verdict === 'PASS' || verdict.verdict === 'PASS_WITH_WARNINGS' ? 0 : 1)
