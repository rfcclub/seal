import type { VerifierCapability } from './adapter.js'
import { GDP_WIRED_CAPABILITY } from './adapters/gdp-wired.js'

/**
 * What each verifier can be trusted to say, including the ones Seal does not run yet.
 * An entry marked unsupported is here so that nobody assumes it works: runVerifier
 * skips it and makes no evidence.
 */
export const VERIFIER_CAPABILITIES: readonly VerifierCapability[] = [
  GDP_WIRED_CAPABILITY,
  {
    adapter_id: 'openjml',
    tool: 'OpenJML',
    evidence_kind: 'source_proof',
    languages: ['java'],
    status: 'unsupported',
    proof_checking: 'proof_search_only',
    supported_constructs: [
      'JML requires/ensures/invariant on Java methods, checked by OpenJML\'s extended static checking (planned)',
    ],
    unsupported_constructs: [
      'not wired yet: OpenJML\'s message format and exit codes have to be pinned against a real install before Seal maps them',
      'reflection, native methods and most of the standard library beyond OpenJML\'s specs',
    ],
    limitations: [
      'extended static checking is proof search by an SMT solver; no independent checker replays the proof',
      'Java int and long arithmetic overflow is checked only in OpenJML\'s safe-math mode',
      'heap framing depends on the assignable clauses written in the specs',
      'concurrency is not modelled',
    ],
  },
  {
    adapter_id: 'csharp-direct',
    tool: 'none selected',
    evidence_kind: 'source_proof',
    languages: ['csharp'],
    status: 'unsupported',
    proof_checking: 'none',
    supported_constructs: [],
    unsupported_constructs: [
      'no direct verifier for pre-existing C# was evaluated; no C# result is claimed',
      'Dafny compiled to C# verifies the Dafny source, not hand-written C#, and must not be reported as verification of C#',
    ],
    limitations: ['C# formal verification is not available in Seal'],
  },
  {
    adapter_id: 'godot-gdscript',
    tool: 'none selected',
    evidence_kind: 'model_proof',
    languages: ['gdscript'],
    status: 'unsupported',
    proof_checking: 'none',
    supported_constructs: [],
    unsupported_constructs: [
      'gdp-wired 0.66 reads no GDScript (.gd) or C# (.cs); a Godot or C# state machine has to be restated in a language it reads before it can be proven',
      'GUT and dotnet test reports are execution evidence, read by readTestReport, not proofs',
    ],
    limitations: ['Godot state-machine verification is not available in Seal'],
  },
]

export function capabilityOf(adapterId: string): VerifierCapability | undefined {
  return VERIFIER_CAPABILITIES.find(c => c.adapter_id === adapterId)
}
