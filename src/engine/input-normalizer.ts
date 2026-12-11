import { SealInput, ArtifactType, RiskLevel } from '../types.js'
import { SealInputError } from '../errors.js'

export const VALID_ARTIFACT_TYPES: readonly ArtifactType[] = ['llm_response', 'code_diff', 'test_plan', 'design', 'migration', 'plan_review']
export const VALID_RISK_LEVELS: readonly RiskLevel[] = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']

export class InputNormalizer {
  static normalize(input: Partial<SealInput>): SealInput {
    if (!input.output || input.output.trim() === '') {
      throw new SealInputError('output is required and must be non-empty', 'output')
    }
    if (!input.artifact_type || !VALID_ARTIFACT_TYPES.includes(input.artifact_type)) {
      throw new SealInputError(`artifact_type must be one of: ${VALID_ARTIFACT_TYPES.join(', ')}`, 'artifact_type')
    }
    if (input.risk_hint !== null && input.risk_hint !== undefined && !VALID_RISK_LEVELS.includes(input.risk_hint)) {
      throw new SealInputError(`risk_hint must be one of: ${VALID_RISK_LEVELS.join(', ')} or null`, 'risk_hint')
    }
    return {
      artifact_type: input.artifact_type,
      spec: input.spec ?? null,
      output: input.output.trim(),
      evidence: {
        test_log: input.evidence?.test_log ?? '',
        build_log: input.evidence?.build_log ?? '',
        diff: input.evidence?.diff ?? '',
        references: input.evidence?.references ?? [],
        // Passed through untouched; TW203 validates it and fails closed on a malformed record.
        ...(input.evidence?.red_green !== undefined ? { red_green: input.evidence.red_green } : {}),
        // Passed through untouched; SV102 refuses any report that is not an array entry with a matching hash.
        ...(input.evidence?.test_reports !== undefined ? { test_reports: Array.isArray(input.evidence.test_reports) ? input.evidence.test_reports : [input.evidence.test_reports] } : {}),
      },
      risk_hint: input.risk_hint ?? null,
      context: input.context,
    }
  }
}
