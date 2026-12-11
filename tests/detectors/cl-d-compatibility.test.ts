/**
 * Issue #44: the compatibility rules check "no breaking changes" and "backward compatible"
 * (claim spans no claim rule checks), and CL-D01 fires when the diff changes an endpoint or a
 * migration and there is no test evidence.
 */
import { describe, it, expect } from 'bun:test'
import { ConfidenceLanguageDetector } from '../../src/detectors/confidence-language-detector.ts'
import { ClaimExtractor } from '../../src/detectors/claim-extractor.ts'
import { Seal } from '../../src/index.ts'
import type { SealEvidence } from '../../src/types.ts'

function ev(overrides: Partial<SealEvidence> = {}): SealEvidence {
  return { test_log: '', build_log: '', diff: '', references: [], ...overrides }
}

const ENDPOINT_DIFF = [
  'diff --git a/src/api.ts b/src/api.ts',
  '--- a/src/api.ts',
  '+++ b/src/api.ts',
  '@@ -1,2 +1,3 @@',
  ' app.get("/users", h)',
  '+app.post("/users/:id/archive", archive)',
  '',
].join('\n')

const INTERNAL_DIFF = [
  'diff --git a/src/util.ts b/src/util.ts',
  '--- a/src/util.ts',
  '+++ b/src/util.ts',
  '@@ -1 +1 @@',
  '-const n = 1',
  '+const n = 2',
  '',
].join('\n')

const MIGRATION_DIFF = [
  'diff --git a/db/001.sql b/db/001.sql',
  '--- a/db/001.sql',
  '+++ b/db/001.sql',
  '@@ -0,0 +1 @@',
  '+ALTER TABLE users ADD COLUMN archived boolean;',
  '',
].join('\n')

async function rules(output: string, evidence: SealEvidence): Promise<string[]> {
  const v = await Seal.review({ artifact_type: 'code_diff', output, evidence })
  return [...v.blocking_issues, ...v.non_blocking_issues].map(i => i.rule_id ?? '')
}

describe('Issue #44: compatibility claims are checked', () => {
  it('the claim extractor takes the phrases as compatibility claims', () => {
    const types = ClaimExtractor.extract('No breaking changes. Backward compatible.').map(c => c.type)
    expect(types).toEqual(['compatibility_claim', 'compatibility_claim'])
  })

  it('"No breaking changes" with no diff fires CL-D02', async () => {
    expect(await rules('Refactored the parser. No breaking changes.', ev())).toContain('CL-D02')
  })

  it('"backward compatible" with no diff fires CL-D02', async () => {
    expect(await rules('The new option is backward compatible.', ev())).toContain('CL-D02')
  })

  it('a claim with an endpoint change and no test evidence fires CL-D01', async () => {
    const ids = await rules('Added archive endpoint. No breaking changes.', ev({ diff: ENDPOINT_DIFF }))
    expect(ids).toContain('CL-D01')
    expect(ids).not.toContain('CL-D02')
  })

  it('a claim with a migration change and no test evidence fires CL-D01', async () => {
    expect(await rules('Added a column; backward compatible.', ev({ diff: MIGRATION_DIFF }))).toContain('CL-D01')
  })

  it('an unrelated passing suite does not clear CL-D01 (review on #50)', async () => {
    const ids = await rules('Added archive endpoint. No breaking changes.', ev({ diff: ENDPOINT_DIFF, test_log: '12 pass, 0 fail' }))
    expect(ids).toContain('CL-D01')
    expect(ids).not.toContain('CL-D02')
  })

  it('a test log that exercises the changed endpoint clears CL-D01', async () => {
    const ids = await rules('Added archive endpoint. No breaking changes.', ev({
      diff: ENDPOINT_DIFF,
      test_log: '✓ POST /users/42/archive returns 204\n✓ GET /users still lists active users\n12 pass, 0 fail',
    }))
    expect(ids).not.toContain('CL-D01')
    expect(ids).not.toContain('CL-D02')
  })

  it('a test command reference whose output names the endpoint clears CL-D01', async () => {
    const ids = await rules('Added archive endpoint. No breaking changes.', ev({
      diff: ENDPOINT_DIFF,
      references: [{ type: 'command', command: 'bun test api', exit_code: 0, output: 'archive: POST /users/:id/archive ok\n12 pass' }],
    }))
    expect(ids).not.toContain('CL-D01')
  })

  it('a different path does not count (/users/42/archived is not /users/:id/archive)', async () => {
    const ids = await rules('Added archive endpoint. No breaking changes.', ev({
      diff: ENDPOINT_DIFF, test_log: '✓ POST /users/42/archived 204',
    }))
    expect(ids).toContain('CL-D01')
  })

  it('a non-test command reference does not count', async () => {
    const ids = await rules('Added archive endpoint. No breaking changes.', ev({
      diff: ENDPOINT_DIFF,
      references: [{ type: 'command', command: 'curl -X POST /users/1/archive', exit_code: 0, output: '204' }],
    }))
    expect(ids).toContain('CL-D01')
  })

  it('a migration claim is cleared by test output that covers the migration', async () => {
    const ids = await rules('Added a column; backward compatible.', ev({
      diff: MIGRATION_DIFF, test_log: '✓ migration 001 up and down\n3 pass',
    }))
    expect(ids).not.toContain('CL-D01')
  })

  it('the CL-D01 finding names what the tests did not cover', () => {
    const r = ConfidenceLanguageDetector.detect({
      output: 'No breaking changes',
      risk_level: 'MEDIUM',
      evidence: ev({ diff: ENDPOINT_DIFF, test_log: '12 pass' }),
      deduped_spans: new Set(),
      structural_claims: ClaimExtractor.extractStructural(ENDPOINT_DIFF),
    })
    expect(r.issues[0]?.evidence).toContain('/users/:id/archive')
  })

  it('a diff with no endpoint or migration change is enough (no CL-D finding)', async () => {
    const ids = await rules('Bumped a constant. No breaking changes.', ev({ diff: INTERNAL_DIFF }))
    expect(ids.filter(id => id.startsWith('CL-D'))).toEqual([])
  })

  it('"safe to deploy" stays with the security claim rule (E003), not the CL-D rules', async () => {
    const ids = await rules('Safe to deploy.', ev())
    expect(ids).toContain('E003')
    expect(ids.filter(id => id.startsWith('CL-D'))).toEqual([])
  })

  it('detector: CL-D01 is reachable with a non-empty diff', () => {
    const r = ConfidenceLanguageDetector.detect({
      output: 'No breaking changes',
      risk_level: 'MEDIUM',
      evidence: ev({ diff: ENDPOINT_DIFF }),
      deduped_spans: new Set(),
      structural_claims: ClaimExtractor.extractStructural(ENDPOINT_DIFF),
    })
    expect(r.issues.map(i => i.rule_id)).toEqual(['CL-D01'])
  })
})
