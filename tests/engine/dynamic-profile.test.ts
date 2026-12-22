import { describe, expect, test } from 'bun:test'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Seal } from '../../src/index.js'
import { parseArgs } from '../../src/cli.js'

describe('Dynamic workflow profiles (auto | helium | neon | carbon)', () => {
  test('auto resolves to carbon on docs-only changes and suppresses CL402 wording ceremony', async () => {
    const verdict = await Seal.review({
      artifact_type: 'code_diff',
      spec: 'Update architecture README notes',
      output: 'Updated README.md — fully implemented and works as expected.',
      evidence: {
        diff: [
          'diff --git a/README.md b/README.md',
          '--- a/README.md',
          '+++ b/README.md',
          '@@ -1,2 +1,3 @@',
          ' # Repo',
          '+Updated architecture notes.',
        ].join('\n'),
        test_log: '',
        build_log: '',
      },
    }, { profile: 'auto' })

    expect(verdict.dynamic_profile?.requested).toBe('auto')
    expect(verdict.dynamic_profile?.resolved).toBe('carbon')
    expect(verdict.dynamic_profile?.signals.docs_only).toBe(true)
    expect(verdict.dynamic_profile?.applied.formal_mode).toBe('off')
    expect(verdict.dynamic_profile?.applied.l2_policy).toBe('off')
    expect(verdict.dynamic_profile?.applied.suppress_confidence_wording).toBe(true)
    expect(verdict.l2_review?.status).toBe('OFF')
    expect(verdict.formal_verification).toBeUndefined()
    expect(verdict.blocking_issues.some(i => i.rule_id === 'CL402')).toBe(false)
    expect(verdict.non_blocking_issues.some(i => i.rule_id === 'CL402')).toBe(false)
  })

  test('carbon never disables core anti-confabulation gates (TW206 zero tests ran)', async () => {
    const verdict = await Seal.review({
      artifact_type: 'code_diff',
      spec: 'Clean helper refactor',
      output: 'Refactored src/helper.ts cleanly.',
      evidence: {
        diff: [
          'diff --git a/src/helper.ts b/src/helper.ts',
          '--- a/src/helper.ts',
          '+++ b/src/helper.ts',
          '@@ -1,2 +1,3 @@',
          ' export const ok = true',
          '+export const v = 2',
        ].join('\n'),
        test_log: '0 tests ran across 1 file',
        build_log: '',
      },
    }, { profile: 'carbon' })

    expect(verdict.dynamic_profile?.resolved).toBe('carbon')
    expect(verdict.verdict).toBe('BLOCK')
    expect(verdict.blocking_issues.some(i => i.rule_id === 'TW206')).toBe(true)
  })

  test('auto escalates to helium on stateful diff without gdp: law and fails with FM-005', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'seal-profile-'))
    try {
      const target = join(dir, 'quota.ts')
      writeFileSync(target, [
        'export function spendQuota(balance: number, amount: number): number {',
        '  if (amount > balance) return balance',
        '  return balance - amount',
        '}',
      ].join('\n'))

      const verdict = await Seal.review({
        artifact_type: 'code_diff',
        spec: 'Enforce balance check before quota spend',
        output: 'Updated spendQuota balance guard.',
        evidence: {
          diff: [
            'diff --git a/quota.ts b/quota.ts',
            '--- a/quota.ts',
            '+++ b/quota.ts',
            '@@ -1,3 +1,4 @@',
            '+export function spendQuota(balance: number, amount: number): number {',
            '+  if (amount > balance) return balance',
            '+  return balance - amount',
            '+}',
          ].join('\n'),
          test_log: 'PASS quota.test.ts (2 pass, 0 fail)',
          build_log: 'build ok',
        },
        context: { scope_files: ['quota.ts'] },
      }, {
        profile: 'auto',
        formal: { cwd: dir, files: [target] },
      })

      expect(verdict.dynamic_profile?.resolved).toBe('helium')
      expect(verdict.dynamic_profile?.signals.stateful_detected).toBe(true)
      expect(verdict.dynamic_profile?.applied.formal_mode).toBe('required')
      expect(verdict.verdict).toBe('ESCALATE_TO_REVIEWER')
      expect(verdict.blocking_issues.some(i => i.rule_id === 'FM-005')).toBe(true)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test('auto resolves to neon for standard bugfix non-stateful non-HIGH diff', async () => {
    const verdict = await Seal.review({
      artifact_type: 'code_diff',
      spec: 'Fix string trim bug in formatter',
      output: 'Fixed trailing whitespace trim bug in formatTitle.',
      evidence: {
        diff: [
          'diff --git a/src/format.ts b/src/format.ts',
          '--- a/src/format.ts',
          '+++ b/src/format.ts',
          '@@ -1,2 +1,2 @@',
          '-export const formatTitle = (s: string) => s',
          '+export const formatTitle = (s: string) => s.trim()',
        ].join('\n'),
        test_log: 'PASS format.test.ts: trims whitespace and rejects empty input (2 pass, 0 fail)',
        build_log: 'ok',
      },
    }, { profile: 'auto' })

    expect(verdict.dynamic_profile?.resolved).toBe('neon')
    expect(verdict.dynamic_profile?.applied.formal_mode).toBe('auto')
    expect(verdict.verdict).toBe('PASS')
  })

  test('CLI parseArgs accepts --profile and rejects invalid profile values', () => {
    const valid = parseArgs(['code', 'foo.ts', '--profile', 'carbon'])
    expect(valid.errors).toEqual([])
    expect(valid.parsed['profile']).toBe('carbon')

    const invalid = parseArgs(['code', 'foo.ts', '--profile', 'plutonium'])
    expect(invalid.errors.length).toBe(1)
    expect(invalid.errors[0]).toContain('--profile must be one of:')
  })

  test('HIGH risk stateful diff enforces required formal and L2 floors under carbon and neon overrides', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'seal-profile-floor-'))
    try {
      const target = join(dir, 'auth-quota.ts')
      writeFileSync(target, 'export function checkQuota(quota: number, token: string) { return Boolean(token && quota > 0) }\n')
      let llmCalls = 0
      Seal.withLLM({
        name: 'fake-llm',
        review: async () => {
          llmCalls++
          return { suspected_issues: [], missing_requirements: [], possible_edge_cases: [], evidence_gaps: [], risk_guess: 'HIGH', confidence: 0.9 }
        },
      })
      try {
        for (const prof of ['carbon', 'neon', 'auto'] as const) {
          const verdict = await Seal.review({
            artifact_type: 'code_diff',
            spec: 'Check token and quota bounds',
            output: 'Updated auth quota check.',
            evidence: {
              diff: [
                'diff --git a/auth-quota.ts b/auth-quota.ts',
                '--- a/auth-quota.ts',
                '+++ b/auth-quota.ts',
                '@@ -1 +1 @@',
                '-export const ok = true',
                '+export function checkQuota(quota: number, token: string) { return Boolean(token && quota > 0) }',
              ].join('\n'),
              test_log: '2 pass, 0 fail',
              build_log: 'tsc 0 errors',
            },
            context: { scope_files: ['auth-quota.ts'] },
          }, {
            profile: prof,
            formal: { cwd: dir, files: [target] },
          })
          expect(verdict.risk_level).toBe('HIGH')
          expect(verdict.dynamic_profile?.applied.formal_mode).toBe('required')
          expect(verdict.dynamic_profile?.applied.l2_policy).toBe('required')
          expect(verdict.l2_review?.status).toBe('COMPLETED')
        }
        expect(llmCalls).toBe(3)
      } finally {
        Seal.withLLM(null)
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test('docs-only change with configured --llm keeps L2 optional rather than silently turning it off', async () => {
    let called = 0
    Seal.withLLM({
      name: 'docs-llm',
      review: async () => {
        called++
        return { suspected_issues: [], missing_requirements: [], possible_edge_cases: [], evidence_gaps: [], risk_guess: 'LOW', confidence: 0.95 }
      },
    })
    try {
      const verdict = await Seal.review({
        artifact_type: 'code_diff',
        spec: 'Docs update',
        output: 'Updated docs/security.md.',
        evidence: {
          diff: 'diff --git a/docs/security.md b/docs/security.md\n--- a/docs/security.md\n+++ b/docs/security.md\n@@ -1 +1,2 @@\n # Security\n+Admins note debug port.',
          test_log: '',
          build_log: '',
        },
      }, { profile: 'auto' })
      expect(verdict.dynamic_profile?.resolved).toBe('carbon')
      expect(verdict.dynamic_profile?.applied.l2_policy).toBe('optional')
      expect(verdict.l2_review?.status).toBe('COMPLETED')
      expect(called).toBe(1)
    } finally {
      Seal.withLLM(null)
    }
  })
})
