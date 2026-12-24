import { describe, expect, test } from 'bun:test'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import * as api from '../../src/index.js'

const claim = (id: string, section = 'VERIFY', task = 'item') => ({
  id, section, task, text: 'Export all rows in order',
  checks: [{ by: 'MACHINE', command: 'test-export' }],
  ...(section === 'FAILS' ? { condition: 'Disk is full' } : {}),
})
const goal = (claims: unknown[] = [], extra = {}) => ({ sealPlanVersion: 1, goalId: 'g', feature: 'Export', claims, ...extra })
const part = (claims: unknown[] = [], extra = {}) => goal(claims, { part: 'csv', ...extra })
const review = (plan: unknown, parent?: unknown) => api.reviewForgePlan(plan, parent)
const rules = (result: ReturnType<typeof review>) => result.deterministic_findings.map(issue => issue.rule_id)

describe('Forge plan review', () => {
  test('Review Forge JSON via CLI', () => {
    const dir = mkdtempSync(join(tmpdir(), 'seal-plan-'))
    try {
      const input = join(dir, 'input.json')
      const parent = join(dir, 'parent.json')
      const child = part([{ ...claim('local'), covers: ['v1'] }])
      const root = goal([claim('v1')])
      writeFileSync(input, JSON.stringify(child))
      writeFileSync(parent, JSON.stringify(root))
      const args = ['dist/cli.js', 'plan', input, '--plan-format', 'forge', '--parent-plan', parent, '--json']
      const run = (...extra: string[]) => spawnSync('node', [...args, ...extra], { encoding: 'utf8' })
      const first = run()
      expect(first.status).toBe(0)
      expect(JSON.parse(first.stdout)).toEqual(review(child, root))
      expect(first.stdout).toBe(run().stdout)
      expect(run('--llm').status).toBe(2)
      writeFileSync(input, JSON.stringify(part([claim('local')])))
      const blocked = run()
      expect(blocked.status).toBe(1)
      expect(JSON.parse(blocked.stdout).verdict).toBe('BLOCK')
      for (const bad of ['{', JSON.stringify({ ...child, claims: null })]) {
        writeFileSync(input, bad)
        const failed = run()
        expect(failed.status).toBe(2)
        expect(failed.stdout).toBe('')
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  test('Omit required parent coverage', () => {
    const root = goal([claim('v1'), claim('f1', 'FAILS', 'other'), claim('v2', 'VERIFY', 'elsewhere')])
    const child = part([{ ...claim('local'), covers: ['v1'] }], { refines: ['f1'] })
    const result = review(child, root)
    expect(result.verdict).toBe('BLOCK')
    expect(result.blocking_issues.map(i => i.criterion_ref)).toEqual(['f1'])
    expect(review(part([claim('local')]), root).blocking_issues.map(i => i.criterion_ref)).toEqual(['v1'])
    expect(() => review(part([{ ...claim('local'), covers: ['absent'] }]), root)).toThrow(/absent/)
    expect(() => review(child)).toThrow(/parent/)
    const failureRoot = goal([{ ...claim('f1', 'FAILS', 'other'), text: 'Original remains intact' }])
    const linked = { refines: ['f1'], tasks: ['other'] }
    expect(review(part([{ ...claim('local'), covers: ['f1'] }], linked), failureRoot).verdict).toBe('ESCALATE_TO_REVIEWER')
    expect(review(part([{ ...claim('local', 'FAILS'), covers: ['f1'], text: 'Unrelated result' }], linked), failureRoot).verdict).toBe('ESCALATE_TO_REVIEWER')
    expect(review(part([{ ...claim('local', 'FAILS'), covers: ['f1'], text: 'Original remains intact', condition: 'Other failure' }], linked), failureRoot).verdict).toBe('ESCALATE_TO_REVIEWER')
    expect(review(part([{ ...claim('local', 'FAILS'), covers: ['f1'], text: 'Original remains intact' }], linked), failureRoot).verdict).toBe('PASS')
  })

  test('Weaken inherited preservation', () => {
    const root = goal([
      { ...claim('p1', 'PRESERVE'), constraint: { target: 'schema', kind: 'read_only' } },
      { ...claim('p2', 'PRESERVE'), constraint: { target: 'report', kind: 'required' } },
      { ...claim('p3', 'PRESERVE'), constraint: { target: 'profile', kind: 'only', allowed: ['safe'] } },
    ])
    const child = part([claim('local')], {
      needs: [{ id: 'n1', kind: 'WRITE', target: 'schema', task: 'item', text: 'Write schema' }],
      effects: [{ kind: 'remove', target: 'report' }, { kind: 'use', target: 'profile', value: 'wide' }],
    })
    expect(review(child, root).blocking_issues.map(i => i.criterion_ref)).toEqual(['p1', 'p2', 'p3'])
    expect(review(part([claim('local')], { effects: [] }), root).verdict).toBe('PASS')
    for (const effect of [{ kind: 'write', target: 'profile' }, { kind: 'remove', target: 'profile' }]) {
      expect(review(part([], { effects: [effect] }), root).verdict).toBe('BLOCK')
    }
    expect(review(part([], { effects: [], needs: [{ id: 'n2', kind: 'TOOL_WRITE', target: 'profile', task: 'item' }] }), root).verdict).toBe('BLOCK')
    const widened = part([
      { ...claim('p-local', 'PRESERVE'), constraint: { target: 'profile', kind: 'only', allowed: ['safe', 'wide'] } },
    ], { effects: [] })
    expect(review(widened, root).blocking_issues.map(i => i.criterion_ref)).toEqual(['p3'])
    expect(review(part([claim('local')]), root).verdict).toBe('ESCALATE_TO_REVIEWER')
    expect(rules(review(part([], { effects: [] }), goal([claim('opaque', 'PRESERVE')])))).toContain('FP003')
    expect(() => review(part([], { effects: [{ kind: 'rotate', target: 'schema' }] }), root)).toThrow(/effects/)
  })

  test('Flag soft or circular checks', () => {
    const result = review(goal([
      { ...claim('soft'), text: 'Memory stays bounded', checks: [{ by: 'JUDGE' }] },
      { ...claim('self'), checks: [{ by: 'MACHINE', command: 'test-self', writtenBy: 'item' }] },
      { ...claim('observable'), checks: [{ by: 'OWNER' }], examples: ['File with one row -> exports one row'] },
      { ...claim('judge'), checks: [{ by: 'JUDGE', how: 'Compare exported row count with the input count' }] },
      { ...claim('missing'), checks: [{ by: 'MACHINE', command: '' }] },
    ]))
    expect(result.verdict).toBe('PASS_WITH_WARNINGS')
    expect(result.non_blocking_issues.map(i => [i.criterion_ref, i.rule_id])).toEqual([
      ['soft', 'FP004'], ['soft', 'FP005'], ['self', 'FP006'], ['self', 'FP005'],
      ['observable', 'FP005'], ['judge', 'FP005'], ['missing', 'FP004'], ['missing', 'FP005'],
    ])
  })

  test('Versioned contract distinguishes native Forge JSON', () => {
    const native = { goalId: 'g', feature: 'Export', claims: [claim('v1')], implement: [], decisions: [], needs: [], version: 1, part: null, tasks: [], refines: [] }
    const nativePart = { ...native, part: 'csv', claims: [claim('local')], tasks: ['item'], refines: ['v1'] }
    expect(review(nativePart, native).verdict).toBe('ESCALATE_TO_REVIEWER')
    expect(rules(review(nativePart, native))).toContain('FP008')
    expect(() => review({ ...native, sealPlanVersion: 2 })).toThrow(/sealPlanVersion/)
    expect(review({ ...native, sealPlanVersion: 1 }).verdict).toBe('PASS')
  })

  test('Child introduces a default', () => {
    const decision = { id: 'd1', question: 'Which delimiter?', default: 'comma', from: 'OWNER' }
    const root = goal([], { decisions: [decision] })
    expect(review(part([], { decisions: [decision] }), root).verdict).toBe('PASS')
    for (const changed of [{ ...decision, id: 'd2' }, { ...decision, default: 'tab' }, { ...decision, question: 'Escape which character?' }]) {
      const result = review(part([], { decisions: [changed] }), root)
      expect(result.verdict).toBe('ESCALATE_TO_REVIEWER')
      expect(result.blocking_issues.map(i => i.criterion_ref)).toEqual([changed.id])
    }
  })
})
