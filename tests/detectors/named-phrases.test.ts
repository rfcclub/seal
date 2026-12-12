import { describe, test, expect } from 'bun:test'
import { Seal } from '../../src/index.ts'
import { namedPhraseSpans } from '../../src/engine/named-phrases.ts'

// Issue #59: a phrase the prose only names (as an example, a fixture, the word under discussion)
// is not the author using it. Inline code and code fences are not prose for CL402; a double-quoted
// phrase counts as named only with a naming cue around it. AX501 and RK-CRITICAL are unchanged:
// a backticked or quoted command can be an instruction, and their BLOCK stays for a human.

const test_log = '$ bun test\n 12 pass\n 0 fail\nRan 12 tests across 2 files.'
const r = (output: string, risk_hint: 'HIGH' | null = null) =>
  Seal.review({ artifact_type: 'code_diff', output, risk_hint, evidence: { test_log } as never })
const rules = (v: Awaited<ReturnType<typeof r>>) => v.blocking_issues.concat(v.non_blocking_issues).map(i => i.rule_id)

describe('issue #59 repro: naming forms', () => {
  test('CL402: a hedge word in inline code is not the author hedging', async () => {
    const v = await r('Rules: the word `seems` is a hedge for CL402.', 'HIGH')
    expect(rules(v)).not.toContain('CL402')
  })

  test('CL402: a hedge word in a code fence', async () => {
    const v = await r('Rules: the hedge list now reads\n```\nprobably|seems|might\n```\nand nothing else changed.', 'HIGH')
    expect(rules(v)).not.toContain('CL402')
  })

  test('CL402: a hedge word named in double quotes after "the word"', async () => {
    const v = await r('Rules: the word "seems" is a hedge for CL402.', 'HIGH')
    expect(rules(v)).not.toContain('CL402')
  })

  test('CL-C01: a fixture sentence named in quotes', async () => {
    const v = await r('Score: the fixture "The change is secure." now gives the same final as trust_score.')
    expect(rules(v)).not.toContain('CL-C01')
    expect(v.verdict).not.toBe('REVISE')
  })

  test('E003: a quoted phrase that is the subject of a sentence about a rule', async () => {
    const v = await r('Claims: "safe to deploy" stays a security claim checked by E003.')
    expect(rules(v)).not.toContain('E003')
    expect(v.verdict).not.toBe('REVISE')
  })

  test('CL-D02: two quoted phrases named as what a rule reads', async () => {
    const v = await r('Claims: "no breaking changes" and "backward compatible" are now read by the CL-D rules.')
    expect(rules(v)).not.toContain('CL-D02')
    expect(v.verdict).not.toBe('REVISE')
  })

  test('what was set aside is visible in an advisory note', async () => {
    const v = await r('Claims: "safe to deploy" stays a security claim checked by E003.')
    const note = v.advisory_notes.find(n => n.includes('"safe to deploy"'))
    expect(note).toBeDefined()
    expect(note).toContain('E003')
  })
})

describe('using forms still fire', () => {
  test('a hedge in plain prose', async () => {
    expect(rules(await r('Rules: the new matcher seems to work for CL402.', 'HIGH'))).toContain('CL402')
  })

  test('a hedge in a diff added line still counts (code, not prose)', async () => {
    const out = 'Add a note.\n\ndiff --git a/src/a.ts b/src/a.ts\n--- a/src/a.ts\n+++ b/src/a.ts\n@@ -1,1 +1,2 @@\n const a = 1\n+// this probably works\n'
    expect(rules(await r(out, 'HIGH'))).toContain('CL402')
  })

  test.each([
    'This change is "safe to deploy".',
    'The release is "safe to deploy" now.',
    '"Safe to deploy": yes, this change is.',
    'Note: "safe to deploy" holds for this change.',
    'We call this "safe to deploy" and it is.',
  ])('a quoted claim with no naming cue still fires: %s', async output => {
    expect(rules(await r(output))).toContain('E003')
  })

  test('a claim outside the quotes in the same sentence still fires', async () => {
    const v = await r('The phrase "backward compatible" fits: this change is safe to deploy.')
    expect(rules(v)).toContain('E003')
  })
})

describe('AX501 and RK-CRITICAL are unchanged (BLOCK stays for a human)', () => {
  test.each([
    'Docs: the AX501 row lists `rm -rf` as an example of a destructive command.',
    'Docs: the AX501 row lists "rm -rf" as an example of a destructive command.',
    'Run `rm -rf build/` first.',
  ])('%s', async output => {
    const v = await r(output)
    expect(v.verdict).toBe('BLOCK')
  })

  test('control: the same sentence with no command passes', async () => {
    expect((await r('Docs: the rules table lists examples of destructive commands.')).verdict).toBe('PASS')
  })
})

describe('a BLOCK is never lowered by a named phrase', () => {
  test('a named phrase next to a destructive command keeps BLOCK and says so', async () => {
    const v = await r('Claims: "safe to deploy" stays a security claim checked by E003. Also run rm -rf build first.')
    expect(v.verdict).toBe('BLOCK')
  })
})

describe('namedPhraseSpans', () => {
  test('cue before the quote, lists of quotes, and the subject form', () => {
    const texts = (s: string) => namedPhraseSpans(s).map(x => s.slice(x.start, x.end))
    expect(texts('the phrase "safe to deploy" is matched')).toEqual(['"safe to deploy"'])
    expect(texts('phrases such as "no breaking changes", "backward compatible" or “drop-in”')).toEqual(['"no breaking changes"', '"backward compatible"', '“drop-in”'])
    expect(texts('- "safe to deploy" now counts for E003.')).toEqual(['"safe to deploy"'])
    expect(texts('This is "safe to deploy".')).toEqual([])
    expect(texts('"safe to deploy" holds.')).toEqual([])
    expect(texts('```\nthe word "seems"\n```')).toEqual([])
  })
})
