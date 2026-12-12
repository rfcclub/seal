/**
 * Review on #90. The built-in reviewers must not turn an invalid provider response into a
 * completed review, and the verdict must not carry the provider's raw error text.
 */
import { describe, it, expect, afterEach } from 'bun:test'
import { mkdtempSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { fileURLToPath } from 'url'
import { Seal } from '../../src/index.ts'
import { GenericLLMReviewer } from '../../src/adapters/generic-llm-reviewer.ts'
import { GenericOpenAIProvider } from '../../src/adapters/openai-provider.ts'
import { LLMReviewerError } from '../../src/errors.ts'

const MARKER = 'PROVIDER-SECRET-MARKER-7731'
const realFetch = globalThis.fetch
afterEach(() => { globalThis.fetch = realFetch; Seal.withLLM(null) })

function respond(status: number, body: string) {
  globalThis.fetch = (async () => new Response(body, { status })) as any
}
const completion = (content: unknown) => JSON.stringify({ choices: [{ message: { content } }] })
const valid = (over: Record<string, unknown> = {}) => JSON.stringify({
  suspected_issues: [], missing_requirements: [], possible_edge_cases: [], evidence_gaps: [],
  risk_guess: 'LOW', confidence: 0.9, ...over,
})

const input = {
  artifact_type: 'llm_response' as const,
  output: 'The function returns the sum of the two numbers. Tested with 2 + 3 = 5.',
}

async function review(policy: 'optional' | 'required') {
  Seal.withLLM(new GenericLLMReviewer({ baseUrl: 'http://reviewer.test/v1', model: 'm' }))
  return Seal.review(input as any, { l2Policy: policy })
}
const hasL2Req = (v: any) => [...(v.blocking_issues ?? []), ...(v.warnings ?? []), ...(v.issues ?? [])]
  .some((i: any) => i.rule_id === 'L2REQ') || JSON.stringify(v).includes('"L2REQ"')

describe('built-in reviewer: invalid provider responses never complete a required review', () => {
  const invalid: Array<[string, string]> = [
    ['no completion at all', JSON.stringify({ choices: [] })],
    ['empty content', completion('')],
    ['an empty object', completion('{}')],
    ['a list that is text', completion(valid({ suspected_issues: 'looks wrong' }))],
    ['a list item that is not text', completion(valid({ evidence_gaps: [42] }))],
    ['an unknown risk', completion(valid({ risk_guess: 'SEVERE' }))],
    ['confidence out of range', completion(valid({ confidence: 7 }))],
    ['a missing confidence', completion(JSON.stringify({ suspected_issues: [], missing_requirements: [], possible_edge_cases: [], evidence_gaps: [], risk_guess: 'LOW' }))],
    ['JSON that is not an object', completion('[1, 2]')],
  ]
  for (const [what, body] of invalid) {
    it(`${what}: FAILED with L2REQ`, async () => {
      respond(200, body)
      const v: any = await review('required')
      expect(v.l2_review.status).toBe('FAILED')
      expect(hasL2Req(v)).toBe(true)
      expect(v.verdict).not.toBe('PASS')
      expect(v.verdict).not.toBe('PASS_WITH_WARNINGS')
    })
  }

  it('an explicitly valid empty review completes, with no L2REQ', async () => {
    respond(200, completion(valid()))
    const v: any = await review('required')
    expect(v.l2_review.status).toBe('COMPLETED')
    expect(v.l2_review.findings).toBe(0)
    expect(hasL2Req(v)).toBe(false)
  })

  it('a review wrapped in a thinking block still completes', async () => {
    respond(200, completion(`<think>hmm</think>${valid()}`))
    const v: any = await review('required')
    expect(v.l2_review.status).toBe('COMPLETED')
  })

  it('the provider adapter rejects the same invalid responses', async () => {
    Seal.withLLM(new GenericOpenAIProvider({ baseUrl: 'http://reviewer.test/v1', model: 'm', apiKey: '' }))
    respond(200, completion('{}'))
    const v: any = await Seal.review(input as any, { l2Policy: 'required' })
    expect(v.l2_review.status).toBe('FAILED')
    expect(hasL2Req(v)).toBe(true)
  })
})

describe('provider error text stays out of the verdict', () => {
  const failures: Array<[string, () => void, string, number | undefined]> = [
    ['an HTTP error body', () => respond(500, `upstream says ${MARKER}`), 'http_error', 500],
    ['invalid JSON content', () => respond(200, completion(`not json ${MARKER}`)), 'invalid_json', undefined],
    ['a network error message', () => { globalThis.fetch = (async () => { throw new TypeError(`connect failed ${MARKER}`) }) as any }, 'network', undefined],
  ]
  for (const [what, setup, code, status] of failures) {
    for (const policy of ['optional', 'required'] as const) {
      it(`${what} (${policy}): safe code and status only`, async () => {
        setup()
        const v: any = await review(policy)
        expect(v.l2_review.status).toBe('FAILED')
        expect(v.l2_review.error_code).toBe(code)
        if (status !== undefined) expect(v.l2_review.http_status).toBe(status)
        expect(JSON.stringify(v)).not.toContain(MARKER)
      })
    }
  }

  it('an error thrown by a custom adapter is not copied into the verdict', async () => {
    Seal.withLLM({ review: async () => { throw new Error(`custom adapter says ${MARKER}`) } } as any)
    const v: any = await Seal.review(input as any, { l2Policy: 'required' })
    expect(v.l2_review.status).toBe('FAILED')
    expect(v.l2_review.error_code).toBe('reviewer_error')
    expect(JSON.stringify(v)).not.toContain(MARKER)
  })

  // Review on #91: the typed error's message is mutable, so it is never copied either.
  it('a custom adapter throwing LLMReviewerError with extra text keeps only the code and status', async () => {
    const changed = new LLMReviewerError('http_error', 502)
    changed.message += ` upstream body: ${MARKER}`
    const badStatus = Object.assign(new LLMReviewerError('timeout'), { status: MARKER as any })
    const badCode = Object.assign(new LLMReviewerError('network'), { code: MARKER as any })
    const cases: Array<[Error, Record<string, unknown>]> = [
      [changed, { error_code: 'http_error', http_status: 502, error: 'LLM reviewer failed: http_error (HTTP 502)' }],
      [badStatus, { error_code: 'timeout', error: 'LLM reviewer failed: timeout' }],
      [badCode, { error_code: 'reviewer_error' }],
    ]
    for (const [err, want] of cases) {
      for (const policy of ['optional', 'required'] as const) {
        Seal.withLLM({ review: async () => { throw err } } as any)
        const v: any = await Seal.review(input as any, { l2Policy: policy })
        expect(v.l2_review).toMatchObject({ status: 'FAILED', ...want })
        expect(JSON.stringify(v)).not.toContain(MARKER)
        if (want.http_status === undefined) expect(v.l2_review.http_status).toBeUndefined()
      }
    }
  })

  it('LLMReviewerError messages carry only the code and status', () => {
    const e = new LLMReviewerError('http_error', 503)
    expect(e.message).toBe('LLM reviewer failed: http_error (HTTP 503)')
    expect(e.code).toBe('http_error')
    expect(e.status).toBe(503)
  })

  it('CLI: neither the JSON nor the text output shows the provider error body', async () => {
    const server = Bun.serve({ port: 0, fetch: () => new Response(`upstream says ${MARKER}`, { status: 502 }) })
    try {
      const dir = mkdtempSync(join(tmpdir(), 'seal-l2-'))
      const f = join(dir, 'out.md')
      writeFileSync(f, input.output)
      const cli = fileURLToPath(new URL('../../dist/cli.js', import.meta.url))
      const base = ['review', f, '--llm', '--llm-base-url', `http://127.0.0.1:${server.port}/v1`, '--llm-model', 'm', '--llm-policy', 'required']
      for (const extra of [['--json'], []]) {
        const p = Bun.spawn(['node', cli, ...base, ...extra], { stdout: 'pipe', stderr: 'pipe' })
        const [out, err] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text()])
        await p.exited
        expect(out + err).toContain('http_error')
        expect(out + err).not.toContain(MARKER)
      }
    } finally {
      server.stop(true)
    }
  })
})
