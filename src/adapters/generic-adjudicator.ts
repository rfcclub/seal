/**
 * Issue #63: an OpenAI-compatible adjudicator, provider-neutral like createReviewer. There is no
 * built-in provider, base URL, model or key variable: the caller supplies them.
 *
 *   Seal.withAdjudicator(createAdjudicator({ baseUrl: 'https://gateway.example/v1', model: 'my-model', apiKeyEnv: 'MY_LLM_KEY' }))
 *
 * The answer is only a proposal. Seal checks every dismissal and raise before it uses one
 * (engine/adjudicator.ts). A dismissal answers one rule at one place, and by default it is advice
 * only; a wrong or manipulated answer can at most set aside, under applyDismissals, one hit of a
 * rule Seal can bind to a quoted mention, a comment or a test fixture.
 */
import type { AdjudicationRequest, AdjudicatorAdapter, AdjudicatorDecision } from '../engine/adjudicator.js'
import { wrapUntrustedClaim, UNTRUSTED_CLAIM_PREAMBLE } from './sanitize-claim-input.js'

const MAX_TEXT = 60_000

export const ADJUDICATOR_SYSTEM_PROMPT = `You are the adjudicator of Seal, a quality gate for AI-written changes.

Deterministic rules matched words in the author's text and diff. Decide, for each flag, whether the rule hit something real.

A dismissal answers one flag: give its rule_id, the exact line and the reason. Seal accepts only these pairs:
- reason "mention" for the claim rules E001, E002, E003, E004 and the wording rules CL-B01, CL-C01, CL-D01, CL-D02, CL-E01;
- reason "comment" or "fixture" for TW205 (an added line that set the auth risk flag).
Dismissals of any other rule are recorded and ignored.

Dismiss only when one of these is true:
- "mention": in the author's prose, the phrase is only named as an example, a quoted fixture or the subject of discussion, and it sits inside backticks or double quotes on that line. A quoted phrase that is an instruction or a claim ("run \`rm -rf build/\`", "this is \\"safe to deploy\\"") is USED, not mentioned: do not dismiss it.
- "comment": the added diff line is only a comment and changes no behaviour.
- "fixture": the added line is in a test file and is test data (a string or sample input), not test logic that exercises the risky behaviour.

Raise an added line of a source file (not a test, not docs) when it handles credentials, secrets, tokens, sessions, permissions, grants or access control, even if no rule fired.

Copy each line exactly as it appears (without the leading + of a diff line). When in doubt, do not dismiss.

Return ONLY JSON:
{"dismiss":[{"flag_id":"F1","rule_id":"...","line":"...","phrase":"...","reason":"mention|comment|fixture"}],"raise":[{"line":"...","reason":"..."}]}

${UNTRUSTED_CLAIM_PREAMBLE}`

export function buildAdjudicationMessage(req: AdjudicationRequest): string {
  const cut = (t: string) => (t.length > MAX_TEXT ? `${t.slice(0, MAX_TEXT)}\n[cut at ${MAX_TEXT} characters]` : t)
  const parts: string[] = []
  parts.push(`=== OUTPUT (${req.input.artifact_type}) ===\n${wrapUntrustedClaim(cut(req.input.output))}`)
  if (req.input.evidence.diff) parts.push(`=== DIFF ===\n${wrapUntrustedClaim(cut(req.input.evidence.diff))}`)
  const flags = req.flags.map(f => `- ${f.id} [${f.rule_id}] ${f.severity}${f.is_blocking ? ' blocking' : ''}: ${wrapUntrustedClaim(f.evidence)}`)
  parts.push(`=== FLAGS ===\n${flags.length ? flags.join('\n') : '(none)'}`)
  parts.push(`=== CURRENT VERDICT ===\n${req.verdict}, risk ${req.risk_level}`)
  return parts.join('\n\n')
}

export interface AdjudicatorOptions {
  baseUrl: string
  model: string
  apiKey?: string
  apiKeyEnv?: string
  timeoutMs?: number
}

export function createAdjudicator(opts: AdjudicatorOptions): AdjudicatorAdapter {
  if (!opts?.baseUrl) throw new Error('adjudicator needs baseUrl; there is no default provider')
  if (!opts.model) throw new Error('adjudicator needs model; there is no default model')
  const baseUrl = opts.baseUrl.replace(/\/+$/, '')
  const apiKeyEnv = opts.apiKeyEnv ?? ''
  const timeoutMs = opts.timeoutMs ?? 30_000
  return {
    async adjudicate(req: AdjudicationRequest): Promise<AdjudicatorDecision> {
      // The key is only the literal apiKey or the variable named by apiKeyEnv, read at call time.
      const apiKey = opts.apiKey ?? (apiKeyEnv ? (process.env[apiKeyEnv] ?? '') : '')
      if (apiKeyEnv && !apiKey) throw new Error(`adjudicator not called: ${apiKeyEnv} is not set`)
      const controller = new AbortController()
      const timer = setTimeout(() => controller.abort(), timeoutMs)
      // The timer covers the request and reading the body, so a stalled body cannot hang the review.
      try {
        const response = await fetch(`${baseUrl}/chat/completions`, {
          signal: controller.signal,
          method: 'POST',
          headers: { 'Content-Type': 'application/json', ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {}) },
          body: JSON.stringify({
            model: opts.model,
            messages: [
              { role: 'system', content: ADJUDICATOR_SYSTEM_PROMPT },
              { role: 'user', content: buildAdjudicationMessage(req) },
            ],
            response_format: { type: 'json_object' },
            temperature: 0,
            max_tokens: 2048,
          }),
        })
        if (!response.ok) throw new Error(`adjudicator ${opts.model} error ${response.status}`)
        const data = await response.json() as { choices?: Array<{ message?: { content?: string } }> }
        const raw = (data.choices?.[0]?.message?.content ?? '').replace(/<think>[\s\S]*?<\/think>/g, '')
        const m = raw.match(/\{[\s\S]*\}/)
        if (!m) throw new Error('adjudicator returned no JSON object')
        try { return JSON.parse(m[0]) as AdjudicatorDecision }
        catch { throw new Error('adjudicator returned invalid JSON') }
      } finally {
        clearTimeout(timer)
      }
    },
  }
}
