/**
 * Review on #90: the transport and response handling the built-in OpenAI-compatible reviewers
 * share. Failures are LLMReviewerError (a code and an HTTP status, never the provider's body or
 * the model's text), and the parsed review is returned as the provider sent it: nothing is
 * filled in, defaulted or clamped here, so the core's validator sees the real response and an
 * invalid one cannot complete a required review.
 */
import { LLMReviewerError } from '../errors.js'

/** POSTs to the endpoint; a timeout and a transport failure become safe errors. */
export async function postCompletion(url: string, init: RequestInit, timeoutMs: number): Promise<Response> {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    return await fetch(url, { ...init, signal: controller.signal })
  } catch {
    throw new LLMReviewerError(controller.signal.aborted ? 'timeout' : 'network')
  } finally {
    clearTimeout(timer)
  }
}

/** The completion's JSON object, unnormalized. Throws LLMReviewerError when there is none. */
export async function readReviewerCompletion(response: Response): Promise<unknown> {
  if (!response.ok) {
    await response.body?.cancel().catch(() => {})
    throw new LLMReviewerError('http_error', response.status)
  }
  let data: unknown
  try { data = await response.json() } catch { throw new LLMReviewerError('invalid_response') }
  const content = (data as { choices?: Array<{ message?: { content?: unknown } }> } | null)?.choices?.[0]?.message?.content
  if (typeof content !== 'string' || content.trim() === '') throw new LLMReviewerError('no_content')
  // Thinking models may put a <think> block before the JSON.
  const stripped = content.replace(/<think>[\s\S]*?<\/think>/g, '').trim()
  let parsed: unknown
  try { parsed = JSON.parse(stripped) } catch {
    const m = stripped.match(/\{[\s\S]*\}/)
    if (!m) throw new LLMReviewerError('invalid_json')
    try { parsed = JSON.parse(m[0]) } catch { throw new LLMReviewerError('invalid_json') }
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) throw new LLMReviewerError('invalid_response')
  return parsed
}
