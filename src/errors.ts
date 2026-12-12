export class SealInputError extends Error {
  constructor(message: string, public field?: string) {
    super(message)
    this.name = 'SealInputError'
  }
}

/**
 * Review on #90: why a built-in LLM reviewer failed, as a code and an HTTP status only. The
 * message never holds the provider's response body or the model's text, because the verdict,
 * its JSON and the CLI output carry it.
 */
export type LLMReviewerErrorCode =
  | 'key_missing' | 'timeout' | 'network' | 'http_error' | 'no_content' | 'invalid_json' | 'invalid_response'

export class LLMReviewerError extends Error {
  constructor(public readonly code: LLMReviewerErrorCode, public readonly status?: number) {
    super(`LLM reviewer failed: ${code}${status !== undefined ? ` (HTTP ${status})` : ''}`)
    this.name = 'LLMReviewerError'
  }
}
