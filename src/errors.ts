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
export const LLM_REVIEWER_ERROR_CODES = ['key_missing', 'timeout', 'network', 'http_error', 'no_content', 'invalid_json', 'invalid_response'] as const
export type LLMReviewerErrorCode = typeof LLM_REVIEWER_ERROR_CODES[number]

/** Seal's wording for a reviewer failure, built only from an allowed code and a valid status. */
export function llmReviewerErrorMessage(code: LLMReviewerErrorCode, status?: number): string {
  return `LLM reviewer failed: ${code}${status !== undefined ? ` (HTTP ${status})` : ''}`
}

export class LLMReviewerError extends Error {
  constructor(public readonly code: LLMReviewerErrorCode, public readonly status?: number) {
    super(llmReviewerErrorMessage(code, status))
    this.name = 'LLMReviewerError'
  }
}
