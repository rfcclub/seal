/**
 * Issue #59: a phrase the prose only names is not the author using it.
 *
 * "the phrase "safe to deploy" is matched by E003" names a claim; it does not make one. The claim
 * and wording rules (E001-E004, CL-B..CL-E) and CL402 skip a double-quoted phrase only when the
 * text around it shows it is being named:
 *
 * - a naming cue right before it, on the same line: "the word", "the phrase", "the fixture",
 *   "such as", "for example", "lists", "named", "called", ...;
 * - or the quoted phrase (or a list of them) starts a clause and the rest of that sentence names a
 *   Seal rule ("... stays a security claim checked by E003", "... are read by the CL-D rules").
 *
 * Anything else in quotes is read as the author's own words, so a claim cannot hide in quote marks
 * without a naming cue. What is set aside is listed in an advisory note, so a reviewer can check
 * that the text only names it. A BLOCK is never lowered: when the verdict without the skip is
 * BLOCK, that verdict stands. AX501 and RK-CRITICAL do not use this: a quoted or backticked command
 * can be an instruction ("run `rm -rf build/` first"), and their BLOCK stays for a human.
 */
import type { SealInput, SealIssue, SealVerdict } from '../types.js'
import type { CoreInternal } from './adjudicator.js'
import { stripCodeFences, isInFence } from '../detectors/claim-extractor.js'

export interface NamedSpan { start: number; end: number; text: string }

/** The rules a named phrase drops out of: the claim rules, the claim-wording rules and CL402. */
export const NAMED_RULES = ['E001', 'E002', 'E003', 'E004', 'CL-B01', 'CL-B02', 'CL-C01', 'CL-C02', 'CL-D01', 'CL-D02', 'CL-E01', 'CL-E02', 'CL402']

const QUOTE = /"([^"\n]{1,120})"|“([^”\n]{1,120})”/g
// Between two quotes of one list: a comma, "and", "or", a slash.
const LIST_GAP = /^\s*(?:,\s*(?:(?:and|or)\s+)?|\/\s*|(?:and|or)\s+)$/i
const CUE_BEFORE = /(?:\b(?:word|words|phrase|phrases|term|terms|string|strings|fixture|fixtures|wording|wordings|example|examples|sentence|sentences|text|hedge|hedges|pattern|patterns|literal|literals)|\bsuch\s+as|\bfor\s+example|\be\.g\.|\blists?|\blisted|\bnames?|\bnamed|\bcalled|\bquotes?|\bquoted|\bmatch(?:es)?|\bmatching)\s*[:,]?\s*$/i
// A clause start: the line start (after a list marker and a "Label:"), or a sentence end.
const CLAUSE_START = /(?:^|[.!?;]\s+)(?:[-*+]\s+|\d+[.)]\s+)?(?:[A-Za-z][\w -]{0,30}:\s+)?$/
// A Seal rule id: E003, CL402, CL-D02, CL-D, AX501, TW205, RK-HIGH.
const RULE_ID = /\b(?:E\d{3}|CL-?\d{3}|CL-[A-E](?:\d{2})?|AX\d{3}|TW\d{3}|RK-[A-Z]+)\b/

/** Double-quoted phrases in `output` that the text around them shows are named, not used. */
export function namedPhraseSpans(output: string): NamedSpan[] {
  const { fenceRanges } = stripCodeFences(output)
  const quotes: NamedSpan[] = []
  for (const m of output.matchAll(QUOTE)) {
    if (isInFence(m.index!, fenceRanges)) continue
    quotes.push({ start: m.index!, end: m.index! + m[0].length, text: m[0] })
  }
  // Group quotes that form one list on one line.
  const groups: NamedSpan[][] = []
  for (const q of quotes) {
    const last = groups[groups.length - 1]
    const prev = last?.[last.length - 1]
    if (prev && LIST_GAP.test(output.slice(prev.end, q.start))) last!.push(q)
    else groups.push([q])
  }
  const out: NamedSpan[] = []
  for (const g of groups) {
    const first = g[0]!
    const lineStart = output.lastIndexOf('\n', first.start - 1) + 1
    const before = output.slice(lineStart, first.start)
    let named = CUE_BEFORE.test(before)
    if (!named && CLAUSE_START.test(before)) {
      const after = output.slice(g[g.length - 1]!.end)
      const sentence = after.split(/\n|[.!?](?:\s|$)/)[0] ?? ''
      named = RULE_ID.test(sentence)
    }
    if (named) out.push(...g)
  }
  return out
}

const ruleCount = (v: SealVerdict): Map<string, number> => {
  const n = new Map<string, number>()
  for (const i of [...v.blocking_issues, ...v.non_blocking_issues]) {
    if (i.rule_id && NAMED_RULES.includes(i.rule_id)) n.set(i.rule_id, (n.get(i.rule_id) ?? 0) + 1)
  }
  return n
}

/**
 * Runs the review with named phrases set aside. Two passes when the output names a phrase: the
 * first without the skip, the second with it. A BLOCK from the first pass stands.
 */
export async function reviewWithNamedPhrases(
  input: SealInput,
  internal: CoreInternal,
  core: (input: SealInput, internal: CoreInternal) => Promise<SealVerdict>,
  record: (input: SealInput, verdict: SealVerdict) => void,
): Promise<SealVerdict> {
  const named = namedPhraseSpans(input.output)
  if (named.length === 0) return core(input, internal)
  const shared: CoreInternal = {
    ...internal,
    recordTrust: false,
    llmCache: internal.llmCache ?? { done: false, signals: null, failed: false },
    evidenceCache: internal.evidenceCache ?? new Map(),
  }
  const callerRecords = internal.recordTrust !== false
  const done = (v: SealVerdict): SealVerdict => { if (callerRecords) record(input, v); return v }
  const list = named.map(s => s.text).join(', ')

  const before = await core(input, shared)
  if (before.verdict === 'BLOCK') {
    before.advisory_notes.push(`Named phrases ${list} were not set aside: the verdict is BLOCK, which only a human can lower`)
    return done(before)
  }
  const spans = named.flatMap(s => NAMED_RULES.map(rule_id => ({ rule_id, start: s.start, end: s.end })))
  const after = await core(input, {
    ...shared,
    suppress: { riskLines: internal.suppress?.riskLines ?? [], spans: [...(internal.suppress?.spans ?? []), ...spans] },
  })
  const was = ruleCount(before)
  const now = ruleCount(after)
  const dropped = [...was].filter(([rule, n]) => (now.get(rule) ?? 0) < n).map(([rule]) => rule)
  if (dropped.length > 0) {
    after.advisory_notes.push(`Named, not used: ${list}. Set aside for ${dropped.join(', ')}; check that the text only names ${named.length === 1 ? 'it' : 'them'}`)
  }
  return done(after)
}
