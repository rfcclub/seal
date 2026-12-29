#!/usr/bin/env node
import { Seal, reviewForgePlan } from './index.js'
import { assuranceLine } from './assurance/assurance.js'
import { ArtifactType, RiskLevel } from './types.js'
import { VERSION } from './version.js'
import { VALID_ARTIFACT_TYPES, VALID_RISK_LEVELS } from './engine/input-normalizer.js'
import { L2_POLICIES, type L2Policy } from './engine/l2-policy.js'
import { DYNAMIC_PROFILES, type DynamicProfile } from './engine/dynamic-profile.js'
import type { FormalReviewMode } from './formal/auto.js'
import { readFileSync, existsSync, realpathSync, statSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

// NO_COLOR set to any non-empty value turns colour off (https://no-color.org).
const COLOR = !process.env.NO_COLOR
const ansi = (code: string) => (COLOR ? `\x1b[${code}m` : '')
const BOLD = ansi('1')
const DIM = ansi('2')
const RED = ansi('31')
const GREEN = ansi('32')
const YELLOW = ansi('33')
const CYAN = ansi('36')
const RESET = ansi('0')

// True when this file is the program being run (node dist/cli.js, the npm bin symlink, bun).
// import.meta.main is not defined on Node 22.17 and older, 23.x and 24.0-24.1, which made the
// command exit 0 silently there, so compare the entry path instead.
function isEntryPoint(): boolean {
  const entry = process.argv[1]
  if (!entry) return false
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url))
  } catch {
    return false
  }
}

function colorForVerdict(v: string): string {
  if (v === 'PASS') return GREEN
  if (v === 'PASS_WITH_WARNINGS') return YELLOW
  return RED
}

function usage(code = 2): never {
  console.log(`
${BOLD}seal${RESET} v${VERSION} — AI quality gate

${BOLD}USAGE${RESET}
  seal <command> [options]

${BOLD}COMMANDS${RESET}
  ${CYAN}code${RESET}     <file>       Review code output / diff (default mode)
  ${CYAN}plan${RESET}     <file>       Review plan, design, or spec (plan_review mode)
  ${CYAN}review${RESET}   <file>       Review with full control over artifact type
  ${CYAN}formal${RESET}   <evidence>   Judge formal-verification evidence (--policy <file>, see docs/formal-verification.md)

${BOLD}OPTIONS${RESET}
  --llm                        Enable the LLM reviewer (any OpenAI-compatible endpoint; no default provider)
  --llm-base-url <url>         Endpoint base URL (or SEAL_LLM_BASE_URL)
  --llm-model <name>           Model name (or SEAL_LLM_MODEL)
  --llm-key-env <VAR>          Name of the env var holding the API key (or SEAL_LLM_KEY_ENV); omit for no key
  --llm-mode <always|auto>     always (default) or auto (call the reviewer only when the heuristic result is ambiguous)
  --llm-policy <off|optional|required>
                               optional (default): reviewer findings are advisory; required: the review must
                               complete and its MEDIUM+ findings escalate; off: never call the reviewer
  --spec <file>                Spec file for compliance check
  --plan-format forge          Review structured Forge JSON instead of prose
  --parent-plan <file>          Parent Forge plan JSON, required for a part
  --locked-criteria <file>     JSON file with locked acceptance criteria (plan_review)
  --risk <level>               Risk hint: low, medium, high, critical
  --agent-id <id>              Agent identifier for trust memory
  --json                       Raw JSON output (no formatting)
  --artifact-type <type>       Override: llm_response, code_diff, test_plan, design, migration, plan_review
  --formal <off|auto|required> Hybrid gdp-wired formal verification on annotated stateful files (auto for code/review)
  --negative-control-policy <file>  Operator policy outside the reviewed repository
  --formal-bin <path>          Override path to gdp-wired binary
  --formal-check-bin <path>    Override path to gdp-wired-check binary
  --formal-version <ver>       Pinned gdp-wired version string (default 0.73.0)
  --profile <off|auto|helium|neon|carbon>
                               Dynamic rigor profile adapting checks to risk & model tier (default: auto)

${BOLD}EXAMPLES${RESET}
  ${DIM}# Review with LLM reviewer${RESET}
  seal code src/auth.ts --llm --llm-base-url http://localhost:8080/v1 --llm-model local

  ${DIM}# Review a code change${RESET}
  seal code src/auth.ts --spec specs/auth.md

  ${DIM}# Review a plan/spec against locked criteria${RESET}
  seal plan spec.md --locked-criteria intent-criteria.json

  ${DIM}# Full control mode${RESET}
  seal review output.md --artifact-type plan_review --locked-criteria criteria.json
`)
  process.exit(code)
}

export function parseArgs(args: string[]) {
  const parsed: Record<string, string | boolean> = {}
  const errors: string[] = []
  let positional: string[] = []
  for (let i = 0; i < args.length; i++) {
    if (args[i].startsWith('--')) {
      const key = args[i].slice(2)
      if (key === 'json' || key === 'version' || key === 'help') { parsed[key] = true; continue }
      // --llm takes an optional value (provider name, or 'auto') — but must not swallow
      // the NEXT flag as its value when no provider was actually given (bare --llm).
      if (key === 'llm') {
        const next = args[i + 1]
        if (next !== undefined && !next.startsWith('--')) {
          parsed[key] = next
          i++
        } else {
          parsed[key] = true
        }
        continue
      }
      // Every other flag takes a value. A missing value, or a following flag, is an error:
      // the next flag is never consumed as the value.
      const next = args[i + 1]
      if (next === undefined || next.startsWith('--')) {
        errors.push(`--${key} needs a value`)
        parsed[key] = ''
        continue
      }
      parsed[key] = next
      i++
      // Values with a fixed set are checked here, so a bad one stops the run (exit 2)
      // before any file is read or anything is sent.
      if (key === 'risk') {
        const level = next.toUpperCase()
        if ((VALID_RISK_LEVELS as readonly string[]).includes(level)) parsed[key] = level
        else errors.push(`--risk must be one of: ${VALID_RISK_LEVELS.map(l => l.toLowerCase()).join(', ')}`)
      } else if (key === 'artifact-type' && !(VALID_ARTIFACT_TYPES as readonly string[]).includes(next)) {
        errors.push(`--artifact-type must be one of: ${VALID_ARTIFACT_TYPES.join(', ')}`)
      } else if (key === 'llm-policy' && !(L2_POLICIES as readonly string[]).includes(next)) {
        errors.push(`--llm-policy must be one of: ${L2_POLICIES.join(', ')}`)
      } else if (key === 'formal' && !['off', 'auto', 'required'].includes(next)) {
        errors.push('--formal must be one of: off, auto, required')
      } else if (key === 'profile' && !(DYNAMIC_PROFILES as readonly string[]).includes(next)) {
        errors.push(`--profile must be one of: ${DYNAMIC_PROFILES.join(', ')}`)
      }
    } else {
      positional.push(args[i])
    }
  }
  return { positional, parsed, errors }
}

/** An issue's line in the verdict box: "[RULE] evidence", or the evidence alone when it has no rule id. */
function issueLine(issue: { rule_id?: string; evidence: string }): string {
  return issue.rule_id ? `[${issue.rule_id}] ${issue.evidence}` : issue.evidence
}

function formatVerdict(v: any, json: boolean) {
  if (json) {
    console.log(JSON.stringify(v, null, 2))
    return
  }

  const c = colorForVerdict(v.verdict)
  const scoreBar = v.trust_score >= 90 ? '██████████' :
                   v.trust_score >= 70 ? '███████░░░' :
                   v.trust_score >= 50 ? '█████░░░░░' :
                   v.trust_score >= 30 ? '███░░░░░░░' : '█░░░░░░░░░'

  console.log(`\n${BOLD}┌─ Seal v${v.version} Verdict ──────────────────────┐${RESET}`)
  console.log(`${BOLD}│${RESET}  ${c}${BOLD}${v.verdict}${RESET}  ${DIM}(trust: ${v.trust_score})${RESET}  ${scoreBar}`)
  console.log(`${BOLD}│${RESET}  Risk: ${v.risk_level}${v.dynamic_profile ? `  ${DIM}(profile: ${v.dynamic_profile.resolved}${v.dynamic_profile.requested === 'auto' ? ' via auto' : ''})${RESET}` : ''}`)
  // Issue #22: say what the verdict rests on, so a PASS on pasted logs does not read like verified evidence.
  if (v.assurance) console.log(`${BOLD}│${RESET}  ${DIM}${assuranceLine(v.assurance)}${RESET}`)
  // Issue #23: say what happened to the LLM review when one was asked for or required.
  if (v.l2_review && (v.l2_review.status !== 'NOT_CONFIGURED' || v.l2_review.policy === 'required')) {
    const why = v.l2_review.skip_reason ?? v.l2_review.error
    console.log(`${BOLD}│${RESET}  ${DIM}L2 review: ${v.l2_review.status} (policy ${v.l2_review.policy})${why ? `: ${why}` : ''}${RESET}`)
  }
  console.log(`${BOLD}│${RESET}  ${v.summary}`)

  if (v.blocking_issues?.length > 0) {
    console.log(`${BOLD}│${RESET}`)
    console.log(`${BOLD}│${RESET}  ${RED}${BOLD}Blocking Issues:${RESET}`)
    for (const issue of v.blocking_issues) {
      console.log(`${BOLD}│${RESET}    ${RED}✗${RESET} ${issueLine(issue)}`)
    }
  }

  if (v.non_blocking_issues?.length > 0) {
    console.log(`${BOLD}│${RESET}`)
    console.log(`${BOLD}│${RESET}  ${YELLOW}Non-blocking:${RESET}`)
    for (const issue of v.non_blocking_issues) {
      console.log(`${BOLD}│${RESET}    ${YELLOW}⚠${RESET} ${issueLine(issue)}`)
    }
  }

  if (v.deterministic_findings?.length === 0 && v.blocking_issues?.length === 0) {
    console.log(`${BOLD}│${RESET}`)
    console.log(`${BOLD}│${RESET}  ${GREEN}✓${RESET} No issues found`)
  }

  console.log(`${BOLD}│${RESET}  ${DIM}Next: ${v.next_action}${RESET}`)
  console.log(`${BOLD}└────────────────────────────────────────────┘${RESET}`)
}

async function run(args: string[]) {
  const { positional, parsed, errors } = parseArgs(args)
  const cmd = positional[0]

  if (parsed['version'] || cmd === 'version' || cmd === '-v') { console.log(`seal v${VERSION}`); process.exit(0) }
  // An explicit help request is not an error; a missing command is.
  if (cmd === 'help' || cmd === '--help' || cmd === '-h' || (!cmd && parsed['help'] !== undefined)) usage(0)
  if (!cmd) usage()
  // Bad flag values stop the run before any file is read and before anything is sent.
  if (errors.length > 0) {
    console.error(`Error: ${errors.join('; ')}. Nothing was sent.`)
    process.exit(2)
  }

  if (cmd === 'formal') {
    const { runFormalCommand } = await import('./formal/cli.js')
    process.exit(runFormalCommand(positional.slice(1), parsed))
  }

  if (parsed['plan-format'] !== undefined || parsed['parent-plan'] !== undefined) {
    const allowed = new Set(['plan-format', 'parent-plan', 'json'])
    if (cmd !== 'plan' || parsed['plan-format'] !== 'forge' || positional.length !== 2 ||
        Object.keys(parsed).some(flag => !allowed.has(flag))) {
      console.error('Usage: seal plan <file> --plan-format forge [--parent-plan <file>] [--json]')
      process.exit(2)
    }
    try {
      const readPlan = (path: string): unknown => {
        if (!statSync(path).isFile()) throw new Error('Expected a Forge plan file')
        return JSON.parse(readFileSync(path, 'utf-8'))
      }
      const parent = parsed['parent-plan']
      const verdict = reviewForgePlan(readPlan(positional[1]), typeof parent === 'string' ? readPlan(parent) : undefined)
      if (parsed['json']) {
        console.log(JSON.stringify(verdict, null, 2))
      } else {
        console.log(`Forge plan verdict: ${verdict.verdict}`)
        for (const finding of verdict.deterministic_findings) console.log(issueLine(finding))
      }
      process.exit(verdict.blocking_issues.length === 0 ? 0 : 1)
    } catch (error) {
      console.error(`Error: ${error instanceof Error ? error.message : String(error)}`)
      process.exit(2)
    }
  }

  // Wire LLM reviewer if --llm flag is present
  let llmFlagUsed = false
  if (parsed['llm']) {
    llmFlagUsed = true
    const { createReviewer, resolveReviewerOptions } = await import('./adapters/generic-llm-reviewer.js')
    // Provider-neutral: any OpenAI-compatible endpoint. No default provider, URL or model;
    // if they are not given (flags or SEAL_LLM_* environment variables) stop before reading
    // or sending anything.
    if (typeof parsed['llm'] === 'string') {
      console.error('Error: --llm takes no value. Name the endpoint with --llm-base-url and --llm-model. Nothing was sent.')
      process.exit(2)
    }
    const resolved = resolveReviewerOptions({
      baseUrl: parsed['llm-base-url'] as string | undefined,
      model: parsed['llm-model'] as string | undefined,
      apiKeyEnv: parsed['llm-key-env'] as string | undefined,
    })
    if ('missing' in resolved) {
      console.error(`Error: --llm needs an endpoint. Missing: ${resolved.missing.join('; ')}. No provider is chosen for you. Nothing was sent.`)
      process.exit(2)
    }
    const modeFlag = parsed['llm-mode']
    if (modeFlag !== undefined && modeFlag !== 'always' && modeFlag !== 'auto') {
      console.error('Error: --llm-mode must be "always" or "auto"')
      process.exit(2)
    }
    // --llm-mode auto (AD-5): the heuristic scorer runs first; the reviewer is only called
    // when the heuristic result is ambiguous.
    Seal.withLLM(createReviewer(resolved.options), modeFlag === 'auto' ? { mode: 'auto' } : undefined)
  }

  let artifactFile: string | null = null
  let artifactType: ArtifactType = 'llm_response'
  let specFile: string | null = null
  let lockedCriteriaFile: string | null = null
  let riskHint: RiskLevel | null = null
  let agentId: string | null = null
  let jsonOutput = !!parsed['json']

  switch (cmd) {
    case 'code':
      artifactFile = positional[1]
      artifactType = 'code_diff'
      break
    case 'plan':
    case 'spec':
    case 'design':
      artifactFile = positional[1]
      artifactType = 'plan_review'
      break
    case 'review':
      artifactFile = positional[1]
      artifactType = (parsed['artifact-type'] as ArtifactType) ?? 'llm_response'
      break
    default:
      // `seal <file>` shorthand — treat first arg as file
      if (existsSync(cmd)) {
        artifactFile = cmd
        artifactType = 'llm_response'
      } else {
        console.error(`Unknown command or file not found: ${cmd}`)
        usage()
      }
  }

  if (!artifactFile) { console.error('Error: no file specified'); usage() }

  const filePath = artifactFile as string
  if (!existsSync(filePath)) {
    console.error(`Error: file not found: ${filePath}`)
    process.exit(2)
  }

  // Resolve optional flags
  if (parsed['risk']) { riskHint = parsed['risk'] as RiskLevel }
  if (parsed['agent-id']) { agentId = parsed['agent-id'] as string }
  // A spec or criteria file that is named but cannot be used stops the run (exit 2,
  // nothing printed to stdout): reviewing without it would look like a review against it.
  // An explicit empty path counts as named.
  const inputFile = (flag: string): { path: string | null; text: string | null } => {
    const value = parsed[flag]
    if (value === undefined) return { path: null, text: null }
    const path = String(value)
    if (path === '') {
      console.error(`Error: --${flag} needs a file path. Nothing was reviewed.`)
      process.exit(2)
    }
    if (!existsSync(path)) {
      console.error(`Error: --${flag} file not found: ${path}. Nothing was reviewed.`)
      process.exit(2)
    }
    try {
      if (!statSync(path).isFile()) throw new Error('not a file')
      return { path, text: readFileSync(resolve(path), 'utf-8') }
    } catch (e) {
      console.error(`Error: --${flag} file cannot be read: ${path} (${(e as Error).message}). Nothing was reviewed.`)
      process.exit(2)
    }
  }
  const specInput = inputFile('spec')
  const criteriaInput = inputFile('locked-criteria')
  specFile = specInput.path
  lockedCriteriaFile = criteriaInput.path

  // Load files
  const output = readFileSync(resolve(filePath), 'utf-8')
  const spec = specInput.text
  const evidence = { test_log: '', build_log: '', diff: '', references: [] }

  let lockedCriteria: unknown[] = []
  if (criteriaInput.text !== null) {
    let parsedCriteria: unknown
    try {
      parsedCriteria = JSON.parse(criteriaInput.text)
    } catch (e) {
      console.error(`Error: --locked-criteria file is not valid JSON: ${lockedCriteriaFile} (${(e as Error).message}). Nothing was reviewed.`)
      process.exit(2)
    }
    if (!Array.isArray(parsedCriteria)) {
      console.error(`Error: --locked-criteria file must hold a JSON array: ${lockedCriteriaFile}. Nothing was reviewed.`)
      process.exit(2)
    }
    lockedCriteria = parsedCriteria
  }

  const context: Record<string, unknown> = {}
  if (agentId) context.agent_id = agentId
  if (lockedCriteria.length > 0) context.locked_criteria = lockedCriteria

  if (!jsonOutput) {
    console.log(`${DIM}Seal reviewing ${artifactFile} (${artifactType})...${RESET}`)
  }

  const profile: DynamicProfile = parsed['profile']
    ? (parsed['profile'] as DynamicProfile)
    : artifactType === 'plan_review'
      ? 'off'
      : 'auto'
  const formalMode: FormalReviewMode | undefined = parsed['formal']
    ? (parsed['formal'] as FormalReviewMode)
    : profile === 'off'
      ? (artifactType === 'plan_review' ? 'off' : 'auto')
      : undefined

  const verdict = await Seal.review({
    artifact_type: artifactType,
    spec,
    output,
    evidence,
    risk_hint: riskHint,
    context: Object.keys(context).length > 0 ? context : undefined,
  }, {
    operatorLowRisk: riskHint === 'LOW',
    ...(parsed['llm-policy'] ? { l2Policy: parsed['llm-policy'] as L2Policy } : {}),
    profile,
    formal: {
      ...(formalMode ? { mode: formalMode } : {}),
      cwd: process.cwd(),
      ...(parsed['negative-control-policy'] ? { negativeControlPolicy: String(parsed['negative-control-policy']) } : {}),
      files: existsSync(resolve(filePath)) ? [resolve(filePath)] : [],
      ...(parsed['formal-bin'] || parsed['formal-check-bin'] || parsed['formal-version']
        ? {
            gdpWired: {
              ...(parsed['formal-bin'] ? { bin: String(parsed['formal-bin']) } : {}),
              ...(parsed['formal-check-bin'] ? { checkBin: String(parsed['formal-check-bin']) } : {}),
              ...(parsed['formal-version'] ? { version: String(parsed['formal-version']) } : {}),
            },
          }
        : {}),
    },
  })

  formatVerdict(verdict, jsonOutput)

  // Hint when --llm used but LLM reviewer failed (no API key)
  if (llmFlagUsed && verdict.assumptions_detected?.some(a => a.includes('L2') && (a.includes('not reviewed') || a.includes('error')))) {
    if (!jsonOutput) {
      console.log(`${DIM}💡 Tip: the LLM reviewer failed; check the endpoint and the variable named by --llm-key-env.${RESET}`)
    }
  }

  const passing = verdict.verdict === 'PASS' || verdict.verdict === 'PASS_WITH_WARNINGS'
  process.exit(passing ? 0 : 1)
}

// Guarded so importing this module (e.g. from tests, to exercise parseArgs) doesn't
// also execute the CLI and call process.exit().
if (isEntryPoint()) {
  run(process.argv.slice(2)).catch(err => {
    console.error(`Error: ${err.message}`)
    process.exit(1)
  })
}
