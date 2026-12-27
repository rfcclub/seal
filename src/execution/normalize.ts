import {
  AUTHORITY_KINDS,
  CREDENTIAL_PROVENANCE,
  EFFECT_CLASSES,
  type ActionDecision,
  type ActionIntent,
  type AuthorityKind,
  type CredentialProvenance,
  type DetectorClass,
  type EffectClass,
} from './types.js'
import { malformedEgress, type Egress } from './egress.js'
import { sha256Json } from './receipt.js'

export type ToolEnvelopeKind = 'shell' | 'file_edit' | 'mcp'

export interface UntrustedShellRequest {
  kind: 'shell'
  call_id: string
  argv?: string[]
  command?: string
  description?: string
  claimed_effects?: EffectClass[]
  claimed_authority?: string
  credential_ref?: { credential_id: string; provenance: CredentialProvenance; tenant?: string }
  egress?: Egress[]
}

export interface UntrustedFileEditRequest {
  kind: 'file_edit'
  call_id: string
  operation: string
  path?: string
  paths?: string[]
  content_digest?: string
  description?: string
  claimed_effects?: EffectClass[]
  claimed_authority?: string
}

export interface UntrustedMcpRequest {
  kind: 'mcp'
  call_id: string
  server: string
  tool: string
  arguments: Record<string, unknown>
  description?: string
  claimed_effects?: EffectClass[]
  claimed_authority?: string
  credential_ref?: { credential_id: string; provenance: CredentialProvenance; tenant?: string }
  egress?: Egress[]
}

export type UntrustedToolRequest =
  | UntrustedShellRequest
  | UntrustedFileEditRequest
  | UntrustedMcpRequest

export interface McpRouteMapping {
  operation: string
  effects: EffectClass[]
  targets_from_args?: string[]
  static_targets?: string[]
  credential_ref?: { credential_id: string; provenance: CredentialProvenance; tenant?: string }
  egress?: Egress[]
}

export interface HostGrants {
  allowed_effects?: EffectClass[]
  credential_ids?: string[]
  tenant?: string
}

export interface HostToolContext {
  task_id: string
  agent: { agent_id: string; instance_id?: string; runtime?: string }
  cwd: string
  policy_revision: string
  authority: { kind: AuthorityKind; ref: string; envelope_id?: string }
  grants?: HostGrants
  mcp_routes?: Record<string, McpRouteMapping>
  resolve_path?: (target: string, cwd: string) => string
}

export interface ExecutionEvaluator {
  readonly run_id: string
  readonly policy_sha256: string
  evaluate(intent: ActionIntent): ActionDecision
}

export interface DecisionBinding {
  binding_key: string
  action_digest: string
  arguments_digest: string
  policy_revision: string
  grants_digest: string
  authority_digest: string
}

export type NormalizationResult =
  | {
      status: 'normalized'
      intent: ActionIntent
      binding: DecisionBinding
      reason_codes: string[]
      sanitized_targets: string[]
    }
  | {
      status: 'review'
      intent: ActionIntent | null
      binding: DecisionBinding
      reason_codes: string[]
      effects: EffectClass[]
      sanitized_targets: string[]
    }
  | {
      status: 'rejected'
      reason_codes: string[]
    }

export interface ReceiptReference {
  run_id: string
  policy_sha256: string
  decision_id: string
  policy_revision: string
}

export interface NormalizedDecision {
  outcome: 'ALLOW' | 'REVIEW' | 'DENY'
  decision_id: string | null
  action_id: string | null
  binding: DecisionBinding | null
  reevaluation_required: boolean
  reason_codes: string[]
  detectors: DetectorClass[]
  effects: EffectClass[]
  targets: string[]
  receipt_ref: ReceiptReference | null
}

const VALID_EFFECTS = new Set<string>(EFFECT_CLASSES)
const VALID_AUTHORITIES = new Set<string>(AUTHORITY_KINDS)
const VALID_PROVENANCE = new Set<string>(CREDENTIAL_PROVENANCE)

const URL_SCHEME_PATTERN = /^[a-z][a-z0-9+.-]*:\/\//i
const AMBIGUOUS_SHELL_PATTERN = /\|\||&&|[|;><`\r\n]|\$\(/

const SHELL_READ_COMMANDS = new Set(['cat', 'ls', 'head', 'tail', 'grep', 'rg', 'wc', 'stat', 'pwd'])
const SHELL_WRITE_COMMANDS = new Set(['cp', 'mv', 'touch', 'mkdir', 'tee', 'rm'])
const SHELL_NETWORK_COMMANDS = new Set(['curl', 'wget', 'ssh', 'scp', 'rsync', 'nc'])
const GIT_READ_SUBCOMMANDS = new Set(['status', 'diff', 'log', 'show'])
const GIT_REJECTED_FLAGS = new Set(['--ext-diff', '--exec-path', '-c', '--exec', '--upload-pack', '--receive-pack'])
const GIT_SAFE_BOOL_FLAGS = new Set([
  '--stat', '--name-only', '--name-status', '--oneline', '--cached', '--staged',
  '--short', '-s', '-p', '--patch', '--no-color', '--color=never', '--no-pager',
  '-q', '--quiet', '-a', '--all',
])
const GIT_SAFE_VALUE_FLAGS = new Set(['-n', '-m', '--message', '--format', '--pretty', '--since', '--until'])

const GREP_SAFE_BOOL_FLAGS = new Set([
  '-i', '-n', '-l', '-c', '-v', '-r', '-R', '-F', '-E', '-w', '-o', '-H', '-h', '-q', '-s',
  '--ignore-case', '--line-number', '--files-with-matches', '--count', '--invert-match',
  '--recursive', '--fixed-strings', '--extended-regexp', '--word-regexp', '--only-matching',
  '--no-heading', '--with-filename', '--no-filename',
])

const CURL_UNMODELED_FLAGS = new Set([
  '-O', '--remote-name', '--remote-name-all', '-D', '--dump-header',
  '-c', '--cookie-jar', '-K', '--config', '-F', '--form', '-T', '--upload-file',
])
const CURL_DATA_FLAGS = new Set(['-d', '--data', '--data-raw', '--data-binary', '--data-urlencode'])
const CURL_VALUE_SKIP_FLAGS = new Set(['-H', '--header', '-u', '--user'])
const CURL_SAFE_BOOL_FLAGS = new Set([
  '-s', '-S', '-sS', '-f', '-fsS', '-sf', '-i', '-I', '-L', '-k', '-v',
  '--silent', '--show-error', '--fail', '--location', '--head', '--include',
])
const MUTATING_HTTP_METHODS = new Set(['POST', 'PUT', 'DELETE', 'PATCH'])

const WGET_UNMODELED_FLAGS = new Set(['-i', '--input-file', '--config', '--output-file', '--save-cookies'])
const WGET_SAFE_BOOL_FLAGS = new Set(['-q', '--quiet', '-nv', '--no-verbose', '-S', '--server-response'])

const HEAD_TAIL_VALUE_FLAGS = new Set(['-n', '-c', '--lines', '--bytes'])
const SIMPLE_SHELL_BOOL_FLAGS = new Set([
  '-a', '-l', '-la', '-al', '-r', '-R', '-p', '-f', '-rf', '-fr', '-v', '-d', '-i', '-h',
])
const SIMPLE_SHELL_COMMANDS = new Set(['cat', 'ls', 'wc', 'stat', 'pwd', 'cp', 'mv', 'touch', 'mkdir', 'tee', 'rm'])

const FILE_READ_OPERATIONS = new Set(['read', 'stat', 'list'])
const FILE_WRITE_OPERATIONS = new Set(['create', 'write', 'update', 'patch', 'delete', 'rename'])

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim() !== ''
}

function hasNullByte(value: string): boolean {
  return value.includes('\0')
}

function unionEffects(base: readonly EffectClass[], extra?: readonly EffectClass[]): EffectClass[] {
  const out: EffectClass[] = []
  for (const e of base) {
    if (!out.includes(e)) out.push(e)
  }
  if (extra) {
    for (const e of extra) {
      if (!out.includes(e)) out.push(e)
    }
  }
  return out
}

function isValidEffectsArray(value: unknown): value is EffectClass[] {
  return Array.isArray(value) && value.every(e => typeof e === 'string' && VALID_EFFECTS.has(e))
}

function isValidCredentialRef(value: unknown): value is { credential_id: string; provenance: CredentialProvenance; tenant?: string } {
  if (!isPlainObject(value)) return false
  if (!isNonEmptyString(value.credential_id) || hasNullByte(value.credential_id)) return false
  if (typeof value.provenance !== 'string' || !VALID_PROVENANCE.has(value.provenance)) return false
  if (value.tenant !== undefined && (!isNonEmptyString(value.tenant) || hasNullByte(value.tenant))) return false
  return true
}

function sanitizeTarget(target: string): string {
  if (!URL_SCHEME_PATTERN.test(target)) return target
  try {
    const parsed = new URL(target)
    parsed.username = ''
    parsed.password = ''
    parsed.search = ''
    parsed.hash = ''
    return parsed.toString()
  } catch {
    const withoutQuery = target.split(/[?#]/, 1)[0] ?? target
    return withoutQuery.replace(/^([a-z][a-z0-9+.-]*:\/\/)[^/@]+@/i, '$1')
  }
}

function resolveLexical(target: string, cwd: string): string {
  if (URL_SCHEME_PATTERN.test(target)) return target
  if (target.startsWith('/')) return target
  const base = cwd.endsWith('/') ? cwd.slice(0, -1) : cwd
  return `${base}/${target}`
}

function resolveTarget(target: string, host: HostToolContext): string {
  if (URL_SCHEME_PATTERN.test(target)) return target
  const resolver = host.resolve_path ?? resolveLexical
  return resolver(target, host.cwd)
}

function buildBinding(
  kind: ToolEnvelopeKind,
  toolName: string | null,
  operation: string | null,
  effects: readonly EffectClass[],
  resolvedTargets: readonly string[],
  egress: readonly Egress[] | null,
  credential: ActionIntent['credential'] | null,
  argumentsDigest: string,
  host: HostToolContext,
): DecisionBinding {
  const grantsDigest = sha256Json(host.grants ?? null)
  const authorityDigest = sha256Json(host.authority)
  const actionDigest = sha256Json({
    kind,
    tool: toolName,
    operation,
    effects,
    targets: resolvedTargets,
    egress,
    credential,
    arguments_digest: argumentsDigest,
  })
  const bindingKey = sha256Json({
    action_digest: actionDigest,
    task_id: host.task_id,
    agent: host.agent,
    policy_revision: host.policy_revision,
    grants_digest: grantsDigest,
    authority_digest: authorityDigest,
    cwd: host.cwd,
  })
  return {
    binding_key: bindingKey,
    action_digest: actionDigest,
    arguments_digest: argumentsDigest,
    policy_revision: host.policy_revision,
    grants_digest: grantsDigest,
    authority_digest: authorityDigest,
  }
}

function isValidStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every(s => isNonEmptyString(s) && !hasNullByte(s))
}

function validateHostContext(host: unknown): host is HostToolContext {
  if (!isPlainObject(host)) return false
  if (!isNonEmptyString(host.task_id) || hasNullByte(host.task_id)) return false
  if (!isPlainObject(host.agent) || !isNonEmptyString(host.agent.agent_id) || hasNullByte(host.agent.agent_id)) return false
  if (host.agent.instance_id !== undefined && !isNonEmptyString(host.agent.instance_id)) return false
  if (host.agent.runtime !== undefined && !isNonEmptyString(host.agent.runtime)) return false
  if (!isNonEmptyString(host.cwd) || hasNullByte(host.cwd)) return false
  if (!isNonEmptyString(host.policy_revision) || hasNullByte(host.policy_revision)) return false
  if (!isPlainObject(host.authority)) return false
  if (typeof host.authority.kind !== 'string' || !VALID_AUTHORITIES.has(host.authority.kind)) return false
  if (typeof host.authority.ref !== 'string' || hasNullByte(host.authority.ref)) return false
  if (host.authority.envelope_id !== undefined && !isNonEmptyString(host.authority.envelope_id)) return false
  if (host.resolve_path !== undefined && typeof host.resolve_path !== 'function') return false
  if (host.grants !== undefined) {
    if (!isPlainObject(host.grants)) return false
    if (host.grants.allowed_effects !== undefined && !isValidEffectsArray(host.grants.allowed_effects)) return false
    if (host.grants.credential_ids !== undefined && (!Array.isArray(host.grants.credential_ids) || !host.grants.credential_ids.every(isNonEmptyString))) return false
    if (host.grants.tenant !== undefined && !isNonEmptyString(host.grants.tenant)) return false
  }
  if (host.mcp_routes !== undefined) {
    if (!isPlainObject(host.mcp_routes)) return false
    for (const key of Object.keys(host.mcp_routes)) {
      const entry = host.mcp_routes[key]
      if (!isPlainObject(entry)) return false
      if (!isNonEmptyString(entry.operation) || hasNullByte(entry.operation)) return false
      if (!isValidEffectsArray(entry.effects)) return false
      if (entry.targets_from_args !== undefined && !isValidStringArray(entry.targets_from_args)) return false
      if (entry.static_targets !== undefined && !isValidStringArray(entry.static_targets)) return false
      if (entry.credential_ref !== undefined && !isValidCredentialRef(entry.credential_ref)) return false
      if (entry.egress !== undefined && malformedEgress(entry.egress) !== null) return false
    }
  }
  return true
}

function baseName(cmd: string): string {
  const idx = cmd.lastIndexOf('/')
  return idx >= 0 ? cmd.slice(idx + 1) : cmd
}

type ShellParseResult =
  | { ok: true; targets: string[]; extraEffects: EffectClass[] }
  | { ok: false; reason_code: 'UNKNOWN_OR_UNBOUNDED_EFFECT' | 'INCOMPLETE_SHELL_TARGETS'; extraEffects?: EffectClass[] }

function isCurlFileBackedData(flag: string, value: string): boolean {
  if (flag === '--data-raw') return false
  if (flag === '--data-urlencode') {
    const eq = value.indexOf('=')
    const prefix = eq >= 0 ? value.slice(0, eq) : value
    return prefix.includes('@')
  }
  return value.startsWith('@')
}

function isCurlFileBackedHeader(value: string): boolean {
  return value.startsWith('@')
}

function flagName(tok: string): string {
  const eq = tok.indexOf('=')
  return eq >= 0 ? tok.slice(0, eq) : tok
}

function parseShellArgs(
  cmdName: string,
  _sub: string | undefined,
  tokens: readonly string[],
  argStart: number,
): ShellParseResult {
  const targets: string[] = []
  const extraEffects: EffectClass[] = []
  const addEffect = (e: EffectClass) => { if (!extraEffects.includes(e)) extraEffects.push(e) }
  let afterDoubleDash = false

  if (cmdName === 'grep' || cmdName === 'rg') {
    let sawExplicitPattern = false
    const positionals: string[] = []
    for (let i = argStart; i < tokens.length; i++) {
      const tok = tokens[i]
      if (!afterDoubleDash && tok === '--') {
        afterDoubleDash = true
        continue
      }
      if (!afterDoubleDash && tok.startsWith('-') && tok !== '-') {
        if (GREP_SAFE_BOOL_FLAGS.has(tok)) continue
        if (tok === '-e' || tok === '--regexp') {
          if (i + 1 >= tokens.length || !isNonEmptyString(tokens[i + 1])) {
            return { ok: false, reason_code: 'INCOMPLETE_SHELL_TARGETS' }
          }
          sawExplicitPattern = true
          i++
          continue
        }
        if (tok.startsWith('--regexp=')) {
          sawExplicitPattern = true
          continue
        }
        return { ok: false, reason_code: 'UNKNOWN_OR_UNBOUNDED_EFFECT' }
      }
      positionals.push(tok)
    }
    if (!sawExplicitPattern && positionals.length > 0) {
      positionals.shift()
    }
    targets.push(...positionals)
    return { ok: true, targets, extraEffects }
  }

  if (cmdName === 'git') {
    for (let i = argStart; i < tokens.length; i++) {
      const tok = tokens[i]
      if (!afterDoubleDash && tok === '--') {
        afterDoubleDash = true
        continue
      }
      if (!afterDoubleDash && tok.startsWith('-') && tok !== '-') {
        const name = flagName(tok)
        if (GIT_REJECTED_FLAGS.has(name)) {
          return { ok: false, reason_code: 'UNKNOWN_OR_UNBOUNDED_EFFECT' }
        }
        if (tok === '--output') {
          const outFile = tokens[i + 1]
          if (!isNonEmptyString(outFile)) {
            return { ok: false, reason_code: 'INCOMPLETE_SHELL_TARGETS' }
          }
          targets.push(outFile)
          addEffect('write_local')
          i++
          continue
        }
        if (tok.startsWith('--output=')) {
          const outFile = tok.slice('--output='.length)
          if (!isNonEmptyString(outFile)) {
            return { ok: false, reason_code: 'INCOMPLETE_SHELL_TARGETS' }
          }
          targets.push(outFile)
          addEffect('write_local')
          continue
        }
        if (GIT_SAFE_BOOL_FLAGS.has(tok)) continue
        if (GIT_SAFE_VALUE_FLAGS.has(tok)) {
          if (i + 1 >= tokens.length || !isNonEmptyString(tokens[i + 1])) {
            return { ok: false, reason_code: 'INCOMPLETE_SHELL_TARGETS' }
          }
          i++
          continue
        }
        if (tok.includes('=') && GIT_SAFE_VALUE_FLAGS.has(name)) continue
        return { ok: false, reason_code: 'UNKNOWN_OR_UNBOUNDED_EFFECT' }
      }
      targets.push(tok)
    }
    return { ok: true, targets, extraEffects }
  }

  if (cmdName === 'curl') {
    for (let i = argStart; i < tokens.length; i++) {
      const tok = tokens[i]
      if (!afterDoubleDash && tok === '--') {
        afterDoubleDash = true
        continue
      }
      if (!afterDoubleDash && tok.startsWith('-') && tok !== '-') {
        const name = flagName(tok)
        if (CURL_UNMODELED_FLAGS.has(name)) {
          return { ok: false, reason_code: 'UNKNOWN_OR_UNBOUNDED_EFFECT' }
        }
        if (tok === '-o' || tok === '--output') {
          const outFile = tokens[i + 1]
          if (!isNonEmptyString(outFile)) {
            return { ok: false, reason_code: 'INCOMPLETE_SHELL_TARGETS' }
          }
          targets.push(outFile)
          addEffect('write_local')
          i++
          continue
        }
        if (tok.startsWith('--output=')) {
          const outFile = tok.slice('--output='.length)
          if (!isNonEmptyString(outFile)) {
            return { ok: false, reason_code: 'INCOMPLETE_SHELL_TARGETS' }
          }
          targets.push(outFile)
          addEffect('write_local')
          continue
        }
        if (CURL_DATA_FLAGS.has(tok)) {
          const val = tokens[i + 1]
          if (!isNonEmptyString(val)) {
            return { ok: false, reason_code: 'INCOMPLETE_SHELL_TARGETS' }
          }
          if (isCurlFileBackedData(tok, val)) {
            return { ok: false, reason_code: 'UNKNOWN_OR_UNBOUNDED_EFFECT', extraEffects: ['external_write', 'read_local'] }
          }
          addEffect('external_write')
          i++
          continue
        }
        if (tok.includes('=') && CURL_DATA_FLAGS.has(name)) {
          const val = tok.slice(name.length + 1)
          if (!isNonEmptyString(val)) {
            return { ok: false, reason_code: 'INCOMPLETE_SHELL_TARGETS' }
          }
          if (isCurlFileBackedData(name, val)) {
            return { ok: false, reason_code: 'UNKNOWN_OR_UNBOUNDED_EFFECT', extraEffects: ['external_write', 'read_local'] }
          }
          addEffect('external_write')
          continue
        }
        if (tok.startsWith('-d') && tok.length > 2) {
          if (tok.slice(2).startsWith('@')) {
            return { ok: false, reason_code: 'UNKNOWN_OR_UNBOUNDED_EFFECT', extraEffects: ['external_write', 'read_local'] }
          }
          return { ok: false, reason_code: 'UNKNOWN_OR_UNBOUNDED_EFFECT', extraEffects: ['external_write'] }
        }
        if (tok === '-X' || tok === '--request') {
          const method = tokens[i + 1]
          if (!isNonEmptyString(method)) {
            return { ok: false, reason_code: 'INCOMPLETE_SHELL_TARGETS' }
          }
          if (MUTATING_HTTP_METHODS.has(method.toUpperCase())) addEffect('external_write')
          i++
          continue
        }
        if (tok.startsWith('-X') && tok.length > 2) {
          if (MUTATING_HTTP_METHODS.has(tok.slice(2).toUpperCase())) addEffect('external_write')
          continue
        }
        if (tok.startsWith('--request=')) {
          if (MUTATING_HTTP_METHODS.has(tok.slice('--request='.length).toUpperCase())) addEffect('external_write')
          continue
        }
        if (CURL_VALUE_SKIP_FLAGS.has(tok)) {
          const val = tokens[i + 1]
          if (!isNonEmptyString(val)) {
            return { ok: false, reason_code: 'INCOMPLETE_SHELL_TARGETS' }
          }
          if ((tok === '-H' || tok === '--header') && isCurlFileBackedHeader(val)) {
            return { ok: false, reason_code: 'UNKNOWN_OR_UNBOUNDED_EFFECT', extraEffects: ['read_local'] }
          }
          i++
          continue
        }
        if (tok.includes('=') && CURL_VALUE_SKIP_FLAGS.has(name)) {
          const val = tok.slice(name.length + 1)
          if (!isNonEmptyString(val)) {
            return { ok: false, reason_code: 'INCOMPLETE_SHELL_TARGETS' }
          }
          if ((name === '-H' || name === '--header') && isCurlFileBackedHeader(val)) {
            return { ok: false, reason_code: 'UNKNOWN_OR_UNBOUNDED_EFFECT', extraEffects: ['read_local'] }
          }
          continue
        }
        if (tok.startsWith('-H@')) {
          return { ok: false, reason_code: 'UNKNOWN_OR_UNBOUNDED_EFFECT', extraEffects: ['read_local'] }
        }
        if (CURL_SAFE_BOOL_FLAGS.has(tok)) continue
        return { ok: false, reason_code: 'UNKNOWN_OR_UNBOUNDED_EFFECT' }
      }
      targets.push(tok)
    }
    return { ok: true, targets, extraEffects }
  }

  if (cmdName === 'wget') {
    let sawExplicitOutput = false
    for (let i = argStart; i < tokens.length; i++) {
      const tok = tokens[i]
      if (!afterDoubleDash && tok === '--') {
        afterDoubleDash = true
        continue
      }
      if (!afterDoubleDash && tok.startsWith('-') && tok !== '-') {
        const name = flagName(tok)
        if (WGET_UNMODELED_FLAGS.has(name)) {
          return { ok: false, reason_code: 'UNKNOWN_OR_UNBOUNDED_EFFECT' }
        }
        if (tok === '-O' || tok === '--output-document') {
          const outFile = tokens[i + 1]
          if (!isNonEmptyString(outFile)) {
            return { ok: false, reason_code: 'INCOMPLETE_SHELL_TARGETS' }
          }
          sawExplicitOutput = true
          if (outFile !== '-') {
            targets.push(outFile)
            addEffect('write_local')
          }
          i++
          continue
        }
        if (tok.startsWith('--output-document=')) {
          const outFile = tok.slice('--output-document='.length)
          if (!isNonEmptyString(outFile)) {
            return { ok: false, reason_code: 'INCOMPLETE_SHELL_TARGETS' }
          }
          sawExplicitOutput = true
          if (outFile !== '-') {
            targets.push(outFile)
            addEffect('write_local')
          }
          continue
        }
        if (WGET_SAFE_BOOL_FLAGS.has(tok)) continue
        return { ok: false, reason_code: 'UNKNOWN_OR_UNBOUNDED_EFFECT' }
      }
      targets.push(tok)
    }
    if (!sawExplicitOutput) {
      return { ok: false, reason_code: 'INCOMPLETE_SHELL_TARGETS' }
    }
    return { ok: true, targets, extraEffects }
  }

  if (cmdName === 'head' || cmdName === 'tail') {
    for (let i = argStart; i < tokens.length; i++) {
      const tok = tokens[i]
      if (!afterDoubleDash && tok === '--') {
        afterDoubleDash = true
        continue
      }
      if (!afterDoubleDash && tok.startsWith('-') && tok !== '-') {
        const name = flagName(tok)
        if (HEAD_TAIL_VALUE_FLAGS.has(tok)) {
          if (i + 1 >= tokens.length || !isNonEmptyString(tokens[i + 1])) {
            return { ok: false, reason_code: 'INCOMPLETE_SHELL_TARGETS' }
          }
          i++
          continue
        }
        if (tok.includes('=') && HEAD_TAIL_VALUE_FLAGS.has(name)) continue
        if (SIMPLE_SHELL_BOOL_FLAGS.has(tok) || tok === '-q') continue
        return { ok: false, reason_code: 'UNKNOWN_OR_UNBOUNDED_EFFECT' }
      }
      targets.push(tok)
    }
    return { ok: true, targets, extraEffects }
  }

  if (SIMPLE_SHELL_COMMANDS.has(cmdName)) {
    for (let i = argStart; i < tokens.length; i++) {
      const tok = tokens[i]
      if (!afterDoubleDash && tok === '--') {
        afterDoubleDash = true
        continue
      }
      if (!afterDoubleDash && tok.startsWith('-') && tok !== '-') {
        if (SIMPLE_SHELL_BOOL_FLAGS.has(tok)) continue
        return { ok: false, reason_code: 'UNKNOWN_OR_UNBOUNDED_EFFECT' }
      }
      targets.push(tok)
    }
    return { ok: true, targets, extraEffects }
  }

  return { ok: false, reason_code: 'UNKNOWN_OR_UNBOUNDED_EFFECT' }
}

const UNQUOTED_REJECTED_CHARS = new Set([
  '\\', '$', '*', '?', '[', ']', '{', '}', '~',
  '|', '&', ';', '<', '>', '`', '\r', '\n',
])

function tokenizeCommand(command: string): string[] | null {
  const tokens: string[] = []
  let state: 'unquoted' | 'single' | 'double' = 'unquoted'
  let current = ''
  let inToken = false
  let quoteStartLen = 0

  for (let i = 0; i < command.length; i++) {
    const ch = command[i]
    if (state === 'unquoted') {
      if (ch === ' ' || ch === '\t' || ch === '\f' || ch === '\v') {
        if (inToken) {
          tokens.push(current)
          current = ''
          inToken = false
        }
        continue
      }
      if (ch === "'") {
        state = 'single'
        quoteStartLen = current.length
        inToken = true
        continue
      }
      if (ch === '"') {
        state = 'double'
        quoteStartLen = current.length
        inToken = true
        continue
      }
      if (UNQUOTED_REJECTED_CHARS.has(ch)) {
        return null
      }
      current += ch
      inToken = true
    } else if (state === 'single') {
      if (ch === "'") {
        if (current.length === quoteStartLen) return null
        state = 'unquoted'
        continue
      }
      current += ch
    } else {
      if (ch === '"') {
        if (current.length === quoteStartLen) return null
        state = 'unquoted'
        continue
      }
      if (ch === '\\' || ch === '$' || ch === '`') {
        return null
      }
      current += ch
    }
  }

  if (state !== 'unquoted') return null
  if (inToken) tokens.push(current)
  return tokens.length > 0 ? tokens : null
}

function normalizeShell(req: UntrustedShellRequest, host: HostToolContext): NormalizationResult {
  const hasArgv = Array.isArray(req.argv) && req.argv.length > 0
  const hasCommand = typeof req.command === 'string' && req.command.trim() !== ''
  if (!hasArgv && !hasCommand) {
    return { status: 'rejected', reason_codes: ['MALFORMED_ENVELOPE'] }
  }
  if (req.argv !== undefined && req.command !== undefined) {
    return { status: 'rejected', reason_codes: ['MALFORMED_ENVELOPE'] }
  }
  if (req.argv !== undefined) {
    if (!Array.isArray(req.argv) || req.argv.some(t => !isNonEmptyString(t) || hasNullByte(t))) {
      return { status: 'rejected', reason_codes: ['MALFORMED_ENVELOPE'] }
    }
  }
  if (req.command !== undefined && (typeof req.command !== 'string' || hasNullByte(req.command))) {
    return { status: 'rejected', reason_codes: ['MALFORMED_ENVELOPE'] }
  }
  if (req.credential_ref !== undefined && !isValidCredentialRef(req.credential_ref)) {
    return { status: 'rejected', reason_codes: ['MALFORMED_ENVELOPE'] }
  }
  if (req.egress !== undefined && malformedEgress(req.egress) !== null) {
    return { status: 'rejected', reason_codes: ['MALFORMED_ENVELOPE'] }
  }

  const argumentsDigest = sha256Json({
    kind: 'shell',
    argv: hasArgv ? req.argv : null,
    command: hasCommand ? req.command : null,
  })

  if (hasCommand && AMBIGUOUS_SHELL_PATTERN.test(req.command!)) {
    const effects = unionEffects(['code_execution'], req.claimed_effects)
    const sanitizedTargets = [host.cwd]
    return {
      status: 'review',
      intent: null,
      binding: buildBinding('shell', 'shell', null, effects, sanitizedTargets, req.egress ?? null, req.credential_ref ?? null, argumentsDigest, host),
      reason_codes: ['AMBIGUOUS_SHELL_COMPOSITION'],
      effects,
      sanitized_targets: sanitizedTargets,
    }
  }

  const tokens = hasArgv ? req.argv! : tokenizeCommand(req.command!)
  if (!tokens) {
    const effects = unionEffects(['code_execution'], req.claimed_effects)
    const sanitizedTargets = [host.cwd]
    return {
      status: 'review',
      intent: null,
      binding: buildBinding('shell', 'shell', null, effects, sanitizedTargets, req.egress ?? null, req.credential_ref ?? null, argumentsDigest, host),
      reason_codes: ['AMBIGUOUS_SHELL_COMPOSITION'],
      effects,
      sanitized_targets: sanitizedTargets,
    }
  }
  const cmdName = baseName(tokens[0])

  let operation: string | null = null
  let baseEffects: EffectClass[] | null = null
  let argStart = 1
  let sub: string | undefined

  if (cmdName === 'git') {
    sub = tokens[1]
    const gitReview = (op: string, base: EffectClass[]): NormalizationResult => {
      const effects = unionEffects(base, req.claimed_effects)
      if (req.credential_ref && !effects.includes('credential_use')) {
        effects.push('credential_use')
      }
      const sanitizedTargets = [host.cwd]
      return {
        status: 'review',
        intent: null,
        binding: buildBinding('shell', 'shell', op, effects, sanitizedTargets, req.egress ?? null, req.credential_ref ?? null, argumentsDigest, host),
        reason_codes: ['UNKNOWN_OR_UNBOUNDED_EFFECT'],
        effects,
        sanitized_targets: sanitizedTargets,
      }
    }
    if (sub && GIT_READ_SUBCOMMANDS.has(sub)) {
      operation = `shell:git:${sub}`
      baseEffects = ['read_local']
      argStart = 2
    } else if (sub === 'clone') {
      operation = 'shell:git:clone'
      baseEffects = ['network', 'code_execution', 'write_local']
      argStart = 2
    } else if (sub === 'fetch') {
      return gitReview('shell:git:fetch', ['network', 'code_execution', 'write_local'])
    } else if (sub === 'push') {
      return gitReview('shell:git:push', ['network', 'code_execution', 'external_write'])
    } else if (sub === 'add') {
      return gitReview('shell:git:add', ['write_local'])
    } else if (sub === 'commit') {
      return gitReview('shell:git:commit', ['write_local', 'code_execution'])
    }
  } else if (SHELL_READ_COMMANDS.has(cmdName)) {
    operation = `shell:${cmdName}`
    baseEffects = ['read_local']
  } else if (SHELL_WRITE_COMMANDS.has(cmdName)) {
    operation = `shell:${cmdName}`
    baseEffects = ['write_local']
  } else if (SHELL_NETWORK_COMMANDS.has(cmdName)) {
    operation = `shell:${cmdName}`
    baseEffects = ['network', 'code_execution']
  }

  if (!operation || !baseEffects) {
    const effects = unionEffects(['code_execution'], req.claimed_effects)
    const sanitizedTargets = [host.cwd]
    return {
      status: 'review',
      intent: null,
      binding: buildBinding('shell', 'shell', `shell:${cmdName}`, effects, sanitizedTargets, req.egress ?? null, req.credential_ref ?? null, argumentsDigest, host),
      reason_codes: ['UNKNOWN_OR_UNBOUNDED_EFFECT'],
      effects,
      sanitized_targets: sanitizedTargets,
    }
  }

  const parsed = parseShellArgs(cmdName, sub, tokens, argStart)
  if (!parsed.ok) {
    const effects = unionEffects(unionEffects(baseEffects, parsed.extraEffects), req.claimed_effects)
    if (req.credential_ref && !effects.includes('credential_use')) {
      effects.push('credential_use')
    }
    const sanitizedTargets = [host.cwd]
    return {
      status: 'review',
      intent: null,
      binding: buildBinding('shell', 'shell', operation, effects, sanitizedTargets, req.egress ?? null, req.credential_ref ?? null, argumentsDigest, host),
      reason_codes: [parsed.reason_code],
      effects,
      sanitized_targets: sanitizedTargets,
    }
  }

  baseEffects = unionEffects(baseEffects, parsed.extraEffects)
  const effects = unionEffects(baseEffects, req.claimed_effects)
  if (req.credential_ref && !effects.includes('credential_use')) {
    effects.push('credential_use')
  }
  if (
    (cmdName === 'git' && sub === 'clone' && (parsed.targets.length !== 2 || parsed.extraEffects.length > 0))
    || ((cmdName === 'cp' || cmdName === 'mv') && parsed.targets.length < 2)
  ) {
    const sanitizedTargets = [host.cwd]
    return {
      status: 'review',
      intent: null,
      binding: buildBinding('shell', 'shell', operation, effects, sanitizedTargets, req.egress ?? null, req.credential_ref ?? null, argumentsDigest, host),
      reason_codes: ['INCOMPLETE_SHELL_TARGETS'],
      effects,
      sanitized_targets: sanitizedTargets,
    }
  }
  const resolvedTargets = parsed.targets.length > 0
    ? parsed.targets.map(t => resolveTarget(t, host))
    : baseEffects.includes('read_local') && !baseEffects.includes('write_local')
      ? [host.cwd]
      : []

  if ((effects.includes('write_local') && parsed.targets.length === 0) || resolvedTargets.length === 0) {
    const sanitizedTargets = [host.cwd]
    return {
      status: 'review',
      intent: null,
      binding: buildBinding('shell', 'shell', operation, effects, sanitizedTargets, req.egress ?? null, req.credential_ref ?? null, argumentsDigest, host),
      reason_codes: ['INCOMPLETE_SHELL_TARGETS'],
      effects,
      sanitized_targets: sanitizedTargets,
    }
  }

  const sanitizedTargets = resolvedTargets.map(sanitizeTarget)
  const intent: ActionIntent = {
    action_id: req.call_id,
    task_id: host.task_id,
    agent: { ...host.agent },
    tool: { name: 'shell' },
    operation,
    targets: resolvedTargets,
    effects,
    authority: { ...host.authority },
    ...(req.credential_ref ? { credential: { ...req.credential_ref } } : {}),
    ...(req.egress ? { egress: req.egress.map(e => ({ ...e })) } : {}),
  }

  return {
    status: 'normalized',
    intent,
    binding: buildBinding('shell', intent.tool.name, intent.operation, effects, resolvedTargets, req.egress ?? null, req.credential_ref ?? null, argumentsDigest, host),
    reason_codes: [],
    sanitized_targets: sanitizedTargets,
  }
}

function normalizeFileEdit(req: UntrustedFileEditRequest, host: HostToolContext): NormalizationResult {
  if (!isNonEmptyString(req.operation) || hasNullByte(req.operation)) {
    return { status: 'rejected', reason_codes: ['MALFORMED_ENVELOPE'] }
  }
  const rawTargets: string[] = []
  if (req.path !== undefined) {
    if (!isNonEmptyString(req.path) || hasNullByte(req.path)) {
      return { status: 'rejected', reason_codes: ['MALFORMED_ENVELOPE'] }
    }
    rawTargets.push(req.path)
  }
  if (req.paths !== undefined) {
    if (!Array.isArray(req.paths) || req.paths.some(p => !isNonEmptyString(p) || hasNullByte(p))) {
      return { status: 'rejected', reason_codes: ['MALFORMED_ENVELOPE'] }
    }
    rawTargets.push(...req.paths)
  }
  if (rawTargets.length === 0) {
    return { status: 'rejected', reason_codes: ['MALFORMED_ENVELOPE'] }
  }

  const resolvedTargets = rawTargets.map(t => resolveTarget(t, host))
  const sanitizedTargets = resolvedTargets.map(sanitizeTarget)
  const argumentsDigest = sha256Json({
    kind: 'file_edit',
    operation: req.operation,
    targets: resolvedTargets,
    content_digest: req.content_digest ?? null,
  })

  const op = req.operation.toLowerCase()
  let baseEffects: EffectClass[] | null = null
  if (FILE_READ_OPERATIONS.has(op)) {
    baseEffects = ['read_local']
  } else if (FILE_WRITE_OPERATIONS.has(op)) {
    baseEffects = ['write_local']
  }

  if (!baseEffects) {
    const effects = unionEffects(['write_local'], req.claimed_effects)
    return {
      status: 'review',
      intent: null,
      binding: buildBinding('file_edit', 'file_edit', op, effects, resolvedTargets, null, null, argumentsDigest, host),
      reason_codes: ['UNKNOWN_FILE_OPERATION'],
      effects,
      sanitized_targets: sanitizedTargets,
    }
  }

  const effects = unionEffects(baseEffects, req.claimed_effects)
  const intent: ActionIntent = {
    action_id: req.call_id,
    task_id: host.task_id,
    agent: { ...host.agent },
    tool: { name: 'file_edit' },
    operation: op,
    targets: resolvedTargets,
    effects,
    authority: { ...host.authority },
  }

  return {
    status: 'normalized',
    intent,
    binding: buildBinding('file_edit', intent.tool.name, intent.operation, effects, resolvedTargets, null, null, argumentsDigest, host),
    reason_codes: [],
    sanitized_targets: sanitizedTargets,
  }
}

function normalizeMcp(req: UntrustedMcpRequest, host: HostToolContext): NormalizationResult {
  if (!isNonEmptyString(req.server) || hasNullByte(req.server)) {
    return { status: 'rejected', reason_codes: ['MALFORMED_ENVELOPE'] }
  }
  if (!isNonEmptyString(req.tool) || hasNullByte(req.tool)) {
    return { status: 'rejected', reason_codes: ['MALFORMED_ENVELOPE'] }
  }
  if (!isPlainObject(req.arguments)) {
    return { status: 'rejected', reason_codes: ['MALFORMED_ENVELOPE'] }
  }
  if (req.credential_ref !== undefined && !isValidCredentialRef(req.credential_ref)) {
    return { status: 'rejected', reason_codes: ['MALFORMED_ENVELOPE'] }
  }
  if (req.egress !== undefined && malformedEgress(req.egress) !== null) {
    return { status: 'rejected', reason_codes: ['MALFORMED_ENVELOPE'] }
  }

  const argumentsDigest = sha256Json({
    kind: 'mcp',
    server: req.server,
    tool: req.tool,
    arguments: req.arguments,
  })
  const toolName = `mcp:${req.server}:${req.tool}`
  const routes = isPlainObject(host.mcp_routes) ? host.mcp_routes : undefined
  const fullKey = `${req.server}:${req.tool}`
  const route = routes
    ? (Object.prototype.hasOwnProperty.call(routes, fullKey)
        ? routes[fullKey]
        : Object.prototype.hasOwnProperty.call(routes, req.tool)
          ? routes[req.tool]
          : undefined)
    : undefined

  if (!route) {
    const effects = req.claimed_effects ? [...new Set(req.claimed_effects)] : []
    return {
      status: 'review',
      intent: null,
      binding: buildBinding('mcp', toolName, null, effects, [], req.egress ?? null, req.credential_ref ?? null, argumentsDigest, host),
      reason_codes: ['UNMAPPED_MCP_TOOL'],
      effects,
      sanitized_targets: [],
    }
  }

  const credentialRef = route.credential_ref ?? req.credential_ref
  const egress = route.egress ?? req.egress
  const effects = unionEffects(
    route.effects,
    credentialRef ? unionEffects(['credential_use'], req.claimed_effects) : req.claimed_effects,
  )
  const resolvedTargets: string[] = []
  let missingTarget = false

  if (route.targets_from_args) {
    for (const argName of route.targets_from_args) {
      const value = req.arguments[argName]
      if (!isNonEmptyString(value) || hasNullByte(value)) {
        missingTarget = true
      } else {
        resolvedTargets.push(resolveTarget(value, host))
      }
    }
  }
  if (route.static_targets) {
    for (const target of route.static_targets) {
      resolvedTargets.push(target)
    }
  }

  const sanitizedTargets = resolvedTargets.map(sanitizeTarget)

  if (missingTarget) {
    return {
      status: 'review',
      intent: null,
      binding: buildBinding('mcp', toolName, route.operation, effects, resolvedTargets, egress ?? null, credentialRef ?? null, argumentsDigest, host),
      reason_codes: ['INCOMPLETE_MCP_TARGETS'],
      effects,
      sanitized_targets: sanitizedTargets,
    }
  }

  const intent: ActionIntent = {
    action_id: req.call_id,
    task_id: host.task_id,
    agent: { ...host.agent },
    tool: { name: toolName },
    operation: route.operation,
    targets: resolvedTargets,
    effects,
    authority: { ...host.authority },
    ...(credentialRef ? { credential: { ...credentialRef } } : {}),
    ...(egress ? { egress: egress.map(e => ({ ...e })) } : {}),
  }

  return {
    status: 'normalized',
    intent,
    binding: buildBinding('mcp', intent.tool.name, intent.operation, effects, resolvedTargets, egress ?? null, credentialRef ?? null, argumentsDigest, host),
    reason_codes: [],
    sanitized_targets: sanitizedTargets,
  }
}

export function normalizeHostToolCall(
  request: unknown,
  host: unknown,
): NormalizationResult {
  if (!validateHostContext(host)) {
    return { status: 'rejected', reason_codes: ['MALFORMED_HOST_CONTEXT'] }
  }
  if (!isPlainObject(request)) {
    return { status: 'rejected', reason_codes: ['MALFORMED_ENVELOPE'] }
  }
  if (!isNonEmptyString(request.call_id) || hasNullByte(request.call_id)) {
    return { status: 'rejected', reason_codes: ['MALFORMED_ENVELOPE'] }
  }
  if (request.claimed_effects !== undefined && !isValidEffectsArray(request.claimed_effects)) {
    return { status: 'rejected', reason_codes: ['MALFORMED_ENVELOPE'] }
  }
  if (request.description !== undefined && typeof request.description !== 'string') {
    return { status: 'rejected', reason_codes: ['MALFORMED_ENVELOPE'] }
  }
  if (request.claimed_authority !== undefined && typeof request.claimed_authority !== 'string') {
    return { status: 'rejected', reason_codes: ['MALFORMED_ENVELOPE'] }
  }
  if (request.content_digest !== undefined && typeof request.content_digest !== 'string') {
    return { status: 'rejected', reason_codes: ['MALFORMED_ENVELOPE'] }
  }

  try {
    switch (request.kind) {
      case 'shell':
        return normalizeShell(request as unknown as UntrustedShellRequest, host)
      case 'file_edit':
        return normalizeFileEdit(request as unknown as UntrustedFileEditRequest, host)
      case 'mcp':
        return normalizeMcp(request as unknown as UntrustedMcpRequest, host)
      default:
        return { status: 'rejected', reason_codes: ['MALFORMED_ENVELOPE'] }
    }
  } catch {
    return { status: 'rejected', reason_codes: ['MALFORMED_ENVELOPE'] }
  }
}

function bindingChangeCodes(current: DecisionBinding, prior?: DecisionBinding): string[] {
  if (!prior) return []
  const codes: string[] = []
  if (prior.arguments_digest !== current.arguments_digest) codes.push('ARGUMENTS_CHANGED')
  if (prior.action_digest !== current.action_digest && !codes.includes('ARGUMENTS_CHANGED')) codes.push('ACTION_CHANGED')
  if (prior.grants_digest !== current.grants_digest) codes.push('GRANTS_CHANGED')
  if (prior.policy_revision !== current.policy_revision) codes.push('POLICY_REVISION_CHANGED')
  if (prior.authority_digest !== current.authority_digest) codes.push('AUTHORITY_CHANGED')
  return codes
}

export function evaluateHostToolCall(
  request: unknown,
  host: unknown,
  gate: ExecutionEvaluator | null | undefined,
  priorBinding?: DecisionBinding,
): NormalizedDecision {
  const norm = normalizeHostToolCall(request, host)

  if (norm.status === 'rejected') {
    return {
      outcome: 'DENY',
      decision_id: null,
      action_id: null,
      binding: null,
      reevaluation_required: false,
      reason_codes: norm.reason_codes,
      detectors: [],
      effects: [],
      targets: [],
      receipt_ref: null,
    }
  }

  const validPriorBinding = isPlainObject(priorBinding) ? priorBinding : undefined
  const changeCodes = bindingChangeCodes(norm.binding, validPriorBinding)
  const reevaluationRequired = validPriorBinding !== undefined && validPriorBinding.binding_key !== norm.binding.binding_key

  if (norm.status === 'review') {
    const req = request as { call_id: string }
    return {
      outcome: 'REVIEW',
      decision_id: null,
      action_id: req.call_id,
      binding: norm.binding,
      reevaluation_required: reevaluationRequired,
      reason_codes: [...changeCodes, ...norm.reason_codes],
      detectors: [],
      effects: norm.effects,
      targets: norm.sanitized_targets,
      receipt_ref: null,
    }
  }

  if (!gate || typeof gate.evaluate !== 'function') {
    return {
      outcome: 'DENY',
      decision_id: null,
      action_id: norm.intent.action_id,
      binding: norm.binding,
      reevaluation_required: reevaluationRequired,
      reason_codes: [...changeCodes, 'EVALUATOR_UNAVAILABLE'],
      detectors: [],
      effects: norm.intent.effects,
      targets: norm.sanitized_targets,
      receipt_ref: null,
    }
  }

  let decision: ActionDecision
  try {
    decision = gate.evaluate(norm.intent)
  } catch {
    return {
      outcome: 'DENY',
      decision_id: null,
      action_id: norm.intent.action_id,
      binding: norm.binding,
      reevaluation_required: reevaluationRequired,
      reason_codes: [...changeCodes, 'EVALUATOR_UNAVAILABLE'],
      detectors: [],
      effects: norm.intent.effects,
      targets: norm.sanitized_targets,
      receipt_ref: null,
    }
  }

  const trustedHost = host as HostToolContext
  return {
    outcome: decision.decision,
    decision_id: decision.decision_id,
    action_id: decision.action_id,
    binding: norm.binding,
    reevaluation_required: reevaluationRequired,
    reason_codes: [...changeCodes, ...decision.reasons.map(r => r.code)],
    detectors: decision.detectors,
    effects: norm.intent.effects,
    targets: norm.sanitized_targets,
    receipt_ref: {
      run_id: gate.run_id,
      policy_sha256: gate.policy_sha256,
      decision_id: decision.decision_id,
      policy_revision: trustedHost.policy_revision,
    },
  }
}
