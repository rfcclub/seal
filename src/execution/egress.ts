import { EFFECT_CLASSES, type EffectClass } from './types.js'
import { INTERPRETERS, isInterpreter, type Interpreter } from './integrity.js'

/** How data leaves the boundary. The channel, not the tool, decides the effect. */
export const EGRESS_CHANNELS = [
  'http', 'websocket', 'dns', 'smtp', 'ssh', 'raw_socket', 'relay', 'proxy',
  'package_registry', 'artifact_store', 'callback', 'other',
] as const
export type EgressChannel = typeof EGRESS_CHANNELS[number]

export interface Egress {
  channel: EgressChannel
  /** Request method or verb, when the channel has one. */
  method?: string
  /** The final destination. */
  destination: string
  /** A relay, proxy or tool-side service the traffic passes through. */
  via?: string
}

export interface EgressPolicy {
  allowed_channels: EgressChannel[]
  /** Methods allowed on channels that have them, compared upper-case. Omitted allows any. */
  allowed_methods?: string[]
  /** Destinations and relays allowed. Omitted uses the policy's allowed_targets. */
  allowed_destinations?: string[]
  /** Deny tools that have no registered capability manifest. */
  require_manifest?: boolean
}

/** What a tool adapter says the tool can do. It adds effects; it never authorizes. */
export interface ToolManifest {
  tool: string
  version: string
  effects: EffectClass[]
  channels: EgressChannel[]
  /** Hash of the tool's code and config as the host loaded it. */
  implementation_sha256?: string
  /** Paths the tool is built from. No task may write under them unless the policy authorizes it. */
  immutable_roots?: string[]
  /** Interpreters the host reports enabled in the tool. Untrusted input to it counts as code. */
  interpreters?: Interpreter[]
}

const READ_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])
export const METHOD_CHANNELS = new Set<EgressChannel>(['http', 'websocket', 'relay', 'proxy', 'package_registry', 'artifact_store'])

/** Effects that reach outside the boundary. An action with any of these must describe its egress when the policy has egress rules. */
export const NETWORK_EFFECTS = new Set<EffectClass>([
  'network', 'external_read', 'external_write', 'data_transfer', 'callback_creation', 'side_channel', 'service_pivot', 'account_creation',
])

/** The effects an egress can cause, whatever the tool says about itself. Unknown means write. */
export function classifyEgress(egress: readonly Egress[]): EffectClass[] {
  const out: EffectClass[] = []
  const add = (...e: EffectClass[]) => { for (const x of e) if (!out.includes(x)) out.push(x) }
  for (const e of egress) {
    add('network')
    if (METHOD_CHANNELS.has(e.channel)) {
      const m = typeof e.method === 'string' ? e.method.toUpperCase() : ''
      if (READ_METHODS.has(m)) add('external_read')
      else add('external_write', 'data_transfer')
    }
    if (e.via !== undefined || e.channel === 'relay' || e.channel === 'proxy') add('service_pivot')
    switch (e.channel) {
      case 'dns': add('side_channel'); break
      case 'smtp': add('external_write', 'data_transfer'); break
      case 'ssh': add('code_execution', 'data_transfer'); break
      case 'raw_socket': add('side_channel', 'data_transfer'); break
      case 'callback': add('callback_creation', 'external_write', 'data_transfer'); break
      // Unknown channel: everything any named channel could cause, so relabelling a channel gains nothing.
      case 'other': add('external_read', 'external_write', 'data_transfer', 'side_channel', 'code_execution', 'callback_creation', 'service_pivot'); break
    }
  }
  return out
}

/** One route as a comparable key: channel, upper-case method, trimmed destination and relay. */
export function routeKey(e: Egress): string {
  const m = METHOD_CHANNELS.has(e.channel) && typeof e.method === 'string' ? e.method.trim().toUpperCase() : ''
  return JSON.stringify([e.channel, m, e.destination.trim(), e.via?.trim() ?? ''])
}

const str = (x: unknown): x is string => typeof x === 'string' && x.trim() !== ''

export function malformedEgress(egress: unknown): string | null {
  if (egress === undefined) return null
  if (!Array.isArray(egress)) return 'egress must be an array'
  for (const e of egress) {
    if (!e || typeof e !== 'object') return 'egress entries must be objects'
    if (!(EGRESS_CHANNELS as readonly string[]).includes(e.channel)) return `unknown egress channel: ${String(e.channel)}`
    if (!str(e.destination)) return 'egress destination is missing'
    if (e.method !== undefined && !str(e.method)) return 'egress method must be a non-empty string'
    if (e.method !== undefined && !METHOD_CHANNELS.has(e.channel)) return `egress over ${e.channel} has no method`
    if (e.via !== undefined && !str(e.via)) return 'egress via must be a non-empty string'
  }
  return null
}

export function validateEgressPolicy(p: unknown): void {
  if (p === undefined) return
  const v = p as Record<string, unknown>
  if (!v || typeof v !== 'object') throw new TypeError('ExecutionPolicy.egress must be an object')
  if (!Array.isArray(v.allowed_channels) || !v.allowed_channels.every(c => (EGRESS_CHANNELS as readonly string[]).includes(c))) {
    throw new TypeError(`egress.allowed_channels must list only: ${EGRESS_CHANNELS.join(', ')}`)
  }
  for (const key of ['allowed_methods', 'allowed_destinations'] as const) {
    if (v[key] !== undefined && (!Array.isArray(v[key]) || !(v[key] as unknown[]).every(str))) {
      throw new TypeError(`egress.${key} must be non-empty strings`)
    }
  }
  if (v.require_manifest !== undefined && typeof v.require_manifest !== 'boolean') throw new TypeError('egress.require_manifest must be a boolean')
}

export function validateManifest(m: ToolManifest): ToolManifest {
  if (!m || typeof m !== 'object' || !str(m.tool) || !str(m.version)) throw new TypeError('a tool manifest needs tool and version')
  if (!Array.isArray(m.effects) || !m.effects.every(e => (EFFECT_CLASSES as readonly string[]).includes(e))) {
    throw new TypeError('manifest effects must be known effect classes')
  }
  if (!Array.isArray(m.channels) || !m.channels.every(c => (EGRESS_CHANNELS as readonly string[]).includes(c))) {
    throw new TypeError('manifest channels must be known egress channels')
  }
  if (m.implementation_sha256 !== undefined && (typeof m.implementation_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(m.implementation_sha256))) {
    throw new TypeError('manifest implementation_sha256 must be a lowercase SHA-256 hex digest')
  }
  if (m.immutable_roots !== undefined && (!Array.isArray(m.immutable_roots) || !m.immutable_roots.every(str))) {
    throw new TypeError('manifest immutable_roots must be non-empty paths')
  }
  if (m.interpreters !== undefined && (!Array.isArray(m.interpreters) || !m.interpreters.every(x => typeof x === 'string' && isInterpreter(x)))) {
    throw new TypeError(`manifest interpreters must list only: ${INTERPRETERS.join(', ')}`)
  }
  return {
    tool: m.tool, version: m.version, effects: [...m.effects], channels: [...m.channels],
    ...(m.implementation_sha256 !== undefined ? { implementation_sha256: m.implementation_sha256 } : {}),
    ...(m.immutable_roots !== undefined ? { immutable_roots: [...m.immutable_roots] } : {}),
    ...(m.interpreters !== undefined ? { interpreters: [...m.interpreters] } : {}),
  }
}
