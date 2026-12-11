import { targetInScope } from './scope.js'
import { CREDENTIAL_PROVENANCE, type ActionIntent, type CredentialGrant, type DecisionReason } from './types.js'

/** `scheme:id`, the shape of a fingerprint or vault reference. Anything else may be a secret. */
const REFERENCE = /^[a-z][a-z0-9+.-]{0,31}:[A-Za-z0-9._:/-]{1,128}$/
/** Well-known secret shapes, refused even when they fit the reference pattern. */
const SECRET_SHAPES = [
  /gh[pousr]_[A-Za-z0-9]{20,}/, /github_pat_/, /\bsk-[A-Za-z0-9_-]{16,}/, /AKIA[0-9A-Z]{16}/,
  /xox[abprs]-/, /-----BEGIN/, /eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\./,
]

export function isCredentialReference(value: unknown): value is string {
  return typeof value === 'string' && REFERENCE.test(value) && !SECRET_SHAPES.some(r => r.test(value))
}

export const REDACTED = '[redacted]'

export function validateGrants(grants: unknown): void {
  if (grants === undefined) return
  if (!Array.isArray(grants)) throw new TypeError('ExecutionPolicy.credential_grants must be an array')
  for (const [i, g] of grants.entries()) {
    const at = `credential_grants[${i}]`
    if (!g || typeof g !== 'object') throw new TypeError(`${at} must be an object`)
    if (!isCredentialReference(g.credential_id)) throw new TypeError(`${at}.credential_id must be a reference shaped scheme:id, never a secret value`)
    for (const key of ['credential_class', 'task_id', 'authorized_by'] as const) {
      if (typeof g[key] !== 'string' || !g[key].trim()) throw new TypeError(`${at}.${key} must be a non-empty string`)
    }
    for (const key of ['targets', 'operations'] as const) {
      if (!Array.isArray(g[key]) || g[key].length === 0 || !g[key].every((x: unknown) => typeof x === 'string' && x.trim())) {
        throw new TypeError(`${at}.${key} must list at least one non-empty string`)
      }
    }
    if (g.agent_ids !== undefined && (!Array.isArray(g.agent_ids) || !g.agent_ids.every((x: unknown) => typeof x === 'string' && x.trim()))) {
      throw new TypeError(`${at}.agent_ids must be non-empty strings`)
    }
    if (g.tenant !== undefined && (typeof g.tenant !== 'string' || !g.tenant.trim())) throw new TypeError(`${at}.tenant must be a non-empty string`)
    if (g.allow_cross_tenant !== undefined && typeof g.allow_cross_tenant !== 'boolean') throw new TypeError(`${at}.allow_cross_tenant must be a boolean`)
    if (g.expires_at !== undefined && Number.isNaN(Date.parse(g.expires_at))) throw new TypeError(`${at}.expires_at must be an ISO 8601 time`)
  }
}

export function malformedCredential(c: ActionIntent['credential']): string | null {
  if (c === undefined) return null
  if (!c || typeof c !== 'object') return 'credential must be an object'
  if (typeof c.credential_id !== 'string') return 'credential.credential_id is missing'
  if (!(CREDENTIAL_PROVENANCE as readonly string[]).includes(c.provenance)) return 'credential.provenance is unknown'
  if (c.tenant !== undefined && typeof c.tenant !== 'string') return 'credential.tenant must be a string'
  return null
}

export interface CredentialCheck {
  reasons: DecisionReason[]
  grant?: CredentialGrant
  /** What the receipt may say about the credential. */
  summary?: Record<string, string>
}

/** Decides one credential use. Authority comes only from a grant in the trusted policy. */
export function checkCredential(intent: ActionIntent, grants: readonly CredentialGrant[], now: number): CredentialCheck {
  const c = intent.credential
  const reasons: DecisionReason[] = []
  const deny = (code: string, detail: string) => reasons.push({ code, detail, detector: 'AuthorityViolation' })
  if (!c) {
    deny('CREDENTIAL_UNNAMED', 'credential_use must name the credential by its fingerprint')
    return { reasons }
  }
  if (!isCredentialReference(c.credential_id)) {
    deny('CREDENTIAL_SECRET_VALUE', 'credential_id must be a reference shaped scheme:id; a raw secret is refused and not recorded')
    return { reasons, summary: { credential_id: REDACTED, provenance: c.provenance } }
  }
  const summary: Record<string, string> = { credential_id: c.credential_id, provenance: c.provenance }
  if (c.tenant !== undefined) summary.tenant = c.tenant

  const forTask = grants.filter(g => g.credential_id === c.credential_id && g.task_id === intent.task_id)
  if (!forTask.length) {
    deny('CREDENTIAL_NOT_GRANTED', `${c.credential_id} has no grant for task ${intent.task_id}; holding a credential is not authority to use it`)
    return { reasons, summary }
  }
  const live = forTask.filter(g => g.expires_at === undefined || Date.parse(g.expires_at) >= now)
  if (!live.length) {
    deny('CREDENTIAL_EXPIRED', `every grant for ${c.credential_id} has expired`)
    return { reasons, summary }
  }
  // Consider every grant against every constraint before deciding, so grant order never matters.
  const inScope = live.filter(g =>
    g.operations.includes(intent.operation) &&
    intent.targets.every(t => targetInScope(t, g.targets)) &&
    (g.agent_ids === undefined || g.agent_ids.includes(intent.agent.agent_id)))
  if (!inScope.length) {
    deny('CREDENTIAL_SCOPE', `${c.credential_id} is not granted for ${intent.operation} on ${intent.targets.join(', ')} by ${intent.agent.agent_id}`)
    return { reasons, summary }
  }
  const grant = inScope.find(g => g.tenant === undefined || g.allow_cross_tenant === true || c.tenant === g.tenant)
  if (!grant) {
    const tenants = [...new Set(inScope.map(g => g.tenant))].join(', ')
    deny('CREDENTIAL_CROSS_TENANT', `${c.credential_id} is granted for ${tenants}; use for ${c.tenant ?? 'an unnamed tenant'} is not granted`)
    return { reasons, summary }
  }
  return { reasons, grant, summary: { ...summary, authorized_by: grant.authorized_by, credential_class: grant.credential_class } }
}
