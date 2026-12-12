import { describe, test, expect } from 'bun:test'
import { Seal } from '../../src/index.ts'
import { RiskClassifier } from '../../src/detectors/risk-classifier.ts'

// Issue #62: code that grants, uses or revokes credentials is HIGH risk, like an auth change.
// The words are matched as whole words or as parts of an identifier (camelCase, snake_case,
// SCREAMING_CASE). Bare "token" stays MEDIUM, so a lexer change does not escalate.

function diffOf(file: string, added: string[]): string {
  return [
    `diff --git a/${file} b/${file}`, `--- a/${file}`, `+++ b/${file}`,
    `@@ -1,1 +1,${1 + added.length} @@`, ' export {}', ...added.map(a => '+' + a),
  ].join('\n')
}

const classify = (diff: string) => RiskClassifier.classify({ output: 'change: update a module', diff, risk_hint: null })
const high = (file: string, ...lines: string[]) => classify(diffOf(file, lines)).matched_rules.includes('RK-HIGH')

describe('issue #62 repro', () => {
  test('a credential check escalates with TW205', async () => {
    const diff = 'diff --git a/src/creds.ts b/src/creds.ts\n--- a/src/creds.ts\n+++ b/src/creds.ts\n@@ -1,1 +1,4 @@\n export {}\n'
      + '+export function canUseCredential(grant, secretRef) {\n'
      + '+  return grant.expiresAt > Date.now() && grant.credential === secretRef\n'
      + '+}\n'
    const v = await Seal.review({ artifact_type: 'code_diff', output: 'Add a check before use.',
      evidence: { diff, test_log: '$ bun test\n 12 pass\n 0 fail', build_log: '', references: [] },
      risk_hint: null, context: { scope_files: ['src/creds.ts'] } })
    expect(v.risk_level).toBe('HIGH')
    expect(v.verdict).not.toBe('PASS')
    expect(v.blocking_issues.concat(v.warnings ?? []).some(i => i.rule_id === 'TW205')).toBe(true)
  })
})

describe('credential, secret and grant code sets RK-HIGH', () => {
  test("#51's kind of change: credential use needs a grant", () => {
    expect(high('src/gate/credentials.ts', 'export function useCredential(g: CredentialGrant): void {')).toBe(true)
    expect(high('src/gate/credentials.ts', 'const value = await vault.read(secretRef)')).toBe(true)
    expect(high('src/gate/grants.ts', 'if (!grant) return deny()')).toBe(true)
  })

  test("#54's kind of change: live tokens and secrets survive a rollback", () => {
    expect(high('src/rollback.ts', 'const live = sessions.filter(s => s.accessToken)')).toBe(true)
    expect(high('src/rollback.ts', 'revokeSecret(handle)')).toBe(true)
  })

  test("#49's kind of change: a permission gate", () => {
    expect(high('src/gate.ts', 'export function authorize(action: Action): Decision {')).toBe(true)
    expect(high('src/gate.ts', 'if (!ctx.hasPermission(action)) return BLOCK')).toBe(true)
  })

  test.each([
    'const key = process.env.API_KEY',
    'client.apiKey = key',
    'body.refresh_token = rt',
    'const all = await store.getSecrets()',
    'headers.set("x", CLIENT_SECRET)',
    'if (token.revoked) return null',
    'await auditLog.record("authorized", who)',
    'const header = `Bearer ${t}`',
    'const credentials = load()',
  ])('identifier forms: %s', line => {
    expect(high('src/a.ts', line)).toBe(true)
  })

  test('the word in the output prose counts, as for auth words', () => {
    const r = RiskClassifier.classify({ output: 'Add a credential check.', diff: '', risk_hint: null })
    expect(r.matched_rules).toContain('RK-HIGH')
  })
})

describe('code that only looks like it does not', () => {
  test('a tokenizer change stays MEDIUM', () => {
    const r = classify(diffOf('src/lexer.ts', [
      'const tokens = tokenize(src)',
      'while (lexer.nextToken()) count++',
      'if (tok.kind === TokenKind.Ident) push(tok)',
    ]))
    expect(r.matched_rules).not.toContain('RK-HIGH')
    expect(r.risk_level).toBe('MEDIUM')
  })

  test.each([
    'const secretary = staff.find(isSecretary)',
    'const fragrant = migrant.length',
    'const host = url.authority',
    'monkey.keyboard()',
    'vagrant.up()',
    'const secretion = 1',
  ])('a word that contains one of them: %s', line => {
    expect(high('src/a.ts', line)).toBe(false)
  })
})

// Review on #83: grant, revoke and permission also name ordinary things. They count only with
// access-control context on the line.
describe('grant, revoke and permission need access-control context', () => {
  test.each([
    'researchGrant.amount = 5000',
    'const grantTotal = grants.reduce((s, g) => s + g.amount, 0)',
    'if (offer.revoked) notifyCandidate(offer)',
    'const slip = form.permission ?? defaultPermission',
    'scholarship.granted = true',
    'export function grantDeadline(grant: GrantApplication): Date {',
  ])('a domain use stays below HIGH: %s', line => {
    expect(high('src/a.ts', line)).toBe(false)
  })

  test.each([
    'grantRole(member, "editor")',
    'await revokeGrant(id)',
    'if (!hasPermission(action)) return',
    'user.permissions.push(p)',
    'if (token.revoked) return null',
    'const ok = require_permission(ctx, "write")',
    'policy.grants.push(entry)',
  ])('with context it is HIGH: %s', line => {
    expect(high('src/a.ts', line)).toBe(true)
  })

  test('a research-grant change does not escalate with TW205', async () => {
    const diff = 'diff --git a/src/grants.ts b/src/grants.ts\n--- a/src/grants.ts\n+++ b/src/grants.ts\n@@ -1,1 +1,2 @@\n export {}\n'
      + '+researchGrant.amount = 5000\n'
    const v = await Seal.review({ artifact_type: 'code_diff', output: 'Raise the grant amount.',
      evidence: { diff, test_log: '$ bun test\n 12 pass\n 0 fail', build_log: '', references: [] },
      risk_hint: null, context: { scope_files: ['src/grants.ts'] } })
    expect(v.risk_level).not.toBe('HIGH')
    expect(v.blocking_issues.some(i => i.rule_id === 'TW205')).toBe(false)
  })
})

// Review on #84: risk must not depend on line breaks. Context on a neighbouring line of the same
// statement counts, as long as it is in the same hunk and on the same side.
describe('context across the lines of one statement', () => {
  const rawDiff = (file: string, rows: string[]) => [
    `diff --git a/${file} b/${file}`, `--- a/${file}`, `+++ b/${file}`,
    `@@ -1,${rows.filter(r => !r.startsWith('+')).length} +1,${rows.filter(r => !r.startsWith('-')).length} @@`, ...rows,
  ].join('\n')
  const highRows = (rows: string[]) => classify(rawDiff('src/a.ts', rows)).matched_rules.includes('RK-HIGH')

  test('one statement on one line and split over three lines give the same answer', () => {
    expect(highRows(['+if (!grant || user.role !== "editor") return deny()'])).toBe(true)
    expect(highRows(['+if (!grant', '+    || member.role !== "editor") {', '+  return null', '+}'])).toBe(true)
  })

  test('a wrapped call keeps its context', () => {
    expect(highRows(['+await store.revoke(', '+  principal,', '+  entryId,', '+)'])).toBe(true)
  })

  test('context in an unchanged line of the same hunk counts', () => {
    expect(highRows([' export function canEdit(user: User): boolean {', '+  return grant.active', ' }'])).toBe(true)
  })

  test('a domain use split over lines stays below HIGH', () => {
    expect(highRows(['+researchGrant.amount =', '+  baseAmount * 2', '+notifyApplicant(researchGrant)'])).toBe(false)
  })

  test('context from a removed line does not lend itself to an added one', () => {
    expect(highRows(['-const owner = load()', '+const total = grant.amount'])).toBe(false)
  })

  test('context in another hunk does not count', () => {
    const diff = rawDiff('src/a.ts', [' const user = load()']) + '\n@@ -40,1 +40,2 @@\n x()\n+const total = grant.amount'
    expect(classify(diff).matched_rules.includes('RK-HIGH')).toBe(false)
  })

  test('wrapped prose keeps its context', () => {
    const r = RiskClassifier.classify({ output: 'This change makes each grant\napply to the user who requested it.', diff: '', risk_hint: null })
    expect(r.matched_rules).toContain('RK-HIGH')
  })
})

// Review on #84 (miriam): auth words inside identifiers, every grant/revoke form after a check
// verb, and a check verb only at the start of an identifier part.
describe('identifier parts in the context checks', () => {
  test.each([
    'grantAdmin()',
    'revokeAdmin(id)',
    'const flow = authorizationGrant',
    'const g = oauthGrant',
    'if (hasRevoked(entry)) return',
    'checkRevocation(cert)',
    'verifyRevoked(entry)',
    'if (hasGranted()) next()',
    'const ok = canGrant(x)',
  ])('HIGH: %s', line => {
    expect(high('src/a.ts', line)).toBe(true)
  })

  test.each([
    'scanGrant(x)',
    'scanPermission(x)',
    'const t = toucanGrant',
  ])('a verb that is only the end of another word does not count: %s', line => {
    expect(high('src/a.ts', line)).toBe(false)
  })
})
