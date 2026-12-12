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
    'if (entry.revoked) return null',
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
