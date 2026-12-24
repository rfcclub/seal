import { makeIssue, type SealIssue, type Verdict } from '../types.js'

type RecordValue = Record<string, unknown>
type Issue = Pick<SealIssue, 'type' | 'severity' | 'required_verdict'>
type Effect = { id: string; target: string; kind: 'write' | 'remove' | 'use'; value?: string }
type Constraint = { target: string; kind: 'read_only' | 'required' | 'only'; allowed: string[] }
const sections = ['REQUIRE', 'PRESERVE', 'VERIFY', 'FAILS'] as const
const checkers = ['MACHINE', 'JUDGE', 'OWNER'] as const
const needKinds = ['READ', 'WRITE', 'TOOL_READ', 'TOOL_WRITE'] as const
const effectKinds = ['write', 'remove', 'use'] as const
const constraintKinds = ['read_only', 'required', 'only'] as const

function invalid(path: string): never {
  throw new TypeError(`Invalid Forge plan field: ${path}`)
}

function record(value: unknown, path: string): RecordValue {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) invalid(path)
  return value as RecordValue
}

function string(value: unknown, path: string): string {
  if (typeof value !== 'string' || !value.trim()) invalid(path)
  return value
}

function list<T>(value: unknown, path: string, parse: (value: unknown, path: string) => T): T[] {
  if (!Array.isArray(value)) invalid(path)
  return Array.from(value, (entry, index) => parse(entry, `${path}[${index}]`))
}

function optionalList<T>(value: unknown, path: string, parse: (value: unknown, path: string) => T): T[] {
  return value === undefined ? [] : list(value, path, parse)
}

function member<T extends string>(value: unknown, path: string, allowed: readonly T[]): T {
  if (typeof value !== 'string' || !(allowed as readonly string[]).includes(value)) invalid(path)
  return value as T
}

function optionalText(value: unknown, path: string): string | undefined {
  if (value == null) return undefined
  if (typeof value !== 'string') invalid(path)
  return value.trim() || undefined
}

function parseConstraint(input: unknown, path: string): Constraint {
  const value = record(input, path)
  const kind = member(value.kind, `${path}.kind`, constraintKinds)
  return {
    target: string(value.target, `${path}.target`),
    kind,
    allowed: kind === 'only' ? list(value.allowed, `${path}.allowed`, string) : [],
  }
}

function parseClaim(input: unknown, path: string) {
  const value = record(input, path)
  const section = member(value.section, `${path}.section`, sections)
  const task = value.task == null && section === 'REQUIRE' ? undefined : string(value.task, `${path}.task`)
  const condition = section === 'FAILS' ? string(value.condition, `${path}.condition`) : undefined
  const text = string(value.text, `${path}.text`)
  return {
    id: string(value.id, `${path}.id`),
    section,
    text, condition,
    task,
    examples: optionalList(value.examples, `${path}.examples`, string),
    covers: optionalList(value.covers, `${path}.covers`, string),
    constraint: value.constraint === undefined ? undefined : parseConstraint(value.constraint, `${path}.constraint`),
    checks: list(value.checks, `${path}.checks`, (input, path) => {
      const check = record(input, path)
      return {
        by: member(check.by, `${path}.by`, checkers),
        command: optionalText(check.command, `${path}.command`),
        writtenBy: optionalText(check.writtenBy, `${path}.writtenBy`),
        how: optionalText(check.how, `${path}.how`),
      }
    }),
  }
}

function parsePlan(input: unknown, path: string) {
  const value = record(input, path)
  if (value.sealPlanVersion !== undefined && value.sealPlanVersion !== 1) invalid(`${path}.sealPlanVersion`)
  const goalId = string(value.goalId, `${path}.goalId`)
  string(value.feature, `${path}.feature`)
  const claims = list(value.claims, `${path}.claims`, parseClaim)
  const decisions = optionalList(value.decisions, `${path}.decisions`, (input, path) => {
    const decision = record(input, path)
    return {
      id: string(decision.id, `${path}.id`),
      question: string(decision.question, `${path}.question`),
      default: string(decision.default, `${path}.default`),
    }
  })
  const needs = optionalList(value.needs, `${path}.needs`, (input, path) => {
    const need = record(input, path)
    return {
      id: string(need.id, `${path}.id`),
      target: string(need.target, `${path}.target`),
      task: string(need.task, `${path}.task`),
      kind: member(need.kind, `${path}.kind`, needKinds),
    }
  })
  const effects = value.effects === undefined ? undefined : list(value.effects, `${path}.effects`, (input, path): Effect => {
    const effect = record(input, path)
    const kind = member(effect.kind, `${path}.kind`, effectKinds)
    return {
      id: path,
      kind,
      target: string(effect.target, `${path}.target`),
      ...(kind === 'use' ? { value: string(effect.value, `${path}.value`) } : {}),
    }
  })
  const ids = [...claims, ...decisions, ...needs].map(line => line.id)
  if (new Set(ids).size !== ids.length) invalid(`${path} duplicate line IDs`)
  return {
    sealPlanVersion: value.sealPlanVersion, goalId, claims, decisions, needs, effects,
    part: value.part == null ? undefined : string(value.part, `${path}.part`),
    tasks: optionalList(value.tasks, `${path}.tasks`, string),
    refines: optionalList(value.refines, `${path}.refines`, string),
  }
}

type Plan = ReturnType<typeof parsePlan>
type Claim = Plan['claims'][number]
const isOutcome = (claim: Claim) => claim.section === 'VERIFY' || claim.section === 'FAILS'
type Report = (rule: string, criterion: string, evidence: string, issue: Issue) => void
const mismatch = { type: 'SPEC_MISMATCH', severity: 'HIGH', required_verdict: 'BLOCK' } as const
const unresolved = { type: 'AMBIGUITY', severity: 'HIGH', required_verdict: 'ESCALATE_TO_REVIEWER' } as const
const soft = { type: 'TEST_GAP', severity: 'LOW' } as const

function reviewPart(plan: Plan, parent: Plan, report: Report) {
  const outcomes = new Map(parent.claims.filter(isOutcome).map(line => [line.id, line]))
  const items = new Set([...plan.tasks, ...plan.claims.map(line => line.task), ...plan.needs.map(line => line.task)])
  const refinements = new Set(plan.refines)
  const covered = new Set<string>()
  const unverified = new Set<string>()
  for (const id of refinements) {
    if (!outcomes.has(id)) invalid(`plan.refines unknown parent outcome "${id}"`)
  }
  for (const line of plan.claims) {
    for (const id of line.covers) {
      const outcome = outcomes.get(id)
      if (!isOutcome(line) || !outcome) invalid(`plan claim "${line.id}" covers invalid parent outcome "${id}"`)
      if (outcome.section === 'FAILS' &&
          (line.section !== 'FAILS' || line.condition !== outcome.condition || line.text !== outcome.text ||
           !line.checks.some(check => check.by === 'MACHINE' && check.command && check.writtenBy !== line.task))) {
        unverified.add(id)
        continue
      }
      covered.add(id)
    }
  }
  for (const line of outcomes.values()) {
    if ((refinements.has(line.id) || items.has(line.task)) && !covered.has(line.id)) {
      if (unverified.has(line.id)) {
        report('FP009', line.id, `Parent failure outcome "${line.id}" has a link but no matching independently checked failure condition and outcome.`, unresolved)
      } else {
        report('FP001', line.id, `Parent outcome "${line.id}" has no linked child outcome.`, mismatch)
      }
    }
  }
  const effects: Effect[] = [
    ...(plan.effects ?? []),
    ...plan.needs.filter(need => need.kind === 'WRITE' || need.kind === 'TOOL_WRITE')
      .map(need => ({ id: need.id, target: need.target, kind: 'write' as const })),
  ]
  for (const line of parent.claims.filter(line => line.section === 'PRESERVE')) {
    const constraint = line.constraint
    let conflict = false
    for (const effect of effects) {
      if (constraint?.target !== effect.target) continue
      const violates = (constraint.kind === 'read_only' && effect.kind !== 'use') ||
        (constraint.kind === 'required' && effect.kind === 'remove') ||
        (constraint.kind === 'only' && (effect.kind !== 'use' || effect.value === undefined || !constraint.allowed.includes(effect.value)))
      if (violates) {
        report('FP002', line.id, `Child effect "${effect.id}" violates inherited preserve "${line.id}".`, mismatch)
        conflict = true
      }
    }
    if (!conflict && (!constraint || plan.effects === undefined)) {
      report('FP003', line.id, `Cannot check inherited preserve "${line.id}" without a structured constraint and child effect inventory.`, unresolved)
    }
  }
  const inheritedAllows = parent.claims.filter(line => line.section === 'PRESERVE' && line.constraint?.kind === 'only')
  for (const line of plan.claims.filter(line => line.section === 'PRESERVE' && line.constraint?.kind === 'only')) {
    for (const inherited of inheritedAllows) {
      if (line.constraint?.target === inherited.constraint?.target &&
          line.constraint?.allowed.some(value => !inherited.constraint?.allowed.includes(value))) {
        report('FP002', inherited.id, `Child preserve "${line.id}" widens inherited preserve "${inherited.id}".`, mismatch)
      }
    }
  }
  const defaults = new Map(parent.decisions.map(decision => [decision.id, decision]))
  for (const decision of plan.decisions) {
    const inherited = defaults.get(decision.id)
    if (inherited?.question !== decision.question || inherited.default !== decision.default) {
      report('FP007', decision.id, `Child decision "${decision.id}" needs an owner answer.`, unresolved)
    }
  }
}

/** Review a Forge PlanSpec-shaped goal or part using only the supplied JSON data. */
export function reviewForgePlan(input: unknown, parentInput?: unknown) {
  const plan = parsePlan(input, 'plan')
  const parent = parentInput === undefined ? undefined : parsePlan(parentInput, 'parent')
  if (plan.part ? !parent || parent.part || parent.goalId !== plan.goalId : parent !== undefined) {
    invalid('parent: a part requires a root plan of the same goal')
  }
  if (!parent && (plan.refines.length || plan.claims.some(line => line.covers.length))) {
    invalid('parent: coverage references require a part')
  }
  const findings: SealIssue[] = []
  const report: Report = (rule_id, criterion_ref, evidence, issue) => {
    findings.push(makeIssue({ ...issue, rule_id, criterion_ref, evidence, layer: 'L1', source: 'core' }))
  }
  if (plan.sealPlanVersion !== 1 || (parent && parent.sealPlanVersion !== 1)) {
    report('FP008', plan.goalId, 'Forge native JSON needs a version 1 Seal plan adapter with reviewed coverage and effects.', unresolved)
  } else if (parent) reviewPart(plan, parent, report)
  for (const line of plan.claims) {
    const machine = line.checks.filter(check => check.by === 'MACHINE' && check.command)
    const observable = machine.length > 0 || line.examples.some(example => /\S\s*(?:->|→)\s*\S/.test(example)) ||
      line.checks.some(check => check.by !== 'MACHINE' && check.how)
    if (!observable && !(line.section === 'REQUIRE' && line.checks.some(check => check.by === 'OWNER'))) {
      report('FP004', line.id, `Claim "${line.id}" has no command, observable example or described observation.`, soft)
    }
    if (machine.some(check => line.task !== undefined && check.writtenBy === line.task)) {
      report('FP006', line.id, `Claim "${line.id}" has a machine test written by its owning item.`, soft)
    }
    if (line.section !== 'REQUIRE' && !machine.some(check => line.task === undefined || check.writtenBy !== line.task)) {
      report('FP005', line.id, `Claim "${line.id}" has no independent machine check.`, soft)
    }
  }
  const blocking_issues = findings.filter(issue => issue.is_blocking)
  const non_blocking_issues = findings.filter(issue => !issue.is_blocking)
  const verdict: Verdict = blocking_issues.some(issue => issue.required_verdict === 'BLOCK') ? 'BLOCK'
    : blocking_issues.length ? 'ESCALATE_TO_REVIEWER'
    : non_blocking_issues.length ? 'PASS_WITH_WARNINGS' : 'PASS'
  return { verdict, blocking_issues, non_blocking_issues, deterministic_findings: findings }
}
