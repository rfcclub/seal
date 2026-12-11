// A tiny stand-in for the runner that owns sequence generation (Orca in practice): it starts the
// fixture order API, runs operation sequences against it over HTTP, and records seal.api-trace/1 traces.
// Run directly to replay a sequence:
//   bun tests/workflow/orders-runner.ts [--bug] create:customer pay:customer ship:warehouse refund:support
import { execFileSync, spawn, type ChildProcess } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtempSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { API_TRACE_SCHEMA, workflowModelDigest, type ApiTrace, type ApiTraceStep, type WorkflowModel } from '../../src/index.ts'

export const ORDER_MODEL: WorkflowModel = {
  id: 'order',
  states: ['NEW', 'PAID', 'SHIPPED', 'REFUNDED'],
  transitions: [
    { operation: 'create', from: null, to: 'NEW', roles: ['customer'] },
    { operation: 'pay', from: 'NEW', to: 'PAID', roles: ['customer'] },
    { operation: 'ship', from: 'PAID', to: 'SHIPPED', roles: ['warehouse'] },
    { operation: 'refund', from: 'PAID', to: 'REFUNDED', roles: ['support'] },
  ],
}

export const SOURCE = join(import.meta.dir, 'fixtures', 'orders', 'OrderApi.java')
export const sourceSha = () => createHash('sha256').update(readFileSync(SOURCE)).digest('hex')
/** The build under review: the source plus the bug switch, so the buggy build has its own hash. */
export const buildSha = (bug: boolean) => createHash('sha256').update(readFileSync(SOURCE)).update(bug ? '\0refund-after-ship' : '\0').digest('hex')

export type Op = { operation: string; roles: string[] }
export const op = (s: string): Op => {
  const [operation, roles = ''] = s.split(':')
  return { operation, roles: roles ? roles.split('+') : [] }
}

export class OrderServer {
  private constructor(private child: ChildProcess, readonly base: string) {}

  static async start(bug: boolean): Promise<OrderServer> {
    const dir = mkdtempSync(join(tmpdir(), 'seal-orders-'))
    execFileSync('javac', ['-d', dir, SOURCE], { stdio: 'pipe' })
    const child = spawn('java', [...(bug ? ['-Dorders.bug=refund-after-ship'] : []), '-cp', dir, 'OrderApi'], { stdio: ['ignore', 'pipe', 'pipe'] })
    const port = await new Promise<number>((resolve, reject) => {
      let out = ''
      const timer = setTimeout(() => reject(new Error('the order API did not start')), 20_000)
      child.stdout!.on('data', (c: Buffer) => {
        out += c.toString()
        const m = /PORT (\d+)/.exec(out)
        if (m) { clearTimeout(timer); resolve(Number(m[1])) }
      })
      child.on('exit', code => { clearTimeout(timer); reject(new Error(`the order API exited with ${code}`)) })
    })
    return new OrderServer(child, `http://127.0.0.1:${port}`)
  }

  stop(): void { this.child.kill('SIGKILL') }

  async run(ops: Op[], bug: boolean, id: string, seed = 1): Promise<ApiTrace> {
    await fetch(`${this.base}/reset`, { method: 'POST' })
    const steps: ApiTraceStep[] = []
    let modelState: string | null = null
    let modelRefunds = 0
    let orderId: number | null = null
    for (const o of ops) {
      const path = o.operation === 'create' ? '/orders' : `/orders/${orderId ?? 0}/${o.operation}`
      const res = await fetch(`${this.base}${path}`, { method: 'POST', headers: { 'X-User': o.roles[0] ?? 'anonymous', 'X-Roles': o.roles.join(',') } })
      const body = await res.text()
      if (o.operation === 'create' && res.status === 201) orderId = JSON.parse(body).id
      const view = orderId === null ? null : await (await fetch(`${this.base}/orders/${orderId}`)).json() as { state: string; refunds: number }
      // The runner's own model, which Seal checks against its policy rather than trusting.
      const t = ORDER_MODEL.transitions.find(x => x.operation === o.operation && x.from === modelState)
      if (t && (!t.roles || t.roles.some(r => o.roles.includes(r)))) {
        modelState = t.to
        if (o.operation === 'refund') modelRefunds++
      }
      steps.push({
        operation: o.operation,
        identity: { subject: o.roles[0] ?? 'anonymous', roles: o.roles },
        request: { method: 'POST', path },
        response: { status: res.status, body_sha256: createHash('sha256').update(body).digest('hex') },
        expected_state: modelState,
        observed_state: view?.state ?? null,
        side_effects: [{ name: 'refunds issued', expected: modelRefunds, observed: view?.refunds ?? 0 }],
      })
    }
    return {
      schema: API_TRACE_SCHEMA,
      trace_id: id,
      workflow_id: ORDER_MODEL.id,
      model_sha256: workflowModelDigest(ORDER_MODEL),
      target: { revision: bug ? 'fixture-buggy' : 'fixture', sha256: buildSha(bug), framework: 'jdk-httpserver' },
      environment: { reset: 'POST /reset on a fresh OrderApi process', isolated: true, seed, external_dependencies: [] },
      recorded_at: new Date().toISOString(),
      steps,
      replay_command: `bun tests/workflow/orders-runner.ts${bug ? ' --bug' : ''} ${ops.map(o => `${o.operation}:${o.roles.join('+')}`).join(' ')}`,
    }
  }

  /** Greedy one-step-at-a-time shrinking of a failing sequence, kept while it still fails. */
  async minimize(ops: Op[], bug: boolean, fails: (t: ApiTrace) => boolean): Promise<Op[]> {
    let cur = ops
    for (let i = cur.length - 1; i >= 0; i--) {
      const candidate = cur.filter((_, j) => j !== i)
      if (candidate.length && fails(await this.run(candidate, bug, 'shrink'))) cur = candidate
    }
    return cur
  }
}

if (import.meta.main) {
  const args = process.argv.slice(2)
  const bug = args.includes('--bug')
  const server = await OrderServer.start(bug)
  try {
    console.log(JSON.stringify(await server.run(args.filter(a => a !== '--bug').map(op), bug, 'replay'), null, 1))
  } finally {
    server.stop()
  }
}
