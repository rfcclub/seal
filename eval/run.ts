/**
 * Issue #80: run Seal over the labelled corpus and print false positives and false negatives.
 *
 *   bun run eval                     table per rule, per case and overall
 *   bun run eval --json [file]       the report as JSON (stdout, or the file)
 *   bun run eval --write-baseline    record the current numbers in eval/baseline.json
 *
 * It runs in its own process, so nothing a caller registered on Seal (LLM overlay, adjudicator,
 * extensions) is set here. Exits 0 whatever Seal gets wrong: it measures, it does not gate. Exits 2 on bad usage or a
 * malformed case file.
 */
import { writeFileSync } from 'node:fs'
import { runEval, baselineOf, BASELINE_PATH, type EvalReport } from './lib.ts'

function table(r: EvalReport): string {
  const out: string[] = []
  out.push(`Seal eval: ${r.cases} cases`)
  out.push('')
  out.push('Per rule (a rule counts once per case):')
  out.push(`  ${'rule'.padEnd(10)} ${'TP'.padStart(4)} ${'FP'.padStart(4)} ${'FN'.padStart(4)}`)
  for (const [id, c] of Object.entries(r.rules)) out.push(`  ${id.padEnd(10)} ${String(c.tp).padStart(4)} ${String(c.fp).padStart(4)} ${String(c.fn).padStart(4)}`)
  out.push(`  ${'all'.padEnd(10)} ${String(r.flags.tp).padStart(4)} ${String(r.flags.fp).padStart(4)} ${String(r.flags.fn).padStart(4)}`)
  out.push('')
  out.push('Per case:')
  for (const c of r.per_case) {
    const mark = c.verdict_result === 'right' ? 'ok' : c.verdict_result === 'too_strict' ? 'FP' : 'FN'
    const parts = [`${mark.padEnd(3)}${c.id.padEnd(10)}${c.verdict.padEnd(21)}expected ${c.expected_verdict}`]
    if (c.fp.length) parts.push(`  false+: ${c.fp.join(', ')}`)
    if (c.fn.length) parts.push(`  missed: ${c.fn.join(', ')}`)
    out.push('  ' + parts.join(''))
  }
  out.push('')
  const { right, too_strict, too_lenient } = r.verdicts
  out.push(`Verdicts: ${right} right, ${too_strict} too strict (false positive), ${too_lenient} too lenient (false negative)`)
  out.push(`Flags: ${r.flags.tp} right, ${r.flags.fp} false positive, ${r.flags.fn} false negative`)
  out.push('PASS and PASS_WITH_WARNINGS count as the same verdict.')
  return out.join('\n')
}

const args = process.argv.slice(2)
let jsonOut: string | null | undefined // undefined: no --json; null: stdout; string: file
let writeBaseline = false
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--write-baseline') writeBaseline = true
  else if (args[i] === '--json') jsonOut = args[i + 1] && !args[i + 1].startsWith('--') ? args[++i] : null
  else {
    console.error(`unknown argument: ${args[i]}\nusage: bun run eval [--json [file]] [--write-baseline]`)
    process.exit(2)
  }
}

let report: EvalReport
try {
  report = await runEval()
} catch (err) {
  console.error((err as Error).message)
  process.exit(2)
}

if (jsonOut !== undefined) {
  const text = JSON.stringify(report, null, 2) + '\n'
  if (jsonOut) writeFileSync(jsonOut, text)
  else process.stdout.write(text)
} else {
  console.log(table(report))
}
if (writeBaseline) {
  writeFileSync(BASELINE_PATH, JSON.stringify(baselineOf(report), null, 2) + '\n')
  console.error(`wrote ${BASELINE_PATH}`)
}
