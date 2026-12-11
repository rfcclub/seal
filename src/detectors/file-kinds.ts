/**
 * What kind of file a diff path is, for the rules that read changed lines (issue #32).
 *
 * - Documentation: no rule reads its added or removed lines.
 * - Test file: only the wording rules (CL402 hedging, AX502 deployment wording) skip it. Rules
 *   about dangerous commands, auth and data still read it, because test code runs for real in CI.
 *
 * Both checks look at the path alone. A line whose file is unknown (text outside a diff, a hunk
 * with no file header) is never skipped.
 */

// .mdx is left out: it carries JavaScript expressions and imports that a site build runs.
const DOC_EXTENSION = /\.(?:md|markdown|rst|adoc|txt)$/i

// Files with a documentation extension that are not documentation: agent instructions an agent
// acts on, and build or dependency lists.
const NOT_DOC_NAME = /^(?:claude(?:\.local)?\.md|agents\.md|gemini\.md|skill\.md|soul\.md|axioms\.md|prime\.md|copilot-instructions\.md|requirements[\w.-]*\.txt|constraints[\w.-]*\.txt|cmakelists\.txt)$/i
// Folders whose files configure agents or the repository rather than document it.
const NOT_DOC_DIR = /(?:^|\/)(?:\.claude|\.cursor|\.windsurf|\.github|0_SOUL)\//i

// The same directories and JS/TS names as isTestPath in open PR #14 (AX501), plus shared fixture
// folders and the Go and Python naming conventions.
const TEST_DIR = /(?:^|\/)(?:__tests__|tests|test|test-fixtures|__fixtures__)\//
const TEST_FILE = /(?:\.(?:test|spec)\.[cm]?[jt]sx?|_test\.go|_test\.py)$|(?:^|\/)test_[^/]*\.py$/

function normalise(path: string): string {
  return path.trim().replace(/\\/g, '/').replace(/^\.\//, '')
}

export function isDocPath(path: string): boolean {
  const p = normalise(path)
  const name = p.slice(p.lastIndexOf('/') + 1)
  return DOC_EXTENSION.test(name) && !NOT_DOC_NAME.test(name) && !NOT_DOC_DIR.test(p)
}

export function isTestPath(path: string): boolean {
  const p = normalise(path)
  return TEST_DIR.test(p) || TEST_FILE.test(p)
}

/** Files whose lines no rule reads. */
export function skipForAllRules(file: string | undefined): boolean {
  return file !== undefined && isDocPath(file)
}

/** Files whose lines the wording rules (CL402, AX502) do not read: documentation and tests. */
export function skipForWordingRules(file: string | undefined): boolean {
  return file !== undefined && (isDocPath(file) || isTestPath(file))
}
