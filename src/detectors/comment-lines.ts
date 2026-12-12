/**
 * Whether an added diff line is only a comment, so no code runs on it.
 *
 * Used by the auth flag (RK-HIGH, issue #60), which skips added comment-only lines the same way it
 * skips removed ones, and by the adjudicator (#63), which checks a "comment" dismissal with it.
 * The comment syntax comes from the file's extension. A file Seal does not know, or a line with no
 * file, is read as code (fail closed).
 */
import type { DiffRow } from './diff-lines.js'

type CommentStyle = { line: string[]; block: boolean; html: boolean }

const C_LIKE: CommentStyle = { line: ['//'], block: true, html: false }
const HASH: CommentStyle = { line: ['#'], block: false, html: false }
const DASH: CommentStyle = { line: ['--'], block: false, html: false }
const MARKUP: CommentStyle = { line: [], block: false, html: true }

// Comment syntax by file extension. A file Seal does not know has none, so its lines are code (fail closed).
const STYLE_BY_EXT: Record<string, CommentStyle> = {
  ...Object.fromEntries(['ts', 'tsx', 'mts', 'cts', 'js', 'jsx', 'mjs', 'cjs', 'c', 'h', 'cc', 'cpp', 'cxx', 'hpp', 'cs', 'java',
    'kt', 'kts', 'go', 'rs', 'swift', 'scala', 'dart', 'css', 'scss', 'less'].map(e => [e, C_LIKE])),
  php: { line: ['//', '#'], block: true, html: false },
  ...Object.fromEntries(['py', 'rb', 'sh', 'bash', 'zsh', 'yml', 'yaml', 'toml', 'pl', 'r'].map(e => [e, HASH])),
  ...Object.fromEntries(['sql', 'lua', 'hs'].map(e => [e, DASH])),
  ...Object.fromEntries(['html', 'htm', 'xml', 'svg', 'vue', 'svelte'].map(e => [e, MARKUP])),
}

function styleOf(file: string | undefined): CommentStyle | null {
  const m = file ? /\.([A-Za-z0-9]+)$/.exec(file) : null
  return m ? STYLE_BY_EXT[m[1]!.toLowerCase()] ?? null : null
}

// Nothing but whitespace after the first `close` in `rest` (or no `close` at all: the block goes on).
function closesAtEnd(rest: string, close: string): boolean {
  const i = rest.indexOf(close)
  return i === -1 || rest.slice(i + close.length).trim() === ''
}

// A row that starts a block comment and leaves it open: it begins with the opener, with no terminator after.
function opensBlock(row: string): boolean {
  const t = row.trim()
  return t.startsWith('/*') && !t.slice(2).includes('*/')
}

// Whether the whole added line is a comment in the language of `file`, so no code runs on it.
// The markers come from the file's extension; an unknown file has none. A line comment marker must
// start the line. A block opener or "<!--" counts only when nothing but whitespace follows its
// terminator on the line; a line that starts with a block terminator only when nothing follows it.
// A "*" continuation counts only inside a proven block: the rows above it in the new file are "*"
// continuations back to a row that starts with a block opener and leaves it open (a marker inside
// a line comment or after code does not count). `before` is those rows, nearest first. A shebang
// ("#!") is never a comment.
export function isCommentOnly(line: string, before: string[], file: string | undefined): boolean {
  const style = styleOf(file)
  if (!style) return false
  const t = line.trim()
  // A shebang line names the program that runs the file, so it is not a comment.
  if (t.startsWith('#!')) return false
  if (style.line.some(m => t.startsWith(m))) return true
  if (style.html && t.startsWith('<!--')) return closesAtEnd(t.slice(4), '-->')
  if (!style.block) return false
  if (t.startsWith('/*')) return closesAtEnd(t.slice(2), '*/')
  if (t.startsWith('*/')) return t.slice(2).trim() === ''
  if (/^\*(?:\s|$)/.test(t)) {
    if (!closesAtEnd(t.slice(1), '*/')) return false
    for (const prev of before) {
      if (opensBlock(prev)) return true
      const p = prev.trim()
      if (!/^\*(?:\s|$)/.test(p) || p.includes('*/')) return false
    }
    return false
  }
  return false
}

/**
 * A test for the added rows of a unified diff: true when the added line at `file`:`line` (new-file
 * line number) is comment-only in its file's language. A "*" continuation counts only when the rows
 * above it in the same hunk (added and context, nearest first) prove an open block comment. When
 * the same file and line appear more than once (a diff that lists a file twice), the line counts as
 * a comment only if every one of those rows is a comment.
 */
export function commentOnlyAddedLines(rows: DiffRow[]): (file: string | undefined, line: number) => boolean {
  const comment = new Set<string>()
  const code = new Set<string>()
  let hunk: string[] = []
  for (const r of rows) {
    if (r.kind === 'removed') continue
    if (r.kind !== 'added' && r.kind !== 'context') { hunk = []; continue }
    if (r.kind === 'added' && r.file !== undefined && r.line !== undefined) {
      const key = `${r.file}\u0000${r.line}`
      const before: string[] = []
      for (let i = hunk.length - 1; i >= 0; i--) before.push(hunk[i]!)
      if (isCommentOnly(r.text, before, r.file)) comment.add(key)
      else code.add(key)
    }
    hunk.push(r.text)
  }
  return (file, line) => {
    if (file === undefined) return false
    const key = `${file}\u0000${line}`
    return comment.has(key) && !code.has(key)
  }
}
