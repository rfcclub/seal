/**
 * Changed-line extraction from a unified diff.
 *
 * Only added ('+') and removed ('-') lines are returned, never unchanged context and never the
 * '---' / '+++' file headers. Header lines are recognised only in the header region of a file
 * (outside a hunk), so an added line whose text starts with "++" is still an added line.
 */

export interface ChangedLine {
  /** Path from the diff header (a/ b/ prefixes stripped); undefined when the diff carries none. */
  file?: string
  /** 1-based line number in the new file (added) or the old file (removed). */
  line: number
  text: string
  kind: 'added' | 'removed'
}

export interface ParsedDiff {
  /** True when at least one "@@ -a,b +c,d @@" hunk header was found. */
  unified: boolean
  lines: ChangedLine[]
}

const HUNK = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/

function stripPrefix(raw: string): string {
  let p = raw.split('\t')[0]!.trim()
  if (p.startsWith('"') && p.endsWith('"') && p.length >= 2) p = p.slice(1, -1)
  if (p === '/dev/null') return p
  return p.replace(/^[ab]\//, '')
}

/** True when a diff text looks like a unified diff from its first non-empty line. */
export function startsLikeDiff(text: string): boolean {
  const first = text.split('\n').find(l => l.trim() !== '') ?? ''
  return /^(diff --git |--- |@@ )/.test(first)
}

export function parseUnifiedDiff(text: string): ParsedDiff {
  const rows = text.split(/\r?\n/)
  const lines: ChangedLine[] = []
  let unified = false
  let file: string | undefined
  let oldPath: string | undefined
  let oldLine = 0
  let newLine = 0
  let oldLeft = 0
  let newLeft = 0

  const inHunk = () => oldLeft > 0 || newLeft > 0

  for (let i = 0; i < rows.length; i++) {
    const row = rows[i]!

    if (!inHunk()) {
      if (row.startsWith('diff --git ')) {
        const m = / b\/(.+)$/.exec(row)
        file = m ? m[1] : undefined
        oldPath = undefined
        continue
      }
      if (row.startsWith('--- ')) {
        oldPath = stripPrefix(row.slice(4))
        const next = rows[i + 1]
        if (next !== undefined && next.startsWith('+++ ')) {
          const np = stripPrefix(next.slice(4))
          file = np === '/dev/null' ? oldPath : np
          i++
        }
        continue
      }
      if (row.startsWith('+++ ')) {
        const np = stripPrefix(row.slice(4))
        file = np === '/dev/null' ? oldPath : np
        continue
      }
    }

    const h = HUNK.exec(row)
    if (h) {
      unified = true
      oldLine = Number(h[1])
      oldLeft = h[2] === undefined ? 1 : Number(h[2])
      newLine = Number(h[3])
      newLeft = h[4] === undefined ? 1 : Number(h[4])
      continue
    }
    if (!unified) continue

    if (row.startsWith('+')) {
      lines.push({ file, line: newLine, text: row.slice(1), kind: 'added' })
      newLine++
      newLeft = Math.max(0, newLeft - 1)
    } else if (row.startsWith('-')) {
      lines.push({ file, line: oldLine, text: row.slice(1), kind: 'removed' })
      oldLine++
      oldLeft = Math.max(0, oldLeft - 1)
    } else if (row.startsWith('\\')) {
      // "\ No newline at end of file"
    } else {
      oldLine++
      newLine++
      oldLeft = Math.max(0, oldLeft - 1)
      newLeft = Math.max(0, newLeft - 1)
    }
  }
  return { unified, lines }
}

function normPath(p: string): string {
  return p.replace(/^\.\//, '').replace(/^[ab]\//, '')
}

/** True when a diff file path is one of the scope files (exact, or one is a path suffix of the other). */
export function fileInScope(file: string | undefined, scope: string[] | undefined): boolean {
  if (!scope || scope.length === 0) return true
  if (file === undefined) return true // cannot attribute the line to a file, so keep it (fail closed)
  const f = normPath(file)
  return scope.some(s => {
    const n = normPath(s)
    return n === f || f.endsWith('/' + n) || n.endsWith('/' + f)
  })
}

// Lines git writes between "diff --git" and the first hunk of a file.
const FILE_HEADER = /^(?:index |--- |\+\+\+ |new file mode|deleted file mode|old mode|new mode|similarity index|dissimilarity index|rename from|rename to|copy from|copy to|Binary files )/

export interface DiffRow {
  /**
   * prose: text outside any diff; header: a "diff --git", file header or hunk header line;
   * added / removed / context: a line inside a hunk.
   */
  kind: 'prose' | 'header' | 'added' | 'removed' | 'context'
  /** The row's text, without the leading '+', '-' or ' ' of a hunk line. */
  text: string
  /** 0-based index of the row in the text. */
  row: number
  /** Path from the current diff header (a/ b/ prefixes stripped); hunk lines only. */
  file?: string
  /** 1-based line number in the new file (added) or the old file (removed); hunk lines only. */
  line?: number
}

/**
 * Every row of a text that may carry unified diffs among prose (a commit message followed by
 * `git show`, a description with a pasted diff), split into prose, headers and hunk lines.
 * `unified` is false when no "@@" hunk header was found, or when a row that cannot be a hunk line
 * appears before a hunk's declared line counts are used up (a truncated or hand-edited paste
 * followed by prose): the rows after a cut-short hunk cannot be told apart from context, so
 * callers then read the text whole (fail closed).
 */
export function splitDiffRows(text: string): { unified: boolean; rows: DiffRow[] } {
  const rows = text.split(/\r?\n/)
  const out: DiffRow[] = []
  let unified = false
  let malformed = false
  let state: 'prose' | 'header' | 'hunk' = 'prose'
  let file: string | undefined
  let oldPath: string | undefined
  let oldLine = 0
  let newLine = 0
  let oldLeft = 0
  let newLeft = 0
  for (let i = 0; i < rows.length; i++) {
    const row = rows[i]!
    // A hunk line starts with '+', '-', ' ' or '\\'; an empty row is an unchanged empty line whose
    // leading space was stripped. Anything else means the hunk was cut short.
    if (state === 'hunk' && !(row === '' || /^[+\- \\]/.test(row))) {
      malformed = true
      state = 'prose'
    }
    if (state === 'hunk') {
      if (row.startsWith('+')) {
        out.push({ kind: 'added', text: row.slice(1), row: i, file, line: newLine++ })
        newLeft = Math.max(0, newLeft - 1)
      } else if (row.startsWith('-')) {
        out.push({ kind: 'removed', text: row.slice(1), row: i, file, line: oldLine++ })
        oldLeft = Math.max(0, oldLeft - 1)
      } else if (row.startsWith('\\')) {
        out.push({ kind: 'header', text: row, row: i }) // "\ No newline at end of file"
      } else {
        out.push({ kind: 'context', text: row.slice(1), row: i, file, line: newLine })
        oldLine++
        newLine++
        oldLeft = Math.max(0, oldLeft - 1)
        newLeft = Math.max(0, newLeft - 1)
      }
      if (oldLeft === 0 && newLeft === 0) state = 'prose'
      continue
    }
    const h = HUNK.exec(row)
    if (h) {
      unified = true
      oldLine = Number(h[1])
      oldLeft = h[2] === undefined ? 1 : Number(h[2])
      newLine = Number(h[3])
      newLeft = h[4] === undefined ? 1 : Number(h[4])
      state = oldLeft > 0 || newLeft > 0 ? 'hunk' : 'prose'
      out.push({ kind: 'header', text: row, row: i })
      continue
    }
    if (row.startsWith('diff --git ')) {
      const m = / b\/(.+)$/.exec(row)
      file = m ? m[1] : undefined
      oldPath = undefined
      state = 'header'
      out.push({ kind: 'header', text: row, row: i })
      continue
    }
    if (row.startsWith('--- ') && (rows[i + 1] ?? '').startsWith('+++ ')) {
      oldPath = stripPrefix(row.slice(4))
      const np = stripPrefix(rows[i + 1]!.slice(4))
      file = np === '/dev/null' ? oldPath : np
      state = 'header'
      out.push({ kind: 'header', text: row, row: i }, { kind: 'header', text: rows[i + 1]!, row: i + 1 })
      i++
      continue
    }
    if (state === 'header' && FILE_HEADER.test(row)) {
      out.push({ kind: 'header', text: row, row: i })
      continue
    }
    state = 'prose'
    out.push({ kind: 'prose', text: row, row: i })
  }
  // A text that ends inside a hunk is not marked malformed: nothing follows that could be hidden as
  // context, and input normalisation trims the trailing whitespace-only context rows of a diff.
  return { unified: unified && !malformed, rows: out }
}

/**
 * The text a reviewer would read as the change itself (issue #27): prose outside any unified diff,
 * plus the added lines of the diff (without their '+'). Unchanged context, removed lines, file
 * headers and hunk headers are dropped. Text with no "@@" hunk header is returned unchanged, so a
 * diff that cannot be split into lines is still scanned whole (fail closed). Issue #32: `skip`
 * drops the added lines of files it returns true for (documentation, tests); prose is always kept.
 */
export function changedText(text: string, skip?: (file: string | undefined) => boolean): string {
  const { unified, rows } = splitDiffRows(text)
  if (!unified) return text
  return rows
    .filter(r => r.kind === 'prose' || (r.kind === 'added' && !(skip && skip(r.file))))
    .map(r => r.text)
    .join('\n')
}

/**
 * Files of a text's unified diff whose added or removed lines `skip` drops (issue #32), in order of
 * first appearance. Empty when the text has no hunk or a hunk is cut short, since such text is
 * then read whole and nothing is skipped.
 */
export function skippedFiles(
  text: string,
  skip: (file: string | undefined) => boolean,
  kinds: Array<'added' | 'removed'> = ['added', 'removed'],
): string[] {
  const { unified, rows } = splitDiffRows(text)
  if (!unified) return []
  const files: string[] = []
  for (const r of rows) {
    if ((r.kind === 'added' || r.kind === 'removed') && kinds.includes(r.kind) && r.file !== undefined && skip(r.file) && !files.includes(r.file)) files.push(r.file)
  }
  return files
}
