/** An entry ending in `*` matches by prefix; any other entry must match exactly. Omitted allows all. */
export function targetInScope(target: string, allowed: readonly string[] | undefined): boolean {
  if (allowed === undefined) return true
  return allowed.some(a => a.endsWith('*') ? target.startsWith(a.slice(0, -1)) : target === a)
}
