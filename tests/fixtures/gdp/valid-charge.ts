// gdp: law capped: result <= limit
export function charge(spent: number, cost: number, limit: number): number {
  return Math.min(spent + cost, limit)
}
