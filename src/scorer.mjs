export const weights = { CRITICAL: 100, HIGH: 70, MEDIUM: 30, LOW: 10, INFO: 0 }
export function score(findings) {
  const counts = Object.fromEntries(Object.keys(weights).map((k) => [k, 0]))
  for (const f of findings) counts[f.severity]++
  const risk = Math.min(
    100,
    Object.entries(counts).reduce((s, [key, n]) => s + n * weights[key], 0),
  )
  return {
    score: risk,
    verdict: risk >= 70 ? 'BLOCK' : risk >= 10 ? 'WARN' : 'PASS',
    counts,
  }
}

// An installation decision is the worst independent audit, not the sum of unrelated warnings.
export function aggregate(results) {
  const { score: risk, verdict } = results.reduce((a, b) =>
    a.score >= b.score ? a : b,
  )
  const findings = results.flatMap((r) => r.findings)
  return { score: risk, verdict, findings, counts: score(findings).counts }
}
