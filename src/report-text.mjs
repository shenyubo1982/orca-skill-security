import { decisionFor, guidance, levels, limits } from './plain-zh.mjs'
export function plain(value) {
  return String(value).replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, '�')
}
export function formatMode(mode) {
  return mode === null ? '未知' : mode.toString(8).padStart(4, '0')
}
export function capabilities(r) {
  const { networkDomains, ...rest } = r.capabilities
  return Object.entries({
    'Domains · docs': networkDomains.documentation,
    'Domains · code': networkDomains.code,
    ...rest,
  })
}
export function text(r, color = false) {
  const [title, reason] = decisionFor(r)
  const heading =
    title +
    ' · 风险分 ' +
    r.score +
    ' / 100（越高越危险） · ' +
    r.verdict +
    ' · ' +
    plain(r.metadata.name || r.target)
  return [
    color
      ? '\x1b[' +
        { PASS: 32, WARN: 33, BLOCK: 31 }[r.verdict] +
        'm' +
        heading +
        '\x1b[0m'
      : heading,
    reason + '。',
    limits,
    r.files.length + ' 个文件 · ' + r.findings.length + ' 条发现 · ' + r.action,
    ...(r.commit ? [r.commit] : []),
    ...(r.skills
      ? [
          '技能 | 文件 | 分数 | 裁决',
          ...r.skills.map((x) =>
            [plain(x.target), x.files.length, x.score, x.verdict].join(' | '),
          ),
          '技能外未审计 ' + r.outsideCount,
        ]
      : []),
    ...(r.excludedCount ? ['依赖未扫描 ' + r.excludedCount] : []),
    ...r.findings.map((f) =>
      plain(
        [
          levels[f.severity],
          guidance[f.ruleId].plainTitle + '（' + f.ruleId + '）',
          guidance[f.ruleId].plainWhy,
          '建议 · ' + guidance[f.ruleId].plainAction,
          f.file + ':' + f.line,
          f.evidenceSnippet,
        ].join('  '),
      ),
    ),
  ]
    .map((line, i) => (i ? plain(line) : line))
    .join('\n')
}
