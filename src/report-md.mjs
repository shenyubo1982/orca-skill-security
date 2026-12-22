import { decisionFor, guidance, levels, limits } from './plain-zh.mjs'
import { plain, capabilities, formatMode } from './report-text.mjs'
const escape = (s) =>
  plain(s).replace(/[^\p{L}\p{N} ]/gu, (c) => '&#' + c.codePointAt(0) + ';')
export function markdown(r) {
  const [title, reason] = decisionFor(r)
  return [
    '# ' + title + ' · SkillSecurity',
    reason + '。',
    '风险分 ' +
      r.score +
      ' / 100（越高越危险） · ' +
      r.verdict +
      ' · ' +
      r.files.length +
      ' 个文件 · ' +
      r.findings.length +
      ' 条发现',
    limits,
    escape(r.target) + ' · ' + escape(r.action),
    escape(r.metadata.name) + ' ' + escape(r.metadata.description),
    ...(r.commit ? [escape(r.commit)] : []),
    ...(r.excludedCount ? ['依赖未扫描 ' + r.excludedCount] : []),
    ...(r.skills
      ? [
          '技能外未审计 ' + r.outsideCount,
          [
            '技能 | 文件 | 分数 | 裁决',
            '---|---:|---:|---',
            ...r.skills.map((x) =>
              [escape(x.target), x.files.length, x.score, x.verdict].join(
                ' | ',
              ),
            ),
          ].join('\n'),
        ]
      : []),
    '## 发现了什么问题',
    ...r.findings.map((f) => {
      const { plainTitle, plainWhy, plainAction } = guidance[f.ruleId]
      return [
        '### ' +
          levels[f.severity] +
          ' · ' +
          plainTitle +
          '（' +
          f.ruleId +
          '）',
        plainWhy,
        '**建议** ' + plainAction,
        escape(f.file) + ':' + f.line + ' · ' + escape(f.category),
        '> ' + escape(f.evidenceSnippet),
      ].join('\n\n')
    }),
    '## 能力清单',
    capabilities(r)
      .map(([k, v]) => '- **' + k + '** ' + (v.map(escape).join(', ') || '—'))
      .join('\n'),
    '## 文件清单',
    '文件 | 类型 | 权限 | Bytes | SHA-256\n---|---|---|---:|---\n' +
      r.files
        .map((f) =>
          [
            escape(f.file),
            f.type,
            formatMode(f.mode),
            f.size,
            '\x60' + f.sha256 + '\x60',
          ].join(' | '),
        )
        .join('\n'),
  ].join('\n\n')
}
