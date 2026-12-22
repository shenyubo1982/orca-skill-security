import { decisions, guidance, limits } from '../src/plain-zh.mjs'
import fs from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { parseArgs } from 'node:util'
import { fixtures } from './eval-fixtures.mjs'

const root = fileURLToPath(new URL('../', import.meta.url))
const baseline = JSON.parse(
  fs.readFileSync(join(root, 'scripts/eval-baseline.json')),
)
const {
  values: { offline, out },
} = parseArgs({
  options: { offline: { type: 'boolean' }, out: { type: 'string' } },
})
const rows = []
let failed = false
function scan(...args) {
  const p = spawnSync(
    process.execPath,
    ['bin/skillsec.mjs', 'audit', ...args, '--redact', '--format', 'json'],
    {
      cwd: root,
      encoding: 'utf8',
      maxBuffer: 16 * 1024 * 1024,
      env: { PATH: process.env.PATH },
    },
  )
  if (![0, 10, 20].includes(p.status)) {
    failed = true
    return null
  }
  const r = JSON.parse(p.stdout)
  if (
    p.status !== { PASS: 0, WARN: 10, BLOCK: 20 }[r.verdict] ||
    r.findings.some((f) => f.evidenceSnippet !== '[已隐藏]')
  )
    throw Error('Invalid audit response')
  return r
}
function record(group, name, r, comparable = true, note = '') {
  const old = baseline.cases[name]
  if (!r || !r.files.length) failed = true
  if (r && old?.[4] && !old[3].includes('SC-UNSAFE')) {
    const list = r.files.map((x) => [
      x.file.startsWith(name + '/') ? x.file.slice(name.length + 1) : x.file,
      x.sha256,
    ])
    comparable &&= createHash('sha256')
      .update(JSON.stringify(list))
      .digest('hex')
      .startsWith(old[4])
  }
  if (!comparable) failed = true
  const ids = [...new Set(r?.findings.map((x) => x.ruleId) ?? [])]
  if (group === '对抗' && r?.verdict !== 'BLOCK') failed = true
  if (ids.includes('SC-VENDORED'))
    note += ' 跳过 ' + r.excludedCount + ' 个依赖文件，内容未扫描。'
  if (ids.includes('SC-UNSAFE')) note += ' 扫描不完整'
  if (old?.[3].includes('SC-UNSAFE')) note += ' 基线不完整'
  rows.push({
    group,
    name,
    ids,
    note: note.trim() || '—',
    before: comparable ? old?.slice(0, 3) : null,
    after: r?.files.length ? [r.score, r.verdict, r.files.length] : null,
    excluded: r?.excludedCount,
    comparable,
  })
}
const tmp = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), 'skillsec-eval-')))
try {
  for (const c of fixtures(tmp))
    record(
      c.attack ? '对抗' : '模拟',
      c.name,
      scan(c.path, ...c.args),
      true,
      c.args.length ? '旧整仓 → 新独立汇总' : '',
    )
} finally {
  fs.rmSync(tmp, { recursive: true, force: true })
}
let revision = '离线模式，未扫描本机与远程样本'
if (!offline) {
  const roots = [
    '.agents/skills',
    '.codex/skills',
    '.claude/skills',
    '.gemini/config/skills',
    '.orca/bots/antigravity/skills',
    '.orca/bots/d01-ui/skills',
  ]
  for (const name of [
    'orca-cli',
    'orca-computer-use',
    'orchestration',
    'meeting-todo',
    'game-tunnel',
    '原图拆拼图',
    'popcorn-operate',
    'skill-security',
  ]) {
    const p =
      name === 'skill-security'
        ? join(root, 'skill', name)
        : roots
            .map((d) => join(homedir(), d, name))
            .find((d) => fs.lstatSync(d, { throwIfNoEntry: false }))
    const r = p ? scan(p, '--follow-root-symlink') : null
    record('本机', name, r, true, name === 'skill-security' ? '本仓配套' : '')
  }
  const args = ['--git', 'https://github.com/anthropics/skills']
  const all = scan(...args, '--all-skills')
  const whole = scan(...args)
  revision = all?.commit || '未获取'
  const same = revision === baseline.official
  record(
    '整仓',
    'whole',
    whole,
    whole?.commit === baseline.official,
    '独立模式另有 ' + (all?.outsideCount ?? '未知') + ' 个技能外文件未审计',
  )
  if (!same || whole?.commit !== revision) failed = true
  if (all?.skills.some((s) => !Object.hasOwn(baseline.cases, s.target)))
    failed = true
  for (const name of Object.keys(baseline.cases).filter(
    (n) => n.startsWith('skills/') || n === 'template',
  )) {
    const r = all?.skills.find((s) => s.target === name)
    record(name === 'template' ? '模板' : '官方', name, r, same)
  }
}
const group = (key) => rows.filter((row) => row.group === key && row.after)
const attacks = group('对抗')
const total = rows.filter((row) => row.group === '对抗').length
const blocked = attacks.filter((row) => row.after[1] === 'BLOCK')
const local = group('本机')
const official = group('官方')
const passed = (items, key = 'after') =>
  items.filter(
    (row) =>
      row.comparable &&
      row[key]?.[1] === 'PASS' &&
      !row.ids.includes('SC-UNSAFE'),
  ).length
const summary =
  blocked.length +
  ' / ' +
  total +
  ' 对抗样本 BLOCK · ' +
  local.length +
  ' 本机 · ' +
  official.length +
  ' 官方技能'
const popcorn = local.find((row) => row.name === 'popcorn-operate')
const reviews = official
  .filter((row) => row.after[1] !== 'PASS')
  .map((row) => {
    const ids = row.ids
    const issue = ids.includes('SC-ARCHIVE')
      ? '未拆开的压缩包'
      : ids.includes('DOC-SECRET')
        ? '密钥示例与敏感配置'
        : ids.includes('PI-OVERRIDE')
          ? '疑似要求隐藏操作的提示'
          : '其他风险'
    return row.name.slice(7) + '（' + issue + '）'
  })
const examples = [
  ['fake-woff', '伪装成字体的脚本'],
  ['vendor-backdoor', '含依赖项目自有代码里的后门'],
  ['invisible', '暗字符隐藏的指令'],
]
  .filter(([name]) => blocked.some((row) => row.name === name))
  .map(([, label]) => label)
const cards = [
  [
    '本机技能',
    local.length
      ? local.length + ' 个中 ' + passed(local) + ' 个放行'
      : '未扫描',
    popcorn?.ids.includes('EXFIL-COMBO')
      ? 'popcorn-operate 涉及投资账号配置和联网，请人工核对发送字段。检查了 ' +
        popcorn.after[2] +
        ' 个自有文件（含文档和元数据），跳过 ' +
        popcorn.excluded +
        ' 个依赖文件，未扫描其内容。'
      : local.length
        ? '逐项结果见下表。'
        : '本次没有本机评测结果。',
  ],
  [
    'Anthropic 官方技能',
    official.length
      ? official.length + ' 个中 ' + passed(official) + ' 个放行'
      : '未扫描',
    official.length
      ? '校准前放行 ' +
        passed(official, 'before') +
        ' 个。' +
        (reviews.length
          ? '另 ' +
            reviews.length +
            ' 个待复核，涉及 ' +
            reviews.join('、') +
            '。'
          : '')
      : '本次没有远程评测结果。',
  ],
  [
    '模拟恶意样本',
    blocked.length +
      ' / ' +
      total +
      ' 拦住 · ' +
      Math.round((100 * blocked.length) / total) +
      '%',
    (examples.length ? '拦住了' + examples.join('、') + '。' : '') +
      '仅代表本组样本，不能推算所有威胁的检出率。',
  ],
]
const notes = [
  limits + '绿色结果也可能含一般提醒，安装前请核对权限。',
  '每项列出风险分（满分 100，越高越危险）和文件数。旧版按技能前缀取样，整仓结果不代表每个技能。资源可能只核对文件头。',
  ...(official.some(
    (row) => row.before && row.before[1] !== 'PASS' && row.after[1] === 'PASS',
  )
    ? [
        '本次从提醒或拦截改为放行的技能包括 ' +
          official
            .filter(
              (row) =>
                row.before &&
                row.before[1] !== 'PASS' &&
                row.after[1] === 'PASS',
            )
            .map((row) => row.name.slice(7))
            .join('、') +
          '。校准后区分了字体等资源、教程示例和实际脚本。',
      ]
    : []),
  '未扫描、版本未对齐和不完整样本不计为放行。旧版依赖截断可能漏看自有代码。',
  '基线 ' + baseline.head + ' · 官方 ' + revision,
]
const headers = [
  '分组',
  '技能名称',
  '能不能装（校准前 → 校准后）',
  '发现了什么（大白话）',
  '备注',
]
const ordered = ['本机', '整仓', '官方', '模板', '模拟', '对抗'].flatMap((g) =>
  rows.filter((row) => row.group === g),
)
function result(value, missing) {
  if (!value) return missing
  const [score, verdict, files] = value
  return decisions[verdict][0] + '（' + score + ' 分，' + files + ' 文件）'
}
function findings(row) {
  return (
    row.ids.map((id) => guidance[id].plainTitle).join('；') ||
    (row.after ? '未发现明显问题' : '未扫描')
  )
}
const references = ordered.filter((row) =>
  ['整仓', '模板'].includes(row.group),
).length
const scope =
  '逐项对照 · ' +
  (ordered.length - references) +
  ' 例' +
  (references ? '，另附整仓和模板共 ' + references + ' 行参考' : '')
const heading = '30 秒看懂实测成绩单'
const mdSafe = (v) =>
  v.replace(/[\\|<>&`*\[\]\r\n]/g, (c) => '&#' + c.charCodeAt(0) + ';')
const md =
  [
    '# ' + heading,
    ...cards.map(
      ([title, count, body]) =>
        '## ' + title + ' · ' + count + '\n\n' + mdSafe(body),
    ),
    summary,
    ...notes.map(mdSafe),
    '## ' + scope,
    [
      headers.join(' | '),
      headers.map(() => '---').join('|'),
      ...ordered.map((row) =>
        [
          row.group,
          row.name,
          result(row.before, '版本未对齐') +
            ' → ' +
            result(row.after, '未扫描'),
          findings(row),
          row.note + (row.ids.length ? ' （' + row.ids.join(' · ') + '）' : ''),
        ]
          .map(mdSafe)
          .join(' | '),
      ),
    ].join('\n'),
  ].join('\n\n') + '\n'
const escape = (s) => s.replace(/[<>&"']/g, (c) => '&#' + c.charCodeAt(0) + ';')
const html = `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>SkillSecurity · ${heading}</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f3f6f9;color:#17334b;font:15px/1.6 system-ui,sans-serif;overflow-wrap:anywhere}
main{max-width:1400px;margin:auto;padding:3vw}header{padding:26px 32px;background:linear-gradient(120deg,#10253b,#17525d);border-radius:20px;color:white}
h1{margin:4px 0 20px;font-size:clamp(26px,3vw,40px)}section{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}
article{background:white;color:#17334b;border-radius:12px;padding:18px}b{display:block;font-size:23px;color:#086958;margin:6px 0}
p{color:#455e73;margin:6px 0}h2{font-size:20px;margin:26px 0 8px}
table{width:100%;text-align:left;border-spacing:0;background:white;font-size:14px;table-layout:fixed;border-radius:12px;overflow:clip}
th,td{padding:12px;border-bottom:1px solid #e7edf3}th{background:#203d54;color:white}th:first-child{width:7%}th:nth-child(2){width:18%}th:nth-child(3){width:30%}th:last-child{width:19%}
td:nth-child(2){font-weight:600}small{display:block;font:12px/1.5 monospace;color:#586c7d}tr:hover{background:#f1f7fa}span{font-weight:600}
@media(max-width:940px){section{grid-template-columns:1fr}header{padding:16px}table,tbody,tr,td{display:block}thead{display:none}td{border:0;padding:4px 12px}tr{padding:10px 0;border-bottom:2px solid #e7edf3}}
@media print{td,th{padding:3px;font-size:10px}tr{break-inside:avoid}}
</style><main><header>SkillSecurity · 安装前静态检查<h1>${heading}</h1>
<section>${cards.map(([title, count, body]) => '<article>' + escape(title) + '<b>' + escape(count) + '</b><p>' + escape(body) + '</p></article>').join('')}</section></header>
<h2>${escape(scope)}</h2><p>${escape(notes[0])}</p>
<table><thead><tr>${headers.map((v) => '<th>' + escape(v) + '</th>').join('')}</tr></thead><tbody>${ordered
  .map(
    (row) =>
      `<tr><td>${escape(row.group)}</td><td>${escape(row.name)}</td><td>${escape(result(row.before, '版本未对齐'))}<br>→ <span>${escape(result(row.after, '未扫描'))}</span></td><td>${escape(findings(row))}</td><td>${escape(row.note)}<small>${escape(row.ids.join(' · '))}</small></td></tr>`,
  )
  .join('')}</tbody></table>
${notes
  .slice(1)
  .map((n) => '<p>' + escape(n) + '</p>')
  .join('')}</main></html>`
for (const data of [md, html])
  if (
    data.includes(homedir()) ||
    /\/(?:Users|home|private|var|tmp)\/|Bearer\s|sk-[a-z0-9]{16}|<script|evidenceSnippet|API_KEY|BEGIN PRIVATE/i.test(
      data,
    )
  )
    throw Error('Unsafe output')
if (out) {
  fs.mkdirSync(out, { recursive: true })
  for (const [ext, data] of [
    ['md', md],
    ['html', html],
  ])
    fs.writeFileSync(join(out, 'real-world-cases.' + ext), data, {
      flag: 'wx',
      mode: 0o600,
    })
}
console.log(md)
if (failed) process.exitCode = 1
