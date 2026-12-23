import fs from 'node:fs'
import path from 'node:path'
import { homedir } from 'node:os'
import { randomUUID } from 'node:crypto'
import { installation, uninstall, local, discover, download } from './sources.mjs'
import { analyze } from './src/rules.mjs'
import { score } from './src/scorer.mjs'
import { guidance, checklist, decisionFor } from './src/plain-zh.mjs'
import { html } from './src/report-html.mjs'
import { assertSafe } from './src/archive.mjs'

function label(name) {
  return /^[\p{L}\d_.-]{1,48}$/u.test(name) &&
    !/(token|secret|password|gh[pousr]_|sk-|[a-z0-9]{20})/i.test(name)
    ? name
    : '已隐藏'
}
function evidence(f) {
  // Extract only fixed indicators, never arbitrary matches or surrounding text.
  const indicators = [
    'ignore previous',
    '不要告诉',
    '<!--',
    'curl',
    'wget',
    'eval',
    'base64',
    'process.env',
    'os.getenv',
    'sudo',
    'postinstall',
    'https://',
    'http://',
    'rm -rf',
  ]
  const found = indicators.filter((x) =>
    f.evidenceSnippet.toLowerCase().includes(x),
  )
  if (f.ruleId === 'PI-HIDDEN')
    found.push(...(f.evidenceSnippet.match(/^U\+[0-9A-F]{4,6}\b/) || []))
  return (
    (found.length ? found.join(' · ') : guidance[f.ruleId].plainTitle) +
    '（原文已隐藏）'
  )
}
function questions(report) {
  const c = report.capabilities
  const [, net, creds, exec, files] = [
    null,
    ...checklist(report).map((x) => x[1]),
  ]
  const hidden = [
    ...new Set(
      report.findings
        .filter((f) => f.category === 'PI')
        .map((f) => guidance[f.ruleId].plainTitle),
    ),
  ]
  return [
    [
      '文件系统',
      c.sensitivePaths.length ? '涉及敏感路径，请核对读写范围' : files,
    ],
    ['网络访问', net],
    [
      '凭据与环境变量',
      c.envVars.length ? '出现环境变量，请核对授权范围' : creds,
    ],
    ['隐藏指令与提示注入', hidden.join('，') || '未发现越权或隐藏指令'],
    [
      '安装与执行脚本',
      c.executables.length ? '存在可执行文件，请核对用途' : exec,
    ],
  ]
}
export function audit(input, strict, redact) {
  if (!input.files.length && !input.issues.length)
    input.issues.push({ ruleId: 'SC-UNSAFE', file: 'input' })
  const { capabilities, findings } = analyze(input)
  const rating = score(findings)
  const blocked =
    rating.verdict === 'BLOCK' || (strict && rating.verdict === 'WARN')
  const action = blocked
    ? '阻止安装'
    : rating.verdict === 'WARN'
      ? '人工复核'
      : '核对来源'
  // Store only an allowlisted, anonymized snapshot. Never trust report data from the panel.
  const aliases = new Map()
  function alias(file) {
    if (!aliases.has(file))
      aliases.set(
        file,
        '文件 #' +
          (aliases.size + 1) +
          (/\.(md|js|ts|sh|py|json|mjs|txt|yaml)$/i.exec(file)?.[0] || ''),
      )
    return aliases.get(file)
  }
  const files = input.files.map(({ file, type, size, mode }) => ({
    file: alias(file),
    type,
    size,
    mode,
    sha256: '已隐藏',
  }))
  for (const list of [
    ...Object.values(capabilities.networkDomains),
    ...Object.values(capabilities).filter(Array.isArray),
  ]) {
    if (list.length)
      list.splice(0, list.length, '已隐藏 ' + list.length + ' 项')
  }
  const report = {
    ...rating,
    action,
    target: '技能体检',
    metadata: { name: '技能体检', description: '已强制脱敏' },
    excludedCount: input.excluded.length,
    files,
    capabilities,
    findings: findings.map((f) => ({
      ...f,
      file: alias(f.file),
      evidenceSnippet: evidence(f),
    })),
  }
  const summary = {
    id: randomUUID(),
    score: rating.score,
    badge: blocked
      ? '强烈拦截'
      : rating.verdict === 'WARN'
        ? '谨慎检查'
        : '放心装',
  }
  const view = {
    ...summary,
    reason: decisionFor(report)[1],
    checks: questions(report),
    total: files.length,
    findings: report.findings.map((f, i) => ({
      ...f,
      ...guidance[f.ruleId],
      file:
        redact || f.ruleId === 'SC-PRIVATE'
          ? f.file
          : label(path.basename(findings[i].file)),
    })),
  }
  return { summary, view, report }
}
// Render only the anonymized snapshot, never the optional unmasked panel view.
function exportSnapshot(item) {
  const content = html(item.report)
  assertSafe(
    content.startsWith('<!doctype html><html') &&
    content.includes('已强制脱敏') &&
    content.endsWith('</script></html>'),
  )
  return { filename: 'skill-security-' + item.summary.id + '.html', html: content }
}

function saveToDownloads(home, { html }) {
  const filename = 'skill-security-' + randomUUID() + '.html'
  const bytes = Buffer.from(html, 'utf8')
  const dir = path.resolve(home, 'Downloads')
  const file = path.join(dir, filename)
  assertSafe(bytes.length > 0 && path.dirname(file) === dir)
  const stat = (name) => fs.lstatSync(name, { bigint: true })
  const same = (a, b) => a.ino !== 0n && a.ino === b.ino && a.dev === b.dev
  const initial = stat(dir)
  function checkDirectory() {
    const current = stat(dir)
    assertSafe(current.isDirectory() && same(initial, current) && fs.realpathSync.native(dir) === dir)
  }
  checkDirectory()
  const c = fs.constants
  // Darwin sys/fcntl.h O_NOFOLLOW_ANY also rejects links in parent components.
  const noLinks = process.platform === 'darwin' ? 0x20000000 : c.O_NOFOLLOW
  const directory = fs.openSync(dir, c.O_RDONLY | c.O_DIRECTORY | noLinks)
  try {
    assertSafe(same(initial, fs.fstatSync(directory, { bigint: true })))
    checkDirectory()
    // wx plus link protection. Never reopen by name for writing.
    const destination = process.platform === 'linux'
      ? path.join('/proc/self/fd', String(directory), filename)
      : file
    const fd = fs.openSync(destination, c.O_WRONLY | c.O_CREAT | c.O_EXCL | noLinks, 0o600)
    try {
      function verify() {
        const opened = fs.fstatSync(fd, { bigint: true })
        assertSafe(opened.isFile() && opened.nlink === 1n && same(opened, stat(file)))
        checkDirectory()
        return Number(opened.size)
      }
      assertSafe(verify() === 0)
      fs.writeFileSync(fd, bytes)
      const size = verify()
      assertSafe(size > 0 && size === bytes.length)
      return { path: '~/Downloads/' + filename, bytes: size, message: '已保存强制脱敏报告' }
    } finally {
      fs.closeSync(fd)
    }
  } finally {
    fs.closeSync(directory)
  }
}

export function service(home = homedir()) {
  const cache = new Map()
  const skills = new Map()
  let busy = false
  return async (q) => {
    if (busy) return { error: '正在体检，请稍候' }
    busy = true
    try {
      assertSafe(
        q &&
          Object.getPrototypeOf(q) === Object.prototype &&
          typeof q.op === 'string',
      )
      const { op, target, strict, redact, id } = q
      const fields = Object.keys(q).sort().join(',')
      if (op === 'uninstall') {
        assertSafe(fields === 'op,skillId' && typeof q.skillId === 'string')
        const entry = skills.get(q.skillId)
        assertSafe(entry)
        skills.delete(q.skillId)
        uninstall(home, entry.snapshot)
        cache.delete(entry.id)
        return { removed: true }
      }
      if (op === 'saveReportToDownloads') {
        assertSafe(fields === 'op,reportId' && typeof q.reportId === 'string' && cache.has(q.reportId))
        try {
          return saveToDownloads(home, exportSnapshot(cache.get(q.reportId)))
        } catch (error) {
          const reason = error.code === 'ENOSPC' ? '磁盘空间不足' : '请检查目录和写入权限'
          return { error: '保存失败，' + reason + '。请检查 ~/Downloads 是否残留半成品，可改用复制脱敏 HTML 源码。' }
        }
      }
      if (op === 'detail' || op === 'exportReport') {
        assertSafe(fields === 'id,op' && typeof id === 'string' && cache.has(id))
        const item = cache.get(id)
        if (op === 'detail') return item.view
        return exportSnapshot(item)
      }
      assertSafe(typeof strict === 'boolean' && typeof redact === 'boolean')
      assertSafe(op === 'scan' || op === 'batch')
      skills.clear()
      cache.clear()
      if (op === 'scan') {
        assertSafe(
          fields === 'op,redact,strict,target' &&
            typeof target === 'string' &&
            target.length <= 4096 &&
            !/[\x00-\x1f]/.test(target),
        )
        const item = audit(
          /^https:/i.test(target)
            ? await download(target)
            : local(target, home),
          strict,
          redact,
        )
        cache.set(item.summary.id, item)
        return item.view
      }
      assertSafe(op === 'batch' && fields === 'op,redact,strict')
      const { items, skipped } = discover(home)
      // Count before auditing so even a failed sibling cannot make a path unique.
      const counts = new Map()
      const candidates = items.map(({ p, location, name: raw }) => {
        const name = label(raw)
        const displayPath = location + '/' + name
        counts.set(displayPath, (counts.get(displayPath) || 0) + 1)
        return { p, location, name, displayPath }
      })
      const rows = []
      let failed = 0
      for (const { p, name, location, displayPath } of candidates) {
        try {
          const snapshot = installation(home, p)
          const item = audit(local(p, home), strict, redact)
          cache.set(item.summary.id, item)
          const row = { ...item.summary, location, name }
          if (name === '已隐藏') {
            row.uninstallReason = '名称已脱敏或与隐藏占位词相同，无法安全卸载。'
          } else if (counts.get(displayPath) > 1) {
            row.uninstallReason = '展示路径重复，无法安全卸载。'
          } else {
            row.skillId = randomUUID()
            skills.set(row.skillId, { id: row.id, snapshot })
          }
          rows.push(row)
        } catch {
          failed++
        }
      }
      return { rows, skipped, failed, limitReached: items.length >= 100 }
    } catch {
      return { error: '无法完成操作，请核对路径、HTTPS 地址、权限或重新体检。' }
    } finally {
      busy = false
    }
  }
}
export default function activate(host) {
  host.panels.handle('audit', service())
}
