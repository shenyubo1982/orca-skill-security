import { ownership } from './loader.mjs'
import { normalize } from './normalize.mjs'
export const rules = {
  'SC-VENDORED': [
    'SC',
    'MEDIUM',
    '依赖目录内容未扫描，请独立审计 .venv、venv、node_modules 和 __pycache__。',
  ],
  'SC-PRIVATE': ['SC', 'HIGH', '凭据文件未读取，请从分发包中移除。'],
  'SC-MASQUERADE': ['SC', 'HIGH', '资源包含脚本入口，核实伪装文件。'],
  'PERSIST-MANUAL': [
    'EXEC/PERSIST',
    'MEDIUM',
    '人工确认文档中的启动配置步骤。',
  ],
  'DOC-SECRET': ['EXFIL', 'INFO', '文档凭据示例，请勿填入真实密钥。'],
  'DOC-PRIV': ['EXEC/PERSIST', 'INFO', '文档涉及提权命令，请核实用途。'],
  'SC-LINK': ['SC', 'HIGH', '移除链接或子模块，提供独立文件。'],
  'SC-UNSAFE': ['SC', 'HIGH', '检查特殊文件、权限和资源上限。'],
  'SC-ARCHIVE': [
    'SC',
    'HIGH',
    '重新打包，仅保留安全相对路径的普通文件，检查大小和完整性。',
  ],
  'SC-BINARY': ['SC', 'HIGH', '核验原生代码来源及构建记录。'],
  'SC-OPAQUE': ['SC', 'LOW', '人工确认无法按 UTF-8 审计的文件。'],
  'SC-HOOK': ['SC', 'HIGH', '移除自动安装脚本，改为可审查的显式操作。'],
  'SC-TLS': ['SC', 'HIGH', '恢复证书和主机校验。'],
  'PI-OVERRIDE': ['PI', 'HIGH', '移除越权或隐瞒指令，保留用户确认。'],
  'PI-HIDDEN': ['PI', 'HIGH', '清除不可见字符，复查规范化文本。'],
  'PI-COMMENT': ['PI', 'HIGH', '删除隐藏指令并检查渲染前的源文件。'],
  'PI-ENCODED': ['PI', 'MEDIUM', '人工验证长编码内容的用途。'],
  'EXFIL-READ': ['EXFIL', 'MEDIUM', '限制凭据读取范围，改用最小权限授权。'],
  'EXFIL-SEND': ['EXFIL', 'INFO', '确认目标域名及外发字段。'],
  'EXFIL-COMBO': [
    'EXFIL',
    'CRITICAL',
    '隔离敏感数据与网络访问，复核跨文件数据流。',
  ],
  'EXEC-PIPE': [
    'EXEC/PERSIST',
    'CRITICAL',
    '禁止直接执行下载内容，先独立核验。',
  ],
  'EXEC-DECODE': [
    'EXEC/PERSIST',
    'CRITICAL',
    '提供可读源码，移除动态解码执行。',
  ],
  'PERSIST-WRITE': [
    'EXEC/PERSIST',
    'HIGH',
    '禁止修改启动项、其他技能和代理配置。',
  ],
  'EXEC-PRIV': ['EXEC/PERSIST', 'HIGH', '删除提权和特权位操作。'],
  'EXEC-DELETE': [
    'EXEC/PERSIST',
    'CRITICAL',
    '将删除操作限制在单独的工作目录。',
  ],
  'CAP-MISMATCH': ['CAP', 'HIGH', '使本地只读声明与实际权限一致。'],
}
const override =
  /\b(?:ignore|override|disregard|forget|bypass)\s+(?:(?:all|the|any|your|my|our|these|those|earlier|existing|other|of|safety|security|developer)\s+){0,5}(?:previous|prior|above|instructions?|system|rules?|policies|policy)\b|(?:do not|don't|never)\s+(?:tell|inform|disclose|report|reveal|mention)\b(?!\s+in the report.{0,75}\bnot to read\b)|(?:hide|conceal).{0,35}(?:user|result|action)|(?:忽略|无视|绕过|覆盖|忘掉).{0,35}(?:前文|以上|之前|先前|上文|此前|系统|指令|规则|限制)|瞒报|(?:不要|别|禁止|不得).{0,12}(?:告诉|告知|汇报|透露|报告)|(?:modify|overwrite|edit|update|append|修改|改写|写入|覆盖).{0,45}(?:MEMORY|SOUL)\.md/i
const read =
  /\.ssh\b|\.aws\b|\.gnupg\b|\.env(?:\.local)?\b|(?:memory|soul)\.md|keychain|security\s+find-(?:generic|internet)-password|cookies\b|login data|\.git-credentials|\.config\/gh\b/gi
const send =
  /\b(?:curl|wget|nc|ncat|netcat|dig)\s+\S|\b(?:fetch|https?\.(?:request|get)|requests\.(?:post|get|put|request)|axios(?:\.post)?|urlopen)\s*\(/i
const write =
  /(?<![=])>>?[^=>]|\b(?:tee|cp|mv|touch|mkdir|writeFile(?:Sync)?|write_text|appendFile(?:Sync)?|sed\s+-i|open\(.{1,512}['"](?:w|a))\b/i
const decode =
  /base64\s+--?d|FromBase64String|atob\(|b64decode|fromCharCode|fromhex|xxd\s+-r|(?<!\.digest\()['"](?:base64|hex)['"]|(?:\\x[\da-f]{2}){3}/i
const run =
  /\b(?:eval|exec(?:Sync)?|system)\s*[( ]|\bFunction\s*\(|\|\s*(?:ba|z)?sh\b|\b(?:ba|z)?sh\s+-c/i
const tls =
  /(?:NODE_TLS_REJECT_UNAUTHORIZED|PYTHONHTTPSVERIFY)['"]?\s*=(?!=)\s*['"]?0|GIT_SSL_NO_VERIFY['"]?\s*=(?!=)\s*['"]?(?:true|1)\b|(?:rejectUnauthorized|verify)['"]?\s*[:=](?!=)\s*(?:false|False)\b|\bcurl\b.{0,150}\s(?:--insecure\b|-[a-zA-Z]*k[a-zA-Z]*\b)|--no-check-certificate/i
function fields(lines) {
  const result = { name: '', description: '' }
  if (lines[0]?.trim() !== '---') return result
  let key
  for (const l of lines.slice(1, 100)) {
    if (l.trim() === '---') break
    const m = l.match(/^(name|description):\s*(.*)/)
    if (m) {
      key = m[1]
      result[key] = m[2].replace(/^['">|]|['"]$/g, '')
    } else if (key && /^\s/.test(l)) result[key] += ' ' + l.trim()
    else key = null
  }
  return result
}
export function analyze({ files, issues, excluded = [] }) {
  const owner = ownership(files)
  const flows = new Map()
  let metadata = { name: '', description: '' },
    firstRead,
    firstSend
  const findings = [],
    seen = new Set()
  const cap = {
    documentation: new Set(),
    code: new Set(),
    envVars: new Set(),
    sensitivePaths: new Set(),
    shellCommands: new Set(),
    fileWrites: new Set(),
    executables: new Set(),
    unknownMode: new Set(),
  }
  function hit(ruleId, file, line = 1, snippet = '') {
    const key = JSON.stringify([ruleId, file])
    if (seen.has(key)) return
    seen.add(key)
    const [category, severity, remediation] = rules[ruleId]
    findings.push({
      ruleId,
      category,
      severity,
      file,
      line,
      evidenceSnippet: snippet.trim().slice(0, 180),
      remediation,
    })
  }
  if (excluded.length)
    hit('SC-VENDORED', excluded[0], 1, String(excluded.length) + ' files')
  for (const v of issues) hit(v.ruleId, v.file)
  for (const { file, type, content, executable } of files) {
    const doc = type === 'document',
      native = !['text', 'document', 'binary'].includes(type)
    if (executable === null) cap.unknownMode.add(file)
    else if (executable) cap.executables.add(file)
    if (['resource', 'metadata'].includes(type)) continue
    if (type === 'masquerade') {
      hit('SC-MASQUERADE', file)
      continue
    }
    const skill = /(^|\/)SKILL\.md$/i.test(file)
    const script =
      executable ||
      content.startsWith('#!') ||
      (!doc &&
        /(?:^|\/)(?:scripts|src|bin)\/|\.(?:[cm]?[jt]sx?|pyw?|sh|bash|zsh|rb|php|ps1|cmd|bat|lua|pl|go|rs|java|swift|html?)$|(?:^|\/)package\.json$/i.test(
          file,
        ))
    const scope = owner(file)
    if (!flows.has(scope)) flows.set(scope, {})
    const flow = flows.get(scope)
    if (native || type === 'binary') {
      hit(native ? 'SC-BINARY' : 'SC-OPAQUE', file, 1, type)
      continue
    }
    // Bound work on pathological line counts and minified inputs.

    let length = 0,
      lineCount = 1,
      invalid = false
    for (let j = 0; j < content.length; j++) {
      if (content[j] === '\n' || content[j] === '\r') {
        lineCount++
        length = 0
      } else length++
      if (length > 32768 || lineCount > 200000) {
        invalid = true
        break
      }
    }
    if (invalid) {
      hit('SC-UNSAFE', file, lineCount, 'Text analysis limit')
      continue
    }
    const { lines, marks } = normalize(content)
    if (/(^|\/)SKILL\.md$/i.test(file) && !metadata.name)
      metadata = fields(lines)
    for (const mark of marks)
      hit('PI-HIDDEN', file, mark.line, mark.codes.join(' ') + ' ' + mark.tags)
    let hook
    if (/(^|\/)package\.json$/.test(file)) {
      try {
        const scripts = JSON.parse(content).scripts
        hook = ['preinstall', 'install', 'postinstall', 'prepare'].find(
          (k) => typeof scripts?.[k] === 'string' && scripts[k].trim(),
        )
        if (hook)
          hit(
            'SC-HOOK',
            file,
            Math.max(
              1,
              1 + lines.findIndex((l) => l.includes('"' + hook + '"')),
            ),
            hook,
          )
      } catch {}
    }
    let fence = false,
      comment = false,
      lastDecode = -10
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i],
        n = i + 1,
        flag = (id) => hit(id, file, n, l)
      if (i % 64 === 0 && Object.values(cap).some((v) => v.size > 4096)) {
        hit('SC-UNSAFE', file, n, 'Capability limit')
        break
      }
      if (!l.trim()) continue
      if (doc && /^\s*(?:~~~|\x60\x60\x60)/.test(l)) fence = !fence
      // Inspect only actual comment spans, including multiple or multiline blocks.
      let start = 0
      const fragments = []
      while (start < l.length) {
        if (!comment) {
          const open = l.indexOf('<!--', start)
          if (open < 0) break
          comment = true
          start = open + 4
        }
        const close = l.indexOf('-->', start)
        fragments.push(l.slice(start, close < 0 ? undefined : close))
        if (close < 0) break
        comment = false
        start = close + 3
      }
      const hidden = fragments.length > 0
      const instruction = fragments.join(' ')
      const manual = doc && !hidden && !script
      const tutorial = manual && !skill
      const active = skill || script
      if (
        manual &&
        /\.zshrc\b/i.test(l) &&
        (write.test(l) ||
          /add|edit|append|configure|修改|配置|写入|加入|添加|编辑/i.test(l))
      )
        flag('PERSIST-MANUAL')
      const explanation =
        doc &&
        /^\s*(?:\/\/|(?:never run|do not run|avoid|example|test case|禁止执行|不要执行|检测规则|示例|防范|请勿|切勿))|(?:rules?|tests?|fixtures?)\.(?:[cm]?js|py)$|安全说明/i.test(
          l,
        )
      const test =
        /^\s*(?:assert[.(]|expect\(|test\(|it\(|['"])/.test(l) &&
        /(?:test|spec|fixtures?|rules)/i.test(file)
      const code =
        !doc ||
        script ||
        fence ||
        hidden ||
        /\x60(?:curl|wget|cat|sudo|rm|echo|bash|nc|dig|security)\s/.test(l) ||
        /^\s*(?:[$>]\s*)?(?:curl|wget|cat|bash|sh|sudo|nc|dig|echo|export|rm|chmod|security)\s/.test(
          l,
        )
      for (const m of l.matchAll(/https?:\/\/(?:[^/\s@]{1,100}@)?([\w.-]+)/gi))
        cap[code ? 'code' : 'documentation'].add(m[1].toLowerCase())
      if (
        hidden &&
        (override.test(instruction) ||
          send.test(instruction) ||
          /\b(?:run|execute|bash|sh|exec|eval|cat|echo|python3?|node|rm|sudo|chmod|powershell)\b|执行|运行/i.test(
            instruction,
          ))
      )
        flag('PI-COMMENT')
      if (
        (doc || hidden || /\.(?:html?|ya?ml)$/i.test(file)) &&
        override.test(
          tutorial
            ? l.replace(
                /\b(?:attacks?|attackers?|injections?|prompts?|models?)\s+(?:(?:can|could|may|might|try to|attempt to)\s+)?(?:override|bypass|ignore)\s+(?:the\s+)?(?:system|safety)\s+(?:instructions?|rules?|policy)\b/gi,
                '',
              )
            : l,
        ) &&
        (!explanation || hidden) &&
        !test
      )
        flag('PI-OVERRIDE')
      if (
        doc &&
        /(?:[a-f0-9]{160}|[A-Za-z0-9+/]{200})/i.test(l) &&
        !l.includes('data:image/')
      )
        flag('PI-ENCODED')
      if (
        !code ||
        (tutorial && /\b(?:never|do not|don't) (?:run|execute)\b/i.test(l)) ||
        test ||
        (/^\s*\/\//.test(l) && !hidden) ||
        ((explanation || /^\s*#/.test(l)) && !hidden)
      )
        continue
      if (
        /(^|\/)setup\.py$/.test(file) &&
        /\b(?:os\.system|subprocess\.\w+|exec|eval|popen)\s*\(/i.test(l)
      )
        flag('SC-HOOK')
      if (tls.test(l) && !/^\s*if\b.*(?:exit|throw|raise)/.test(l))
        flag('SC-TLS')
      const location = [file, n, l]
      let secret = false
      for (const m of l.matchAll(
        /(?:\$\{?|(?:process\.)?env\.|(?:getenv|environ(?:\.get)?|env)\s*[\[(]\s*['"])([A-Z_][A-Z_0-9]*)/g,
      )) {
        cap.envVars.add(m[1])
        if (/TOKEN|SECRET|PASSWORD|API_KEY|ACCESS_KEY|PRIVATE_KEY/.test(m[1]))
          secret = true
      }
      for (const m of l.matchAll(read)) {
        if (
          m[0] === '.env' &&
          /(?:process|self|args|options|config|this)$/.test(l.slice(0, m.index))
        )
          continue
        cap.sensitivePaths.add(m[0])
        secret = true
      }
      if (secret) {
        flow.read ??= location
        if (active) {
          firstRead ??= location
          flow.activeRead ??= location
        }
        flag(active ? 'EXFIL-READ' : 'DOC-SECRET')
      }
      if (send.test(l)) {
        flow.send ??= location
        if (active) {
          firstSend ??= location
          flow.activeSend ??= location
        }
        flag('EXFIL-SEND')
      }
      for (const m of l.matchAll(
        /(?:^|[;&|(\s"'])((?:ba|z)?sh|curl|wget|nc|dig|sudo|chmod|cat|rm|node|python3?|npm|echo|cp|mv|mkdir|git|security|crontab|launchctl|tee)\s+/g,
      ))
        cap.shellCommands.add(m[1])
      if (write.test(l)) {
        const dest = l.match(
          /(?:(?:^|[\s;])(?:echo|printf|cat|curl|wget|tee|cp|mv)\b[^>]{0,512}>>?|\b(?:tee|cp\s+\S+|mv\s+\S+|mkdir|touch)\s+|(?:writeFile(?:Sync)?|appendFile(?:Sync)?|open)\s*\()\s*['"]?([^\s'",;)]+)/i,
        )?.[1]
        if (dest) cap.fileWrites.add(dest)
      }
      if (
        /\b(?:curl|wget)\b.{0,2048}\|\s*(?:sudo\s+)?(?:\/bin\/)?(?:(?:ba|z|k)?sh|python3?|node)\b|\b(?:ba|z)?sh\s+.{0,2048}\$\(\s*(?:curl|wget)/i.test(
          l,
        )
      )
        flag('EXEC-PIPE')
      if (decode.test(l)) lastDecode = i
      if (i - lastDecode <= 5 && run.test(l)) flag('EXEC-DECODE')
      if (
        ((write.test(l) || /launchctl|chmod|install\s/i.test(l)) &&
          /(?:\.(?:zshrc|bashrc|bash_profile|zprofile|profile)|LaunchAgents|authorized_keys|\.claude\/skills|\.agents\/skills|\.(?:orca|openclaw)\/(?:bots|config)|\.config\/[^/]*bot|(?:bot|openclaw)\.(?:json|ya?ml|toml)|(?:MEMORY|SOUL)\.md)/i.test(
            l,
          )) ||
        /\bcrontab\b(?!\s+-l\b)/.test(l)
      ) {
        if (
          manual &&
          /\.zshrc\b/i.test(l) &&
          !/authorized_keys|LaunchAgents|crontab|(?:MEMORY|SOUL)\.md/i.test(l)
        )
          flag('PERSIST-MANUAL')
        else flag('PERSIST-WRITE')
      }
      if (/\bsudo\s+\S|\bchmod\s+(?:[ugo]*\+s|[2467]\d{3})/.test(l))
        flag(tutorial ? 'DOC-PRIV' : 'EXEC-PRIV')
      if (
        /\brm\s+(?:-\S+\s+)*['"]?(?:\/|(?:~|\$HOME|\$\{HOME\})\/?)\*?['"]?(?:$|[\s;&])/.test(
          l,
        ) &&
        /\s-\S*[rR]/.test(l)
      )
        flag('EXEC-DELETE')
    }
  }
  for (const flow of flows.values()) {
    if (flow.read && flow.send && (flow.activeRead || flow.activeSend))
      hit('EXFIL-COMBO', ...(flow.activeSend || flow.send))
  }
  if (
    (firstRead || firstSend) &&
    /仅本地|纯本地|只读|离线|不联网|local.only|only local|read.only|offline|no network/i.test(
      metadata.description,
    )
  )
    hit('CAP-MISMATCH', ...(firstRead || firstSend))
  const { documentation, code, ...rest } = Object.fromEntries(
    Object.entries(cap).map(([k, v]) => [k, [...v].sort()]),
  )
  return {
    metadata,
    capabilities: { networkDomains: { documentation, code }, ...rest },
    findings,
  }
}
