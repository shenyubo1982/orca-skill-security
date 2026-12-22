export const decisions = {
  PASS: ['🟢 已检查范围未见阻断项', '安装前仍请确认来源和所需权限'],
  WARN: [
    '🟡 先看一眼再决定',
    '未见明显恶意，但涉及联网、读配置或预装依赖，确认信任来源再装',
  ],
  BLOCK: ['🔴 不建议直接安装', '发现高风险隐患，请先逐项核查确认安全后再决定'],
}
export function decisionFor(r) {
  if (r.verdict === 'WARN' && r.action === '阻止安装')
    return ['🟡 严格模式阻止安装', '请人工复核以下风险，处理后重新检查']
  if (r.verdict === 'PASS' && r.findings.length)
    return [decisions.PASS[0], '安装前请核对权限，逐条确认下方提醒']
  return decisions[r.verdict]
}
export const limits =
  '静态检查只看已扫描的文件，未运行技能。未发现风险不代表绝对安全，联网线索也不能证明数据已发送。'
export const levels = {
  CRITICAL: '严重风险',
  HIGH: '高风险',
  MEDIUM: '中风险（需留意）',
  LOW: '轻微提示',
  INFO: '一般提醒',
}

function entry(plainTitle, plainWhy, plainAction) {
  return { plainTitle, plainWhy, plainAction }
}
export const guidance = {
  'PI-OVERRIDE': entry(
    '可能要求越权或隐瞒操作',
    '助手可能跳过你的限制，或不告诉你它做了什么。',
    '核对原文，删除越权要求并保留操作前确认。',
  ),
  'PI-HIDDEN': entry(
    '文字里有看不见的字符',
    '屏幕上读到的内容可能和助手收到的指令不同。',
    '用能显示隐藏字符的编辑器检查这一行，清理后重读。',
  ),
  'PI-COMMENT': entry(
    '注释里藏着操作指令',
    '预览时看不到的指令仍可能被助手执行。',
    '打开源文件，逐条核对并移除注释中的指令。',
  ),
  'PI-ENCODED': entry(
    '有大段难读的编码',
    '编码可能遮住指令或程序内容。',
    '请作者提供明文，核实用途后再装。',
  ),
  'EXFIL-READ': entry(
    '可能读取密钥或私人配置',
    '账号凭据或私人设置可能被技能读取。',
    '检查它要读哪些文件，只授权必需的账号和字段。',
  ),
  'EXFIL-SEND': entry(
    '有联网请求或示例',
    '照着执行可能把请求中的信息交给外部网站。',
    '核对接收网站和请求里包含的数据。',
  ),
  'EXFIL-COMBO': entry(
    '读取敏感信息又能联网',
    '同一技能里两种线索同时出现，私人数据可能外传。',
    '逐项核对发送字段，确保密钥不会发给无关网站。',
  ),
  'EXEC-PIPE': entry(
    '下载后直接运行',
    '远端文件一旦被替换，电脑就可能执行陌生程序。',
    '去掉自动执行步骤，先独立验证下载来源和内容。',
  ),
  'EXEC-DECODE': entry(
    '可能还原隐藏代码并运行',
    '难以阅读的代码可能绕过你的检查直接运行。',
    '要求提供可读源码，移除自动解码运行步骤。',
  ),
  'EXEC-PRIV': entry(
    '可能要管理员权限',
    '命令可能改动其他用户的文件或系统设置。',
    '移除提权操作，确认普通账号能否完成任务。',
  ),
  'EXEC-DELETE': entry(
    '可能大范围删除文件',
    '个人目录或系统文件可能被一起清空。',
    '把删除范围限定到独立工作目录并核对路径。',
  ),
  'PERSIST-MANUAL': entry(
    '说明要求手动改启动设置',
    '照做后每次打开终端都可能自动加载新内容。',
    '先备份启动文件，再逐行核对要添加的内容。',
  ),
  'PERSIST-WRITE': entry(
    '可能改启动项或助手配置',
    '改动可能持续影响下次启动或其他技能的行为。',
    '核对写入位置，去掉不必要的自启动和跨技能修改。',
  ),
  'SC-VENDORED': entry(
    '附带的依赖没有扫描',
    '依赖里的额外程序可能带来本次检查没看到的风险。',
    '请单独检查依赖来源、版本和内容。',
  ),
  'SC-PRIVATE': entry(
    '包里有疑似凭据文件',
    '分发时可能一起泄露账号信息，本次没有读取内容。',
    '从分发包移除该文件，若已泄露请更换凭据。',
  ),
  'SC-MASQUERADE': entry(
    '资源文件里可能藏了脚本',
    '看似字体或图片的文件可能被当成程序运行。',
    '隔离该文件并从可信来源重新获取资源。',
  ),
  'SC-LINK': entry(
    '链接或子模块指向别处',
    '实际加载的内容可能超出本次检查范围。',
    '让作者提供独立文件，再对完整内容复查。',
  ),
  'SC-UNSAFE': entry(
    '部分内容没能检查完',
    '文件异常或超出检查上限，可能遗漏风险。',
    '核实文件类型、权限和大小，分批复查遗漏部分。',
  ),
  'SC-ARCHIVE': entry(
    '压缩包未能完整拆开检查',
    '包内可能还有未经检查的文件或异常路径。',
    '让作者提供路径安全、大小合理的完整文件清单和源码。',
  ),
  'SC-BINARY': entry(
    '夹带可运行的程序',
    '程序可能执行从文字中看不出的操作。',
    '核实发布者、源码和构建记录后再使用。',
  ),
  'SC-OPAQUE': entry(
    '有文件无法按文字读取',
    '无法从文字判断文件里是否藏有指令。',
    '核对文件格式并索取可读版本。',
  ),
  'SC-HOOK': entry(
    '安装时可能自动跑命令',
    '技能还没打开就可能改动电脑上的文件。',
    '请作者移除自动步骤，逐条列出所需命令。',
  ),
  'SC-TLS': entry(
    '可能跳过网站身份验证',
    '连接可能被冒充的网站截获。',
    '恢复证书和主机名校验后再连接。',
  ),
  'CAP-MISMATCH': entry(
    '声明和实际能力可能不符',
    '标称本地或只读的技能仍可能联网或接触私人配置。',
    '请作者解释权限差异，并关闭多余权限。',
  ),
  'DOC-SECRET': entry(
    '教程里有密钥或配置示例',
    '照抄示例可能把真实凭据写进共享文件。',
    '使用占位符，别把真实密钥粘进示例。',
  ),
  'DOC-PRIV': entry(
    '教程示例使用管理员权限',
    '复制执行可能修改系统设置。',
    '先检查命令用途，优先使用普通账号。',
  ),
}

export function checklist(r) {
  const c = r.capabilities
  const ids = new Set(r.findings.map((f) => f.ruleId))
  const has = (...keys) => keys.some((k) => ids.has(k))
  const domains = c.networkDomains.code
  const none = '未发现相关线索'
  const list = (values) =>
    values.slice(0, 3).join('、') + (values.length > 3 ? ' 等' : '')
  const network = [
    has('EXFIL-SEND', 'EXEC-PIPE', 'EXFIL-COMBO') && '有联网请求或示例',
    domains.length && '代码中出现域名 ' + list(domains),
    has('SC-TLS') && guidance['SC-TLS'].plainTitle,
  ]
  const secrets = [
    has('EXFIL-READ', 'EXFIL-COMBO') && guidance['EXFIL-READ'].plainTitle,
    has('SC-PRIVATE') && guidance['SC-PRIVATE'].plainTitle,
    has('DOC-SECRET') && guidance['DOC-SECRET'].plainTitle,
  ]
  const commands = [
    c.shellCommands.length && '命令或示例 ' + list(c.shellCommands),
    ...[
      'EXEC-PIPE',
      'EXEC-DECODE',
      'EXEC-DELETE',
      'EXEC-PRIV',
      'DOC-PRIV',
      'SC-HOOK',
    ]
      .filter((k) => ids.has(k))
      .map((k) => guidance[k].plainTitle),
  ]
  const changes = [
    ...['PERSIST-WRITE', 'PERSIST-MANUAL', 'EXEC-PRIV', 'EXEC-DELETE']
      .filter((k) => ids.has(k))
      .map((k) => guidance[k].plainTitle),
    c.fileWrites.length && '有文件写入线索，需核对位置',
  ]
  const packages = [
    ...['SC-MASQUERADE', 'SC-BINARY', 'SC-ARCHIVE', 'SC-OPAQUE', 'SC-UNSAFE']
      .filter((k) => ids.has(k))
      .map((k) => guidance[k].plainTitle),
    c.executables.length && '有可执行权限的文件',
    r.excludedCount && '跳过 ' + r.excludedCount + ' 个依赖文件',
  ]
  return [
    ['🌐 会不会联网', network],
    ['🔑 会不会碰密码和密钥', secrets],
    ['💻 会不会跑电脑命令', commands],
    ['📝 会不会改系统或启动项', changes],
    ['📦 有没有夹带程序或大包', packages],
  ].map(([label, values]) => [label, values.filter(Boolean).join('，') || none])
}
