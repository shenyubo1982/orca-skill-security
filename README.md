# 技能安全体检 · Orca

在 Orca 右栏打开「技能安全体检」。插件内置零 npm 依赖的 SkillSecurity 静态引擎，无需安装另一份工具，不会运行技能、安装依赖、修改技能或后台巡检。

## 装前体检

粘贴公开 GitHub 仓库首页、HTTPS 的 SKILL.md 或压缩包直链，也可输入本地目录或 zip、tar.gz、tgz、skill 文件的绝对路径（支持 `~/`）。点击「开始体检」。仅检查单个 SKILL.md 时，同仓库脚本不在范围内，建议优先检查整个仓库。

| 风险分 | 默认严格门禁 | 关闭严格门禁 |
| --- | --- | --- |
| 0–9 | 放心装 | 放心装 |
| 10–69 | 强烈拦截 | 谨慎检查 |
| 70–100 | 强烈拦截 | 强烈拦截 |

风险分按规则严重性累加，最高 100。门禁只给出安装建议，不接管 Orca 的安装流程。请核对五项说明，展开证据查看规则、严重性、文件编号、行号、脱敏线索和处理办法。静态分析可能误报或漏报，无法证明安全。

## 已安装技能

手动扫描 `~/.orca/bots/*/skills/*` 和 `~/.{agents,claude,gemini}/skills/*` 下的直接子目录。缺失目录忽略，链接不跟随。列表保留技能目录的简短名称，隐藏用户目录与 bot 名称。点击一项查看本次快照。重新体检会替换上次快照。

## 隐私与权限

默认隐藏文件名，关闭自动脱敏仅允许显示经过筛选的文件基名。原文、域名和环境变量值不会回传。导出始终强制脱敏，在主目录独占创建 `~/skill-security-随机编号.html`（0600），离线打开即可筛选。分享前请复核。仅手动远程体检会请求目标站点，站点可看到请求路径和来源 IP。

`shenyubo1982.skill-security` 使用 trusted-worker，未申请附加能力。Node 进程有当前用户权限，加载前应审核源码。常见凭据文件按路径跳过，无法事先识别藏在普通文件里的任意秘密。请勿输入带令牌的链接或扫描整个用户数据区。

## 开发与安装

在插件根目录执行 `npm test`、`orca plugin inspect . --json` 和 `orca plugin dev load . --json`。公开发布后可执行 `orca plugin install shenyubo1982/orca-skill-security`。审批、FAQ、`release-entry` 与复验见[安装与分享](docs/INSTALL-AND-SHARE.md)。

引擎基于 SkillSecurity main 的 `1c28afc42a42dbcc982cc1eb9a562a8f9d6a1cf0`。维护者可运行 `node scripts/sync-engine.mjs /path/to/SkillSecurity` 重写 src 并重放 scripts/engine.patch，随后跑测试。bin 与评测脚本供原库回归，插件不调用这些命令或 Git 加载流程。
