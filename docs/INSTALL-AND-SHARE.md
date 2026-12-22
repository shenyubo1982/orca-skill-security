# 安装、复验与分享

## 本地开发

使用近期 Orca 桌面版（清单要求 1.4.316 及以上）和 Node 22 或更新版本。在可信的干净检出目录执行，无需 npm install。

```sh
npm test
orca plugin validate . --json
orca plugin inspect . --json
orca plugin check . --json
orca plugin dev load . --json
```

若提示审批，先确认插件键为 `shenyubo1982.skill-security`、贡献仅一个右栏面板、capabilities 为空。trusted-worker 仍拥有用户账户级读写与网络权限。审核代码及内容指纹后，将下列占位符替换为实际返回值。

```sh
orca plugin dev load . --approve <fingerprint> --json
```

选择右栏「技能安全体检」，输入仓库内 tests/fixtures/hidden-note 的绝对路径，预期 100 分、强烈拦截。展开 PI-HIDDEN 查看行号，再导出并断网打开报告。切到「已安装技能」手动扫描，核对列表和详情。测试结束可用 `orca plugin dev unload .` 卸载开发目录。check 不渲染 HTML 面板，仍需在宿主验证 RPC 和显示。

## 公开发布后安装

```sh
orca plugin install shenyubo1982/orca-skill-security
```

根据客户端提示核对来源、版本、权限和指纹后再批准。不要分享个人审批指纹作为通用授权。维护者准备目录条目时，先确保版本和要交付的文件已提交，执行 `orca plugin release-entry . --json`，检查输出并将 releases 条目和必要的 source.path 用于对应目录。它只读取本地 HEAD，不会自动发布。工作区 inspect 可能含本地未提交的文件，发布以 HEAD 为准。分享报告只发送核对过的脱敏 HTML。

## 常见问题

**为何链接失败？** 只支持公开 HTTPS，拒绝认证、查询串、片段、自定义端口、私网和跳转。DNS 使用公共 IPv4 并锁定连接地址，下载限 20 秒、25 MiB。GitHub 仓库默认读取 codeload 的 HEAD ZIP，支持简单分支及 blob 文件页。子目录、私有仓库、需登录或重定向的链接请先自行取得可信本地副本。

**哪些内容会漏检？** 扫描上限为单次 1 万条目、500 文件、25 MiB 内容。依赖目录、Git 元数据和常见 .env、私钥、Cookie 路径跳过。压缩包只在内存展开，tar.gz 必须整体解压后才能辨别条目。链接、异常包或不完整读取需人工复核。自动发现最多遍历 5000 个目录项、审计 100 个技能，超限请分开体检。运行时下载、混淆和并发修改可能影响准确性。

**为什么报告没有源码？** 自动脱敏默认开启，关闭也不会显示原文。报告以文件编号和行号定位，证据仅保留固定指示词或规则说明。导出只接受当前 worker 生成的报告编号，不允许指定路径或覆盖文件。若失败，检查主目录写权限并重新体检。

**会自动联网上报吗？** 没有后台事件、遥测或定时任务。本地扫描不用网络。远程请求不携带登录凭据。插件不清理文件或替你修复风险项。
