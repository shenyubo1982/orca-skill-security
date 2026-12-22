import { checklist, decisionFor, guidance, levels, limits } from './plain-zh.mjs'
import { capabilities, formatMode, plain } from './report-text.mjs'
import { createHash } from 'node:crypto'
const esc = (v) =>
  plain(v).replace(/[&<>"']/g, (c) => '&#' + c.charCodeAt(0) + ';')
const script = `const search=document.querySelector('input'),filter=document.querySelector('select');
function update(){
 let visible=0
 for(const row of document.querySelectorAll('article[data-level]')){
 row.hidden=(filter.value&&filter.value!==row.dataset.level)||!row.textContent.toLowerCase().includes(search.value.toLowerCase())
 if(!row.hidden)visible++
 }
 document.querySelector('output').textContent=visible+' 条'
}
search.oninput=filter.onchange=update
update()`
const hash = createHash('sha256').update(script).digest('base64')
export function html(r) {
  const [title, reason] = decisionFor(r)
  const top = Object.keys(levels)
    .map((k) => r.findings.find((f) => f.severity === k))
    .find(Boolean)
  const accent = { PASS: '#65e2b5', WARN: '#ffd17b', BLOCK: '#ff897f' }[
    r.verdict
  ]
  return `<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-${hash}'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SkillSecurity · ${esc(r.target)}</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f3f6fa;color:#16263b;font:15px/1.6 system-ui,sans-serif;overflow-wrap:anywhere}
main{max-width:1160px;margin:auto;padding:28px}
nav,header,section,aside{display:flex;align-items:center;justify-content:space-between;gap:14px}
nav{margin-bottom:24px;font-weight:750;font-size:20px;letter-spacing:-.5px}
small,footer{font:12px ui-monospace,monospace;letter-spacing:1px;color:#55667d}
nav b{color:#087b71}
header{background:radial-gradient(ellipse at right top,#21405b,#122337 72%);color:white;border-radius:20px;padding:32px 42px;--accent:${accent}}
header small,header strong{color:var(--accent)}h1{font-size:32px;line-height:1.15;margin:12px 0}
p{margin:8px 0;color:#bccdde}
figure{margin:0;flex-shrink:0;display:grid;place-items:center;width:148px;height:148px;border-radius:50%;background:conic-gradient(var(--accent) ${Number(r.score)}%,#405669 0)}
figure div{background:#14283d;border-radius:50%;width:130px;height:130px;display:grid;align-content:center;text-align:center;font-size:40px;font-weight:750;line-height:1.25}
figure small{font-size:11px}
section{margin:26px 0 12px;flex-wrap:wrap}h2{font-size:19px;margin:0}h2 b{font:14px monospace;color:#098175;margin-right:12px}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:10px}
.grid div,article,.table,select,input{background:white;border:1px solid #dfe6ef;border-radius:12px;padding:14px 18px}
.grid small{display:block;margin-bottom:5px;letter-spacing:0}.grid div{font-weight:600}
select,input{padding:9px 12px;border-radius:8px;font:inherit;max-width:100%}
article{margin:10px 0;padding:18px 22px}aside{justify-content:flex-start;flex-wrap:wrap;gap:10px}
i{font:700 12px monospace;border-radius:5px;padding:5px 8px;background:#fde6e5;color:#ac3233}
[data-level=INFO] i,[data-level=LOW] i{background:#e4f2fd;color:#236092}
[data-level=MEDIUM] i{background:#fff0d6;color:#945400}
code{display:block;background:#f0f4f9;padding:10px 14px;border-radius:6px;margin:10px 0;font:14px/1.55 ui-monospace,monospace;white-space:pre-wrap}
mark{background:#fff0bf;color:#664600;padding:2px 6px;margin-right:10px}
table{font-size:13px;text-align:left;border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #edf1f6;padding:10px}
td:last-child{font:12px monospace;color:#485e74;width:55%}footer{margin:24px 0}
figure div{font-size:24px}p{color:#475d71}header p{color:#dfebf6}
.checks{grid-template-columns:repeat(5,1fr)}.checks div{padding:14px}.checks p{font-size:14px;font-weight:400;margin-bottom:0}
article strong{color:#09675e}aside small{margin-left:auto;letter-spacing:0}aside b{font-size:18px}
summary{cursor:pointer;font-weight:650;padding:16px 0}details{margin-top:20px;border-top:1px solid #ced9e5}
@media(max-width:960px){.checks{grid-template-columns:repeat(2,1fr)}}
@media(max-width:520px){.grid.checks{grid-template-columns:1fr}h1{font-size:25px}aside small{margin-left:0}}
@media(max-width:760px){main{padding:14px}.grid{grid-template-columns:repeat(2,1fr)}header{padding:20px;flex-wrap:wrap}nav small{display:none}aside{flex-wrap:wrap}.table{padding:2px}td,th{padding:4px}td:last-child{width:37%}}
</style><main>
<nav><span><b>◈</b> SkillSecurity</span><small>PRE-INSTALL AUDIT &nbsp; / &nbsp; STATIC · OFFLINE</small></nav>
<header><div><small>安装前静态检查 · ${esc(r.metadata.name || r.target)} · ${esc(r.verdict)} · ${esc(r.action)}</small>
<h1>${title}</h1><p>${reason}。</p>
<strong>${r.files.length} 个文件 · ${r.findings.length} 条发现</strong>　${top ? esc(guidance[top.ruleId].plainTitle) + '。' : '未发现需要提示的问题。'}
</div><figure><div><small>风险分</small>${Number(r.score)} / 100<small>越高越危险</small></div></figure></header>
<p>${limits}</p>
${r.commit ? '<footer>' + esc(r.commit) + '</footer>' : ''}
${r.excludedCount ? '<article>依赖未扫描 ' + esc(r.excludedCount) + '</article>' : ''}
${r.skills ? `<section><h2>独立技能</h2>技能外未审计 ${esc(r.outsideCount)}</section><div class="table"><table><tr><th>技能</th><th>文件</th><th>分数</th><th>裁决</th></tr>${r.skills.map((x) => `<tr><td>${esc(x.target)}</td><td>${x.files.length}</td><td>${esc(x.score)}</td><td>${esc(x.verdict)}</td></tr>`).join('')}</table></div>` : ''}
<section><h2><b>01</b>装之前先看这 5 件事</h2></section>
<div class="grid checks">${checklist(r)
    .map(([k, v]) => `<div>${esc(k)}<p>${esc(v)}</p></div>`)
    .join('')}</div>
<section><h2><b>02</b>发现了什么问题</h2><aside><output></output><select aria-label="严重度"><option value="">全部级别</option>${Object.entries(
    r.counts,
  )
    .map(
      ([k, n]) =>
        `<option value="${esc(k)}">${esc(levels[k])} · ${esc(n)}</option>`,
    )
    .join(
      '',
    )}</select><input type="search" placeholder="搜索规则、路径、证据" aria-label="搜索"></aside></section>
${
  r.findings
    .map((f) => {
      const { plainTitle, plainWhy, plainAction } = guidance[f.ruleId]
      return `<article data-level="${esc(f.severity)}"><aside><i>${levels[f.severity]}</i><b>${plainTitle}</b><small>${esc(f.ruleId)} · ${esc(f.category)}</small></aside>
<p>${plainWhy}</p><strong>建议 · ${plainAction}</strong>
<code><mark>${esc(f.file)} · L${esc(f.line)}</mark>${esc(f.evidenceSnippet)}</code></article>`
    })
    .join('') || '<article>未命中规则。安装前仍需确认来源和所需权限。</article>'
}
<details><summary>查看专业技术明细（给开发者/安全人员）</summary>
<p>${esc(r.target)} · ${esc(r.metadata.description)}</p>
<section><h2>能力清单</h2><small>CAPABILITIES</small></section>
<div class="grid">${capabilities(r)
    .map(
      ([k, v]) =>
        `<div><small>${esc(k)}</small>${v.map(esc).join(' · ') || '—'}</div>`,
    )
    .join('')}</div>
<section><h2>文件清单</h2><small>SHA-256</small></section>
<div class="table"><table><thead><tr><th>文件</th><th>类型</th><th>权限</th><th>Bytes</th><th>SHA-256</th></tr></thead><tbody>
${r.files.map((f) => `<tr><td>${esc(f.file)}</td><td>${esc(f.type)}</td><td>${esc(formatMode(f.mode))}</td><td>${esc(f.size)}</td><td>${esc(f.sha256)}</td></tr>`).join('')}</tbody></table></div>
</details><footer>SkillSecurity / 静态线索需人工复核，未命中不代表安全。</footer></main><script>${script}</script></html>`
}
