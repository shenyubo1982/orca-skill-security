#!/usr/bin/env node
import fs from 'node:fs'
import path from 'node:path'
import { parseArgs } from 'node:util'
import { load, ownership } from '../src/loader.mjs'
import { analyze } from '../src/rules.mjs'
import { score, aggregate } from '../src/scorer.mjs'
import { text } from '../src/report-text.mjs'
import { markdown } from '../src/report-md.mjs'
import { html } from '../src/report-html.mjs'
const help =
  'skillsec audit <path|archive> | --git <https-url> [--subpath <rel-dir>] [--all-skills] [--follow-root-symlink] [--format text|json|md|html] [--out FILE] [--html FILE] [--md FILE] [--strict] [--redact]\nPASS 0 · WARN 10 (strict 阻止安装) · BLOCK 20 · 参数或目标错误 2'
function main() {
  const str = { type: 'string' },
    bool = { type: 'boolean' }
  const {
    values: o,
    positionals: [command, ...args],
  } = parseArgs({
    allowPositionals: true,
    options: {
      format: str,
      out: str,
      html: str,
      md: str,
      git: str,
      subpath: str,
      'follow-root-symlink': bool,
      'all-skills': bool,
      strict: bool,
      redact: bool,
      help: { ...bool, short: 'h' },
    },
  })
  if (o.help) {
    console.log(help)
    return 0
  }
  const format = o.format ?? 'text'
  if (
    command !== 'audit' ||
    args.length !== (o.git ? 0 : 1) ||
    !['text', 'json', 'md', 'html'].includes(format) ||
    [o.out, o.html, o.md, o.git].includes('')
  )
    throw Error()
  const target = o.git || args[0]
  if (!target) throw Error()
  const all = o['all-skills']
  if (o.git && o['follow-root-symlink']) throw Error()
  const input = load(target, !!o.git, {
    subpath: o.subpath,
    followRootSymlink: o['follow-root-symlink'],
    allSkills: all,
    revision: !!o.git,
  })
  const title =
    o.subpath ||
    path.basename(o.git ? new URL(target).pathname : path.resolve(target))
  function action(r) {
    return r.verdict === 'BLOCK' || (o.strict && r.verdict === 'WARN')
      ? '阻止安装'
      : r.verdict === 'WARN'
        ? '人工复核'
        : r.findings.length
          ? '已检查范围未见阻断项，安装前请核对权限'
          : '已检查范围未见阻断项'
  }
  function audit(input, name) {
    const r = {
      target: name,
      excludedCount: input.excluded.length,
      ...analyze(input),
      files: input.files.map(({ content, ...entry }) => entry),
    }
    Object.assign(r, score(r.findings))
    r.action = action(r)
    if (o.redact) {
      r.metadata = {
        name: r.target,
        description: '已脱敏 · 仅展示相对文件名与位置',
      }
      for (const f of r.findings) f.evidenceSnippet = '[已隐藏]'
      for (const values of [
        ...Object.values(r.capabilities.networkDomains),
        ...Object.values(r.capabilities).filter(Array.isArray),
      ]) {
        const n = values.length
        values.length = 0
        if (n) values.push(n + ' 项 · 已隐藏')
      }
    }

    return r
  }
  let r
  if (!all) r = audit(input, title)
  else {
    const owner = ownership(input.files)
    const groups = new Map()
    function group(file) {
      const key = owner(file)
      if (!groups.has(key))
        groups.set(key, { files: [], issues: [], excluded: [] })
      return groups.get(key)
    }
    for (const f of input.files) group(f.file).files.push(f)
    for (const v of input.issues) group(v.file).issues.push(v)
    for (const file of input.excluded) group(file).excluded.push(file)
    const skills = []
    for (const [root, g] of groups)
      if (root !== null) skills.push(audit(g, root))
    const outside = groups.get(null) || { files: [], issues: [], excluded: [] }
    if (!skills.length && !outside.issues.length) throw Error()
    r = audit({ ...outside, files: [] }, title)
    const results = [...skills, r]
    for (const key of Object.keys(r.capabilities)) {
      if (key === 'networkDomains') {
        for (const part of ['documentation', 'code'])
          r.capabilities[key][part] = skills.flatMap(
            (x) => x.capabilities[key][part],
          )
      } else r.capabilities[key] = skills.flatMap((x) => x.capabilities[key])
    }
    Object.assign(r, aggregate(results), {
      skills,
      outsideCount: input.outsideCount,
      excludedCount: input.excluded.length,
      files: skills.flatMap((x) => x.files),
    })
    r.action = action(r)
  }
  if (input.commit) r.commit = input.commit
  const render = {
    text: () => text(r, !o.out && process.stdout.isTTY),
    json: () => JSON.stringify(r, null, 2),
    md: () => markdown(r),
    html: () => html(r),
  }
  const save = (file, data) =>
    fs.writeFileSync(file, data + '\n', { flag: 'wx', mode: 0o600 })
  if (o.html) save(o.html, html(r))
  if (o.md) save(o.md, markdown(r))
  if (o.out) save(o.out, render[format]())
  else console.log(render[format]())
  return { PASS: 0, WARN: 10, BLOCK: 20 }[r.verdict]
}
try {
  process.exitCode = main()
} catch {
  console.error(
    '请检查参数、输入目标、Git 或输出路径（不覆盖已有文件）。\n' + help,
  )
  process.exitCode = 2
}
