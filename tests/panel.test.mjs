import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import vm from 'node:vm'
import { service } from '../main.mjs'
import { fileURLToPath } from 'node:url'

const script = fs.readFileSync(new URL('../panel.html', import.meta.url), 'utf8')
  .split('<script>')[1].split('</script>')[0]

function panel(request, window = {}) {
  const clicks = []
  const ids = new Map()
  function element(tag) {
    return {
      tag, dataset: {}, children: [], disabled: false,
      click() { clicks.push(this) },
      setAttribute() {},
      append(child) {
        this.children.push(child)
        child.parent = this
      },
      remove() { this.parent.children = this.parent.children.filter((x) => x !== this) },
      replaceChildren() { this.children = [] },
    }
  }
  const main = element('main')
  const walk = (el) => [el, ...el.children.flatMap(walk)]
  const document = {
    createElement: element,
    querySelector: () => main,
    querySelectorAll: () => walk(main).filter((el) => el.tag === 'button'),
    getElementById(id) {
      if (!ids.has(id)) ids.set(id, element(id))
      return ids.get(id)
    },
  }
  vm.runInNewContext(script, { document, window, TextEncoder, orca: { plugin: { request } } })
  ids.get('batch').onclick()
  return {
    clicks, status: ids.get('status'),
    scan: ids.get('run').onclick,
    find: (text) => walk(main).find((el) => el.textContent === text),
  }
}

for (const outcome of ['error', 'timeout', 'success']) {
  test('panel handles uninstall ' + outcome + ' across list and detail', async () => {
    const rows = [
      { id: 'a', name: 'demo', skillId: 'handle' },
      { id: 'b', name: '已隐藏', uninstallReason: '无法安全卸载' },
    ]
    const { scan, find } = panel(async (_, q) => {
      if (q.op === 'batch') return { rows, failed: 98, skipped: 1, limitReached: true }
      if (q.op === 'detail') return { id: q.id, checks: [], findings: [] }
      if (outcome === 'timeout') throw new Error('timeout')
      return outcome === 'error' ? { error: 'failed' } : { removed: true }
    })
    await scan()
    assert.ok(find('已达到 100 项上限，结果不完整。跳过数不等于漏扫总数。'))
    assert.ok(find('无法安全卸载').parent.children[0].disabled)
    await find('已隐藏').parent.parent.onclick()
    assert.ok(find('卸载技能').disabled)
    assert.ok(find('无法安全卸载'))
    find('‹ 返回列表').onclick()
    find('卸载技能').onclick()
    await find('确认卸载').onclick()
    if (outcome === 'success') {
      assert.ok(find('已检查 2 项 · 剩余 1 项 · 跳过 1 · 失败 98'))
      assert.ok(!find('demo'))
    } else {
      assert.ok(find('卸载技能').disabled)
      await find('demo').parent.parent.onclick()
      assert.ok(find('卸载技能').disabled)
      assert.ok(find('卸载未确认，请检查暂存目录并重新扫描。'))
    }
  })
}

async function reportPanel(window, transform = (s) => s) {
  const rpc = service()
  const view = await rpc({ op: 'scan', strict: true, redact: false,
    target: fileURLToPath(new URL('./fixtures/hidden-note', import.meta.url)) })
  const data = await rpc({ op: 'exportReport', id: view.id })
  const ui = panel(async (_, q) => {
    if (q.op === 'batch') return { rows: [{ id: view.id, name: 'demo' }] }
    if (q.op === 'detail') return view
    if (q.op === 'saveReportToDownloads' && q.reportId === view.id)
      return { path: '~/Downloads/demo.html', bytes: 123, message: '已脱敏' }
    if (q.op === 'exportReport' && q.id === view.id)
      return { ...data, html: transform(data.html) }
    throw new Error('unexpected request')
  }, window)
  await ui.scan()
  await ui.find('demo').parent.parent.onclick()
  await ui.find('下载脱敏 HTML 报告').onclick()
  return { ...ui, ...data }
}

test('download carries a complete self-contained UTF8 report', async () => {
  const ui = await reportPanel({ showSaveFilePicker: async () => { throw new Error('sandbox') } })
  const [link] = ui.clicks
  assert.equal(link.download, ui.filename)
  assert.match(link.href, /^data:text\/html;charset=utf-8,/)
  const content = decodeURIComponent(link.href.split(',')[1])
  assert.equal(content, ui.html)
  assert.match(content, /^<!doctype html>.*PI-HIDDEN.*已强制脱敏.*<\/script><\/html>$/s)
  assert.doesNotMatch(content, /hidden-note|SKILL\.md|<script src|<link href/)
  await ui.find('保存到下载文件夹').onclick()
  assert.equal(ui.status.textContent, '已脱敏 · ~/Downloads/demo.html · 123 字节')
})

test('picker writes UTF8 and awaits close, cancellation stops and failures offer source', async () => {
  let bytes, closed = false
  const stream = {
    async write(input) { bytes = input },
    async close() { await new Promise(setImmediate); closed = true },
  }
  const picker = { showSaveFilePicker: async () => ({ createWritable: async () => stream }) }
  const ui = await reportPanel(picker)
  assert.ok(closed)
  assert.deepEqual(bytes, new TextEncoder().encode(ui.html))
  assert.equal(ui.clicks.length, 0)
  stream.close = async () => { throw new Error('disk') }
  const failed = await reportPanel(picker)
  assert.match(failed.status.textContent, /写入失败/)
  assert.ok(failed.find('复制 HTML 源码'))
  const cancel = await reportPanel({ showSaveFilePicker: async () => { throw { name: 'AbortError' } } })
  assert.match(cancel.status.textContent, /取消/)
  assert.equal(cancel.clicks.length, 0)
})

test('reject empty or incomplete reports and offer large report fallback', async () => {
  for (const change of [() => '', (s) => s.slice(0, -8), (s) => s.replace('已强制脱敏', '')]) {
    const ui = await reportPanel({}, change)
    assert.equal(ui.clicks.length, 0)
    assert.match(ui.status.textContent, /不完整/)
  }
  const big = await reportPanel({}, (s) => s.replace('<main>', '<main>' + '大'.repeat(200000)))
  assert.equal(big.clicks.length, 0)
  assert.ok(big.find('复制 HTML 源码'))
})
