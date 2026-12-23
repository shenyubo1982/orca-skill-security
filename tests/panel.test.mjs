import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import vm from 'node:vm'
import { service } from '../main.mjs'
import { fileURLToPath } from 'node:url'

const script = fs.readFileSync(new URL('../panel.html', import.meta.url), 'utf8')
  .split('<script>')[1].split('</script>')[0]

function panel(request, clipboard) {
  const ids = new Map()
  function element(tag) {
    return {
      tag, dataset: {}, children: [], disabled: false,
      select() { this.selected = true },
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
  vm.runInNewContext(script, { document, navigator: { clipboard }, orca: { plugin: { request } } })
  ids.get('batch').onclick()
  return {
    status: ids.get('status'),
    saveSettings: document.getElementById('saveSettings'),
    saveDir: document.getElementById('saveDir'),
    resetDir: ids.get('resetDir'),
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

async function reportPanel(result, clipboard, platform = 'darwin') {
  const rpc = service(undefined, platform)
  const view = await rpc({ op: 'scan', strict: true, redact: false,
    target: fileURLToPath(new URL('./fixtures/hidden-note', import.meta.url)) })
  const calls = []
  const ui = panel(async (_, q) => {
    if (q.op === 'batch') return { rows: [{ id: view.id, name: 'demo' }] }
    if (q.op === 'detail') return view
    calls.push({ ...q })
    if (q.op === 'saveReportToDownloads') return result
    return rpc({ ...q })
  }, clipboard)
  await ui.scan()
  await ui.find('demo').parent.parent.onclick()
  assert.equal(ui.saveSettings.hidden, platform === 'win32')
  if (platform === 'win32') {
    assert.equal(ui.find('下载脱敏 HTML 报告'), undefined)
    assert.deepEqual(calls, [])
    return ui
  }
  const input = ui.saveDir
  input.value = '~/Reports'
  await ui.find('下载脱敏 HTML 报告').onclick()
  assert.deepEqual(calls.pop(), { op: 'saveReportToDownloads', reportId: view.id, saveDir: '~/Reports' })
  ui.resetDir.onclick()
  assert.equal(input.value, '')
  await ui.find('下载脱敏 HTML 报告').onclick()
  assert.deepEqual(calls, [{ op: 'saveReportToDownloads', reportId: view.id, saveDir: '' }])
  return ui
}

test('download goes directly to worker and reports verified size', async () => {
  assert.doesNotMatch(script, /showSaveFilePicker|\.download\b|data:text\/html|createObjectURL/)
  const ui = await reportPanel({ path: '~/Downloads/demo.html', bytes: 123, message: '已脱敏' })
  assert.equal(ui.status.textContent, '已脱敏 · ~/Downloads/demo.html · 0.12 KB，可双击打开。')
  const empty = await reportPanel({ path: '~/Downloads/demo.html', bytes: 0 })
  assert.match(empty.status.textContent, /保存未确认/)
})

test('failed download still allows copying only the redacted HTML', async () => {
  const error = '保存失败，请检查 ~/Downloads 是否残留半成品。'
  let content
  const ui = await reportPanel({ error }, { writeText(value) { content = value } })
  assert.equal(ui.status.textContent, error)
  await ui.find('复制脱敏 HTML 源码').onclick()
  assert.match(content, /^<!doctype html>.*PI-HIDDEN.*已强制脱敏.*<\/script><\/html>$/s)
  assert.doesNotMatch(content, /hidden-note|SKILL\.md|<script src|<link href/)
  const manual = await reportPanel({ error })
  await manual.find('复制脱敏 HTML 源码').onclick()
  assert.match(manual.status.textContent, /已选中源码/)
})

test('Windows report offers manual redacted export without a direct save', async () => {
  let content
  const ui = await reportPanel(null, { writeText(value) { content = value } }, 'win32')
  await ui.find('复制脱敏 HTML 源码').onclick()
  assert.match(content, /已强制脱敏/)
  assert.doesNotMatch(content, /hidden-note|SKILL\.md/)
})
