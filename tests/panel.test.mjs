import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import vm from 'node:vm'

const script = fs.readFileSync(new URL('../panel.html', import.meta.url), 'utf8')
  .split('<script>')[1].split('</script>')[0]

function panel(request) {
  const ids = new Map()
  function element(tag) {
    return {
      tag, dataset: {}, children: [], disabled: false,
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
  vm.runInNewContext(script, { document, orca: { plugin: { request } } })
  ids.get('batch').onclick()
  return {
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
