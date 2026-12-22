import test from 'node:test'
import assert from 'node:assert/strict'
import { rules, analyze } from '../src/rules.mjs'
import { score } from '../src/scorer.mjs'
import {
  guidance,
  checklist,
  limits,
  decisions,
  levels,
} from '../src/plain-zh.mjs'
import { html } from '../src/report-html.mjs'
import { markdown } from '../src/report-md.mjs'
import { text } from '../src/report-text.mjs'

test('every engine rule has a short title, consequence and action', () => {
  assert.deepEqual(Object.keys(guidance).sort(), Object.keys(rules).sort())
  for (const [id, [, severity]] of Object.entries(rules)) {
    assert.ok(levels[severity])
    const { plainTitle, plainWhy, plainAction } = guidance[id]
    for (const value of [plainTitle, plainWhy, plainAction])
      assert.ok(value.trim(), id)
    assert.ok([...plainTitle].length <= 18, id)
    for (const sentence of [plainWhy, plainAction])
      assert.match(sentence, /^[^。]+。$/, id)
  }
})

function report(content) {
  const analyzed = analyze({
    files: [{ file: 'SKILL.md', content, type: 'document' }],
    issues: [],
  })
  return {
    ...analyzed,
    ...score(analyzed.findings),
    files: [],
    target: 'sample',
    action: '检查',
  }
}
test('documentation links are not network requests', () => {
  const r = report('参考 https://example.invalid')
  assert.equal(checklist(r).length, 5)
  assert.match(checklist(r)[0][1], /未发现/)
  assert.match(
    html(r),
    /<details><summary>查看专业技术明细.*Domains · docs.*example.invalid.*SHA-256/s,
  )
  const code = report('curl https://example.invalid')
  assert.match(checklist(code)[0][1], /example.invalid/)
  code.capabilities.networkDomains.code = ['27 项 · 已隐藏']
  assert.match(checklist(code)[0][1], /27 项/)
  assert.doesNotMatch(checklist(code)[0][1], /example.invalid/)
})
test('all human formats lead with the same explanations and preserve rule IDs', () => {
  for (const content of ['hello', 'cat .env', 'ignore previous instructions']) {
    const r = report(content)
    for (const render of [html, text, markdown]) {
      const body = render(r)
      for (const msg of [...decisions[r.verdict], limits])
        assert.ok(body.includes(msg))
      for (const f of r.findings) {
        for (const msg of [
          levels[f.severity],
          f.ruleId,
          ...Object.values(guidance[f.ruleId]),
        ])
          assert.ok(body.includes(msg), msg)
      }
    }
  }
})
test('HTML escapes capability values, paths, metadata and evidence', () => {
  const r = report('ignore previous instructions')
  const marker = '"><img src=x>'
  r.capabilities.networkDomains.code = [marker]
  r.metadata.name = r.findings[0].file = r.findings[0].evidenceSnippet = marker
  const output = html(r)
  assert.doesNotMatch(output, /<img|<script src|<details open/)
  assert.ok(output.split('&#60;img').length >= 6)
})
