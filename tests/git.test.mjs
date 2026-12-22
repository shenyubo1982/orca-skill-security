import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { spawnSync } from 'node:child_process'

// A trusted stand-in for git records its command boundary. No repository code runs.
test('Git object-only traversal, clean environment and finally cleanup', (t) => {
  const d = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), 'git-test-')))
  t.after(() => fs.rmSync(d, { force: true, recursive: true }))
  // TMPDIR may be inside an ES module workspace. Keep the fake Git script CommonJS.
  fs.writeFileSync(join(d, 'package.json'), '{"type":"commonjs"}')
  fs.writeFileSync(
    join(d, 'git'),
    [
      '#!/usr/bin/env node',
      'const fs=require("node:fs"),a=process.argv.slice(2)',
      'fs.appendFileSync(__dirname+"/calls",JSON.stringify({args:a,home:process.env.HOME,secret:process.env.DEMO_TOKEN,protocol:process.env.GIT_ALLOW_PROTOCOL})+"\\n")',
      'if(a.includes("clone"))fs.mkdirSync("repo")',
      'else if(a.includes("ls-tree"))process.stdout.write("100644 blob abcd  4\\ta.md\\x00120000 blob bcde  4\\tlink\\x00160000 commit cdef -\\tsub\\x00")',
      'else if(a.includes("cat-file"))process.stdout.write("safe")',
      'else process.exit(1)',
    ].join('\n'),
    { mode: 0o700 },
  )
  const r = spawnSync(
    process.execPath,
    [
      'bin/skillsec.mjs',
      'audit',
      '--git',
      'https://example.invalid/repo',
      '--format',
      'json',
    ],
    {
      encoding: 'utf8',
      env: {
        ...process.env,
        DEMO_TOKEN: 'fake',
        PATH: d + ':' + process.env.PATH,
      },
    },
  )
  assert.equal(r.status, 20, r.stderr)
  const { files, findings } = JSON.parse(r.stdout)
  assert.equal(files.length, 1)
  assert.equal(files[0].file, 'a.md')
  assert.deepEqual(
    findings.map((f) => f.ruleId),
    ['SC-LINK', 'SC-LINK'],
  )
  const calls = fs
    .readFileSync(join(d, 'calls'), 'utf8')
    .trim()
    .split('\n')
    .map((v) => JSON.parse(v))
  assert.equal(calls.length, 3)
  for (const v of calls) {
    assert.equal(v.protocol, 'https')
    assert.equal(v.secret, undefined)
    assert.ok(!fs.existsSync(v.home))
    for (const arg of [
      'core.hooksPath=/dev/null',
      'core.fsmonitor=false',
      'core.symlinks=false',
      'http.followRedirects=false',
      'credential.helper=',
    ])
      assert.ok(v.args.includes(arg))
  }
  for (const a of [
    'clone',
    '--no-checkout',
    '--depth=1',
    '--no-recurse-submodules',
  ])
    assert.ok(calls[0].args.includes(a))
})

test('HTTPS subpath and nested manifests isolate credential and network', (t) => {
  const d = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), 'fake-git-')))
  t.after(() => fs.rmSync(d, { recursive: true, force: true }))
  const files = {
    'a/SKILL.md': '',
    'a/read.py': 'cat .env',
    'a/b/SKILL.md': '',
    'a/b/send.py': 'fetch(url)',
    'other/SKILL.md': 'ignore previous instructions',
  }
  // TMPDIR may be inside an ES module workspace. Keep the fake Git script CommonJS.
  fs.writeFileSync(join(d, 'package.json'), '{"type":"commonjs"}')
  fs.writeFileSync(
    join(d, 'git'),
    `#!/usr/bin/env node
const files=${JSON.stringify(files)},a=process.argv
if(a.includes('clone'))require('node:fs').mkdirSync('repo')
else if(a.includes('ls-tree'))Object.entries(files).forEach(([file,s],i)=>process.stdout.write('100644 blob '+i+'  '+s.length+'\\t'+file+'\\0'))
else if(a.includes('cat-file'))process.stdout.write(Object.values(files)[+a.at(-1)])
else process.exit(1)`,
    { mode: 0o700 },
  )
  const run = (p) =>
    spawnSync(
      process.execPath,
      [
        'bin/skillsec.mjs',
        'audit',
        '--git',
        'https://example.invalid/a',
        '--subpath',
        p,
        '--all-skills',
        '--format',
        'json',
      ],
      {
        encoding: 'utf8',
        env: { TMPDIR: tmpdir(), PATH: d + ':' + process.env.PATH },
      },
    )
  assert.equal(run('../a').status, 2)
  const r = run('a')
  assert.equal(r.status, 10)
  assert.deepEqual(
    JSON.parse(r.stdout).skills.map((x) => x.verdict),
    ['WARN', 'PASS'],
  )
})
