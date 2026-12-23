import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import { tmpdir } from 'node:os'
import { join, delimiter } from 'node:path'
import { spawnSync } from 'node:child_process'

// Preload only in the test CLI. Route git to Node without a shell, shebang
// or .cmd shim, preserving the loader's argv, cwd and isolated environment.
function fakeGit(d, program) {
  fs.writeFileSync(join(d, 'git.cjs'), program)
  const preload = join(d, 'preload.cjs')
  fs.writeFileSync(preload, `
const cp = require('node:child_process')
const exec = cp.execFileSync
cp.execFileSync = (command, args, options) => {
  if (command !== 'git') throw Error('Unexpected executable')
  return exec(process.execPath, [require.resolve('./git.cjs'), ...args], options)
}
require('node:module').syncBuiltinESMExports()
`)
  return ['--require', preload]
}

// A trusted stand-in for git records its command boundary. No repository code runs.
test('Git object-only traversal, clean environment and finally cleanup', (t) => {
  const d = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), 'git-test-')))
  t.after(() => fs.rmSync(d, { force: true, recursive: true }))
  const preload = fakeGit(d,
    [
      'const fs=require("node:fs"),a=process.argv.slice(2)',
      'fs.appendFileSync(__dirname+"/calls",JSON.stringify({args:a,home:process.env.HOME,secret:process.env.DEMO_TOKEN,protocol:process.env.GIT_ALLOW_PROTOCOL})+"\\n")',
      'if(a.includes("clone"))fs.mkdirSync("repo")',
      'else if(a.includes("ls-tree"))process.stdout.write("100644 blob abcd  4\\ta.md\\x00120000 blob bcde  4\\tlink\\x00160000 commit cdef -\\tsub\\x00")',
      'else if(a.includes("cat-file"))process.stdout.write("safe")',
      'else process.exit(1)',
    ].join('\n'),
  )
  const r = spawnSync(
    process.execPath,
    [
      ...preload,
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
        PATH: d + delimiter + process.env.PATH,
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
  assert.ok(calls[1].args.includes('ls-tree'))
  assert.ok(calls[2].args.includes('cat-file'))
  t.diagnostic('fake Git calls: ' + calls.length)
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
  const preload = fakeGit(d,
    `const files=${JSON.stringify(files)},a=process.argv
require('node:fs').appendFileSync(__dirname+'/calls',JSON.stringify(a.slice(2))+'\\n')
if(a.includes('clone'))require('node:fs').mkdirSync('repo')
else if(a.includes('ls-tree'))Object.entries(files).forEach(([file,s],i)=>process.stdout.write('100644 blob '+i+'  '+s.length+'\\t'+file+'\\0'))
else if(a.includes('cat-file'))process.stdout.write(Object.values(files)[+a.at(-1)])
else process.exit(1)`,
  )
  const run = (p) =>
    spawnSync(
      process.execPath,
      [
        ...preload,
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
        env: { TMPDIR: tmpdir(), PATH: d + delimiter + process.env.PATH },
      },
    )
  assert.equal(run('../a').status, 2)
  assert.ok(!fs.existsSync(join(d, 'calls')))
  const r = run('a')
  const calls = fs.readFileSync(join(d, 'calls'), 'utf8').trim().split('\n').map(line => JSON.parse(line))
  t.diagnostic('fake Git calls with subpath: ' + calls.length)
  assert.ok(calls[0].includes('clone'))
  assert.ok(calls[1].includes('ls-tree'))
  assert.ok(calls.slice(2).some(args => args.includes('cat-file')))
  assert.equal(r.status, 10)
  assert.deepEqual(
    JSON.parse(r.stdout).skills.map((x) => x.verdict),
    ['WARN', 'PASS'],
  )
})
