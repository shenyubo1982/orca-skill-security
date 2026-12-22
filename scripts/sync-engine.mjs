import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import { fileURLToPath } from 'node:url'
const repo = process.argv[2]
if (!repo) throw Error('请传入 SkillSecurity 仓库路径')
const rev = '1c28afc42a42dbcc982cc1eb9a562a8f9d6a1cf0'
const git = (...args) => execFileSync('git', ['-C', repo, ...args])
process.chdir(fileURLToPath(new URL('../', import.meta.url)))
for (const file of git('ls-tree', '-r', '--name-only', rev, 'src')
  .toString()
  .trim()
  .split('\n')) {
  if (/^src\/[\w-]+\.mjs$/.test(file))
    fs.writeFileSync(file, git('show', rev + ':' + file))
}
execFileSync('git', ['apply', 'scripts/engine.patch'])
