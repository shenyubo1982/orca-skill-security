import fs from 'node:fs'
import path from 'node:path'
import { tmpdir } from 'node:os'
import { createHash } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import {
  unpack,
  LIMIT,
  MAX_ENTRIES,
  vendored,
  validName,
  assertSafe,
} from './archive.mjs'

function isolated(fn) {
  const temp = fs.mkdtempSync(path.join(tmpdir(), 'skillsec-'))
  try {
    return fn(temp)
  } finally {
    fs.rmSync(temp, { recursive: true, force: true })
  }
}
function gitFiles(url, add, problem, revision, consume) {
  const u = new URL(url)
  if (
    !/^https:\/\/[^/@?#\\\s]+\/[^?#\\\s]+$/i.test(url) ||
    u.username ||
    u.password ||
    u.protocol !== 'https:'
  )
    throw Error('Invalid URL')
  return isolated((temp) => {
    const options = {
      cwd: temp,
      env: {
        PATH: process.env.PATH,
        HOME: temp,
        XDG_CONFIG_HOME: temp,
        GIT_CONFIG_NOSYSTEM: '1',
        GIT_CONFIG_GLOBAL: '/dev/null',
        GIT_TERMINAL_PROMPT: '0',
        GIT_ALLOW_PROTOCOL: 'https',
        GIT_NO_REPLACE_OBJECTS: '1',
      },
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 60000,
      maxBuffer: 2 ** 22,
    }
    const git = (...args) =>
      execFileSync(
        'git',
        [
          'core.hooksPath=/dev/null',
          'core.fsmonitor=false',
          'core.symlinks=false',
          'submodule.recurse=false',
          'credential.helper=',
          'http.followRedirects=false',
          'protocol.allow=never',
          'protocol.https.allow=always',
        ]
          .flatMap((v) => ['-c', v])
          .concat(args),
        options,
      )
    git(
      'clone',
      '--depth=1',
      '--no-checkout',
      '--no-recurse-submodules',
      '--no-tags',
      '--template=',
      '--',
      u.href,
      'repo',
    )
    options.cwd = path.join(temp, 'repo')
    const list = git('ls-tree', '-rlz', 'HEAD')
      .toString()
      .split('\0')
      .filter(Boolean)
    assertSafe(list.length <= MAX_ENTRIES)
    for (const row of list) {
      const [, mode, id, size, name] = row.match(
        /^(\d+) \w+ ([0-9a-f]+) +(\d+|-)\t(.+)$/s,
      )
      validName(name)
      assertSafe(name.split('/').length <= 80)
      if (!['100644', '100755'].includes(mode)) {
        problem('SC-LINK', name)
        continue
      }
      add(name, Number(size), parseInt(mode, 8) & 0o7777, () => {
        options.maxBuffer = Number(size) + 1024
        return git('cat-file', 'blob', id)
      })
    }
    consume()
    if (revision && fs.existsSync(path.join(options.cwd, '.git'))) {
      const id = git('rev-parse', 'HEAD').toString().trim()
      assertSafe(/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(id))
      return id
    }
  })
}
function typeOf(name, data) {
  const magic = data.toString('hex', 0, 4)
  if (/\.node$/i.test(name)) return 'Node native'
  if (magic === '7f454c46') return 'ELF'
  if (magic.startsWith('4d5a')) return 'PE'
  if (
    /^(?:feedface|feedfacf|cefaedfe|cffaedfe|cafebabe|bebafeca|cafebabf|bfbafeca)$/.test(
      magic,
    )
  )
    return 'Mach-O'
  const ext = path.extname(name).toLowerCase().slice(1)
  const signatures = {
    ttf: ['00010000', '74727565'],
    otf: ['4f54544f'],
    woff: ['774f4646'],
    woff2: ['774f4632'],
    png: ['89504e470d0a1a0a'],
    jpg: ['ffd8ff'],
    jpeg: ['ffd8ff'],
    gif: ['474946383761', '474946383961'],
    pdf: ['255044462d'],
    webp: ['52494646'],
  }
  const resource = Object.hasOwn(signatures, ext)
  const metadata = path.basename(name) === '.DS_Store'
  if (resource || metadata) {
    if (data.toString('utf8', 0, 64).trimStart().startsWith('#!'))
      return 'masquerade'
    if (metadata && data.toString('hex', 0, 8) === '0000000142756431')
      return 'metadata'
    if (
      resource &&
      signatures[ext].some((x) => data.toString('hex', 0, 8).startsWith(x)) &&
      (ext !== 'webp' || data.toString('hex', 8, 12) === '57454250')
    )
      return 'resource'
    if (resource) return 'binary'
  }
  return data.includes(0) || data.toString('utf8').includes('\ufffd')
    ? 'binary'
    : /\.(mdx?|rst|txt)$/i.test(name)
      ? 'document'
      : 'text'
}

function readRegular(p, st) {
  const fd = fs.openSync(
    p,
    process.platform === 'win32' ? fs.constants.O_RDONLY :
      fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK,
  )
  try {
    const now = fs.fstatSync(fd)
    assertSafe(
      now.isFile() && now.nlink === 1 &&
        now.ino === st.ino &&
        now.dev === st.dev &&
        now.size === st.size,
    )
    const data = Buffer.alloc(st.size)
    for (let pos = 0; pos < data.length; ) {
      const n = fs.readSync(fd, data, pos, data.length - pos, pos)
      assertSafe(n)
      pos += n
    }
    return data
  } finally {
    fs.closeSync(fd)
  }
}
const priority = (name) =>
  /(^|\/)SKILL\.md$/i.test(name)
    ? 0
    : /(^|\/)(scripts|src|bin|references)\//i.test(name)
      ? 1
      : 2
const compare = (a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0)

export function load(
  target,
  git = false,
  {
    remote,
    subpath,
    followRootSymlink = false,
    revision = false,
    allSkills = false,
  } = {},
) {
  if (subpath !== undefined) {
    validName(subpath)
    assertSafe(subpath.split('/').length <= 80)
  }
  const prefix = subpath ? subpath + '/' : ''
  const files = [],
    issues = [],
    queue = [],
    excluded = []
  let nodes = 0,
    total = 0,
    outsideCount = 0,
    commit,
    found = !prefix
  function problem(ruleId, file) {
    if (
      git &&
      prefix &&
      !file.startsWith(prefix) &&
      !prefix.startsWith(file + '/') &&
      ruleId === 'SC-LINK'
    )
      return
    issues.push({
      ruleId,
      file: file.startsWith(prefix) ? file.slice(prefix.length) : file,
    })
  }
  function add(name, size, mode, read) {
    if (!name.startsWith(prefix)) return
    found = true
    const file = name.slice(prefix.length)
    if (privateName(name)) return problem('SC-PRIVATE', name)
    if (vendored(name)) {
      excluded.push(file)
      return
    }
    queue.push({ file, size, mode, read })
  }
  function skipPrivate(name) {
    if (!privateName(name)) return false
    problem('SC-PRIVATE', name)
    return true
  }
  function local() {
    let root = path.resolve(target)
    function check(p, follow) {
      let base = path.parse(p).root
      for (const part of p.slice(base.length).split(path.sep).filter(Boolean)) {
        base = path.join(base, part)
        if (!fs.lstatSync(base).isSymbolicLink()) continue
        if (follow && base === root) {
          root = path.resolve(path.dirname(base), fs.readlinkSync(base))
          return check(root, false)
        }
        problem('SC-LINK', path.basename(base))
        return false
      }
      return true
    }
    if (!check(root, followRootSymlink)) return
    const real = fs.realpathSync(root)
    function walk(p, depth) {
      const name = path.relative(root, p).split(path.sep).join('/') || path.basename(p)
      assertSafe(++nodes <= MAX_ENTRIES && depth <= 80)
      if (depth && path.basename(p).toLowerCase() === '.git') return
      if (privateName(name)) return problem('SC-PRIVATE', name)
      const st = fs.lstatSync(p)
      if (st.isFile() && st.nlink !== 1) return problem('SC-LINK', name)
      if (st.isSymbolicLink()) return problem('SC-LINK', name)
      const rp = fs.realpathSync(p)
      assertSafe(rp === real || rp.startsWith(real + path.sep))
      if (st.isDirectory()) {
        if (depth && name === subpath) found = true
        const d = fs.opendirSync(p)
        try {
          for (let item; (item = d.readSync()); ) {
            const next = path.join(p, item.name)
            const rel = path.relative(root, next).split(path.sep).join('/')
            if (
              prefix &&
              !rel.startsWith(prefix) &&
              !prefix.startsWith(rel + '/')
            ) {
              assertSafe(++nodes <= MAX_ENTRIES)
              continue
            }
            walk(next, depth + 1)
          }
        } finally {
          d.closeSync()
        }
      } else if (!st.isFile()) problem('SC-UNSAFE', name)
      else if (!depth && /\.(zip|skill|tar\.gz|tgz)$/i.test(name)) {
        assertSafe(st.size <= LIMIT + 1048576)
        try {
          for (const [f, b, mode] of unpack(
            readRegular(p, st),
            /\.(tar\.gz|tgz)$/i.test(name), skipPrivate,
          ))
            add(f, b.length, mode, () => b)
        } catch {
          problem('SC-ARCHIVE', name)
        }
      } else
        add(name, st.size, st.mode & 0o7777, () => {
          assertSafe(fs.realpathSync(p) === rp)
          return readRegular(p, st)
        })
    }
    walk(root, 0)
  }
  function consume() {
    queue.sort((a, b) => priority(a.file) - priority(b.file) || compare(a, b))
    const counts = new Map()
    const owner = ownership(queue)
    for (const { file, size, mode, read } of queue) {
      const scope = allSkills ? owner(file) : ''
      if (scope === null) {
        outsideCount++
        continue
      }
      const count = (counts.get(scope) || 0) + 1
      counts.set(scope, count)
      if (count > 500 || total + size > LIMIT) {
        if (count === 501 || (count <= 500 && total + size > LIMIT))
          issues.push({ ruleId: 'SC-UNSAFE', file })
        continue
      }
      total += size
      const data = read()
      assertSafe(data.length === size)
      if (/\.(zip|skill|tar\.gz|tgz)$/i.test(file))
        issues.push({ ruleId: 'SC-ARCHIVE', file })
      const type = typeOf(file, data)
      files.push({
        file,
        type,
        size,
        sha256: createHash('sha256').update(data).digest('hex'),
        mode,
        executable: mode === null ? null : (mode & 0o111) !== 0,
        content: ['text', 'document'].includes(type)
          ? data.toString('utf8')
          : '',
      })
    }
  }
  try {
    if (git) commit = gitFiles(target, add, problem, revision, consume)
    else {
      if (!remote) local()
      else if (remote.document) add('SKILL.md', remote.bytes.length, null, () => remote.bytes)
      else for (const [name, bytes, mode] of unpack(remote.bytes, remote.tgz, skipPrivate))
        add(name, bytes.length, mode, () => bytes)
      consume()
    }
  } catch (e) {
    if (!git && e.code === 'ENOENT' && !nodes) throw Error('Missing input')
    if (git && e.message !== 'Unsafe or unsupported input')
      throw Error('Git unavailable')
    problem('SC-UNSAFE', 'input')
  }
  if (!found && !issues.length) throw Error('Missing subpath')
  files.sort(compare)
  return { files, issues, excluded, commit, outsideCount }
}

// The nearest ancestor with a manifest owns the entry, even during a whole-tree audit.
export function ownership(entries) {
  const roots = new Set(
    entries
      .filter((x) => /(^|\/)SKILL\.md$/i.test(x.file))
      .map((x) => path.posix.dirname(x.file)),
  )
  return (file) => {
    for (let p = path.posix.dirname(file); ; ) {
      if (roots.has(p)) return p
      const parent = path.posix.dirname(p)
      if (parent === p) return null
      p = parent
    }
  }
}

export function privateName(name) {
  return /(?:^|[\\/])(?:\.env[^/]*|\.git|\.ssh|\.gnupg|\.aws|\.npmrc|\.netrc|\.git-credentials|id_(?:rsa|dsa|ecdsa|ed25519|ed448).*|[^/]*(?:cookie|private[-_]?key|credentials|\.(?:pem|key|p12|pfx|ppk|jks|keystore)\b)[^/]*)(?:[\\/]|$)/i.test(name.normalize('NFKC'))
}
