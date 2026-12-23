import fs from 'node:fs'
import path from 'node:path'
import https from 'node:https'
import { lookup } from 'node:dns/promises'
import { isIPv4 } from 'node:net'
import { load, privateName } from './src/loader.mjs'
import { LIMIT, assertSafe } from './src/archive.mjs'

const archive = /\.(zip|tgz|tar\.gz|skill)$/i
export function publicIP(ip) {
  if (!isIPv4(ip)) return false
  const [a, b, c] = ip.split('.').map(Number)
  return !(
    [0, 10, 127].includes(a) ||
    a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && (b === 168 || b === 0 || (b === 88 && c === 99))) ||
    (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
    (a === 203 && b === 0 && c === 113)
  )
}
export function endpoint(input) {
  assertSafe(
    /^https:\/\/[a-z0-9.-]+\//i.test(input) &&
      !/[?#\\\s]|%(?:2e|2f|5c|25)|\/\.{1,2}(?:\/|$)/i.test(input),
  )
  const url = new URL(input)
  assertSafe(!privateName(decodeURIComponent(url.pathname)))
  if (url.hostname === 'github.com') {
    const m = url.pathname.match(
      /^\/([\w-]+)\/([\w.-]+?)(?:\.git)?(?:\/(tree|blob)\/([\w.-]+)(\/.*)?)?\/?$/,
    )
    assertSafe(m)
    const [, owner, repo, type, ref, rest] = m
    if (type === 'blob')
      return endpoint(
        'https://raw.githubusercontent.com/' +
          owner +
          '/' +
          repo +
          '/' +
          ref +
          (rest || ''),
      )
    assertSafe(!rest || rest === '/')
    return new URL(
      'https://codeload.github.com/' +
        owner +
        '/' +
        repo +
        '/zip/' +
        (ref || 'HEAD'),
    )
  }
  assertSafe(archive.test(url.pathname) || /\/SKILL\.md$/i.test(url.pathname))
  return url
}
export async function download(input) {
  const url = endpoint(input)
  const signal = AbortSignal.timeout(20000)
  const { address } = await Promise.race([
    lookup(url.hostname, { family: 4 }),
    new Promise((_, reject) =>
      signal.addEventListener('abort', () => reject(signal.reason), { once: true }),
    ),
  ])
  assertSafe(publicIP(address))
  // Connect to the validated address only. Keep hostname for TLS and Host.
  const bytes = await new Promise((resolve, reject) => {
    const req = https.get(
      url,
      {
        agent: false,
        family: 4,
        rejectUnauthorized: true,
        lookup: (_, opts, cb) => cb(null, address, 4),
        signal,
      },
      (res) => {
        if (res.statusCode !== 200) {
          res.destroy()
          return reject(Error())
        }
        let size = 0
        const chunks = []
        res
          .on('error', reject)
          .on('data', (chunk) => {
            if ((size += chunk.length) > LIMIT) return res.destroy(Error())
            chunks.push(chunk)
          })
          .on('end', () => resolve(Buffer.concat(chunks)))
      },
    )
    req.on('error', reject)
  })
  const document = /\/SKILL\.md$/i.test(url.pathname)
  if (document)
    assertSafe(
      bytes.toString('utf8').trim() &&
        !/^\s*(?:<!doctype|<html)/i.test(bytes.toString('utf8')) &&
        !bytes.includes(0),
    )
  return load('download', false, {
    remote: { bytes, document, tgz: /\.(tgz|tar\.gz)$/i.test(url.pathname) },
  })
}
export function checked(p, paths = path) {
  assertSafe(
    paths.isAbsolute(p) &&
      (paths.sep === '\\' ? /^[a-z]:[\\/][^:]*$/i.test(p) : !p.startsWith('//') && !p.includes('\\')) &&
      !p.split(/[\\/]/).includes('..') &&
      !privateName(p),
  )
  p = paths.normalize(p)
  let base = paths.parse(p).root
  let st
  for (const part of p.slice(base.length).split(paths.sep).filter(Boolean)) {
    base = paths.join(base, part)
    st = fs.lstatSync(base)
    assertSafe(!st.isSymbolicLink())
  }
  assertSafe(st)
  return st
}
export function local(input, home, paths = path) {
  const p = input.startsWith('~/') ? paths.join(home, input.slice(2)) : input
  assertSafe(!input.split(/[\\/]/).includes('..'))
  const st = checked(p, paths)
  if (st.isDirectory()) {
    // Compare filesystem identities before load can enumerate a home alias.
    const target = fs.statSync(p, { bigint: true })
    const user = fs.statSync(home, { bigint: true })
    if (target.ino && user.ino) {
      assertSafe(target.dev !== user.dev || target.ino !== user.ino)
    } else {
      const canonical = (name) => paths.resolve(fs.realpathSync.native(name)).normalize('NFC').toLowerCase()
      assertSafe(canonical(p) !== canonical(home))
    }
  }
  assertSafe(st.isDirectory() || (st.isFile() && archive.test(p)))
  return load(p)
}
export function discover(home) {
  let skipped = 0,
    visited = 0
  const items = []
  function dirs(p, limit = Infinity) {
    const result = []
    try {
      if (!checked(p).isDirectory()) return result
      const d = fs.opendirSync(p)
      try {
        for (let e; (e = d.readSync()); ) {
          if (++visited > 5000) {
            skipped++
            break
          }
          if (e.isSymbolicLink() || privateName(e.name)) {
            skipped++
            continue
          }
          if (e.isDirectory()) {
            if (result.length >= limit) {
              skipped++
              break
            }
            result.push(e.name)
          }
        }
      } finally {
        d.closeSync()
      }
    } catch (err) {
      if (err.code !== 'ENOENT') skipped++
    }
    return result.sort()
  }
  function collect(p, location) {
    if (items.length >= 100 || visited >= 5000) {
      skipped++
      return
    }
    for (const name of dirs(p, 100 - items.length)) {
      items.push({ name, location, p: path.join(p, name) })
    }
  }
  const bots = path.join(home, '.orca/bots')
  dirs(bots).forEach((bot, i) =>
    collect(
      path.join(bots, bot, 'skills'),
      '~/.orca/bots/#' + (i + 1) + '/skills',
    ),
  )
  for (const agent of ['agents', 'claude', 'gemini'])
    collect(path.join(home, '.' + agent, 'skills'), '~/.' + agent + '/skills')
  return { items, skipped }
}

// Record the full directory chain, including the filesystem root. Renaming
// changes ctime, so compare stable identity separately during staging.
function chain(p) {
  let base = path.parse(p).root
  const ids = []
  for (const part of ['', ...p.slice(base.length).split(path.sep)]) {
    base = path.join(base, part)
    const st = fs.lstatSync(base, { bigint: true })
    assertSafe(st.isDirectory() && !st.isSymbolicLink() && st.ino !== 0n)
    ids.push([st.dev, st.ino, st.birthtimeNs].join(':'))
  }
  return ids
}
export function installation(home, p) {
  assertSafe(path.isAbsolute(home) && path.resolve(home) === home)
  assertSafe(p.startsWith(home + path.sep) && path.normalize(p) === p && (path.sep === '/' ? !p.includes('\\') : !p.slice(2).includes(':')))
  const parts = p.slice(home.length + 1).split(path.sep)
  assertSafe(parts.every((x) => x && x !== '.' && !x.includes('..')))
  assertSafe(
    (parts.length === 3 &&
      ['.agents', '.claude', '.gemini'].includes(parts[0]) &&
      parts[1] === 'skills') ||
    (parts.length === 5 && parts[0] === '.orca' &&
      parts[1] === 'bots' && parts[3] === 'skills'),
  )
  const ids = chain(p)
  return { p, ids, marker: markerIdentity(p) }
}
function markerIdentity(p) {
  const marker = fs.lstatSync(path.join(p, 'SKILL.md'), { bigint: true })
  assertSafe(marker.isFile() && marker.nlink === 1n)
  return [marker.dev, marker.ino, marker.ctimeNs].join(':')
}
export function uninstall(home, snapshot) {
  const { p, ids, marker } = snapshot
  const verify = () => {
    const current = installation(home, p)
    assertSafe(current.marker === marker && current.ids.join('/') === ids.join('/'))
  }
  verify()
  // Move into a fresh private directory outside discovery roots. Never
  // recursively remove the original pathname or restore over a replacement.
  const stage = fs.mkdtempSync(path.join(home, '.skill-uninstall-'))
  const moved = path.join(stage, 'pending')
  const parents = chain(stage)
  assertSafe(parents.slice(0, -1).every((id, i) => ids[i] === id))
  try {
    verify()
    fs.renameSync(p, moved)
    assertSafe(chain(moved).join('/') === [...parents, ids.at(-1)].join('/'))
    assertSafe(markerIdentity(moved) === marker)
    fs.rmSync(moved, { recursive: true, force: false })
  } finally {
    // Leave a mismatched or partially removed directory intact for inspection.
    if (chain(stage).join('/') === parents.join('/') && !fs.readdirSync(stage).length)
      fs.rmdirSync(stage)
  }
}
