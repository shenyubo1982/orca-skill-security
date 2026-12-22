import { inflateRawSync, gunzipSync } from 'node:zlib'
export const MAX_ENTRIES = 10000
export const vendored = (name) =>
  /(?:^|\/)(?:\.venv|venv|node_modules|__pycache__)(?:\/|$)/i.test(name)
export const LIMIT = 25 * 1024 * 1024
export function assertSafe(ok) {
  if (!ok) throw new Error('Unsafe or unsupported input')
}
export function validName(name) {
  assertSafe(
    name.length > 0 &&
      name.length <= 4096 &&
      !/[:\\\x00-\x1f\ufffd]/.test(name) &&
      !name
        .split('/')
        .some((p) => !p || p === '.' || p === '..' || /[. ]$/.test(p)),
  )
}
const table = Array.from({ length: 256 }, (_, v) => {
  for (let i = 0; i < 8; i++) v = (v >>> 1) ^ (v & 1 ? 0xedb88320 : 0)
  return v
})
function crc(data) {
  let v = -1
  for (const b of data) v = table[(v ^ b) & 255] ^ (v >>> 8)
  return ~v >>> 0
}
function zip(b, add) {
  const u = (i) => b.readUInt16LE(i),
    l = (i) => b.readUInt32LE(i)
  const end = b.lastIndexOf(Buffer.from('504b0506', 'hex'))
  assertSafe(
    end >= 0 &&
      end + 22 + u(end + 20) === b.length &&
      !l(end + 4) &&
      u(end + 8) === u(end + 10),
  )
  const start = l(end + 16)
  let p = start
  assertSafe(start + l(end + 12) === end)
  const ranges = []
  for (let i = 0; i < u(end + 10); i++) {
    assertSafe(l(p) === 0x02014b50 && !u(p + 34))
    const flags = u(p + 8),
      method = u(p + 10),
      sum = l(p + 16),
      packed = l(p + 20),
      size = l(p + 24),
      n = u(p + 28),
      unix = u(p + 40),
      kind = unix & 0xf000,
      // Unix and macOS creators store st_mode in the high word.
      mode = [3, 19].includes(b[p + 5]) && unix ? unix & 0o7777 : null,
      q = l(p + 42)
    const name = b.toString('utf8', p + 46, p + 46 + n),
      dir = name.endsWith('/')
    assertSafe(
      !(flags & ~0x80e) &&
        [0, 8].includes(method) &&
        (!kind || kind === (dir ? 0x4000 : 0x8000)) &&
        !(u(p + 38) & 0x408),
    )
    assertSafe(
      l(q) === 0x04034b50 &&
        u(q + 6) === flags &&
        u(q + 8) === method &&
        u(q + 26) === n &&
        name === b.toString('utf8', q + 30, q + 30 + n),
    )
    if (!(flags & 8))
      assertSafe(
        l(q + 14) === sum && l(q + 18) === packed && l(q + 22) === size,
      )
    const a = q + 30 + n + u(q + 28)
    assertSafe(
      a + packed <= start &&
        ranges.every(([lo, hi]) => a + packed <= lo || q >= hi),
    )
    ranges.push([q, a + packed])
    add(name, dir, size, mode, () => {
      const raw = b.subarray(a, a + packed)
      const data = method
        ? inflateRawSync(raw, { maxOutputLength: size || 1 })
        : raw
      assertSafe(data.length === size && crc(data) === sum)
      return data
    })
    p += 46 + n + u(p + 30) + u(p + 32)
  }
  assertSafe(p === end)
}
function tar(raw, add) {
  const b = gunzipSync(raw, { maxOutputLength: LIMIT + 1024 * 1024 })
  for (let p = 0; p + 512 <= b.length; ) {
    const h = b.subarray(p, p + 512)
    if (h.every((x) => !x)) {
      assertSafe(b.subarray(p).every((x) => !x))
      return
    }
    const str = (a, n) => h.toString('utf8', a, a + n).split('\0')[0]
    const oct = (a, n) => {
      const s = str(a, n).trim()
      assertSafe(/^[0-7]+$/.test(s))
      return parseInt(s, 8)
    }
    assertSafe(
      h.reduce((s, x, i) => s + (i >= 148 && i < 156 ? 32 : x), 0) ===
        oct(148, 8) &&
        [0, 48, 53].includes(h[156]) &&
        !str(157, 100),
    )
    const prefix = str(345, 155),
      mode = str(100, 8).trim() ? oct(100, 8) & 0o7777 : null,
      size = oct(124, 12),
      a = p + 512
    const name = ((prefix ? prefix + '/' : '') + str(0, 100)).replace(
      /^\.\//,
      '',
    )
    assertSafe(a + size <= b.length)
    if (name || h[156] !== 53)
      add(name, h[156] === 53, size, mode, () => b.subarray(a, a + size))
    p = a + Math.ceil(size / 512) * 512
  }
  assertSafe(false)
}
// Validate the complete manifest before opening any ZIP payload. Never materialize paths.
export function unpack(buffer, tgz, skip = () => false) {
  const entries = new Map()
  let bytes = 0
  ;(tgz ? tar : zip)(buffer, (name, dir, size, mode, read) => {
    name = name.replace(/\/$/, '')
    validName(name)
    assertSafe(name.split('/').length <= 80)
    assertSafe(
      !entries.has(name) &&
        entries.size < MAX_ENTRIES &&
        (!dir || size === 0) &&
        (bytes += size) <= LIMIT,
    )
    entries.set(name, { dir, mode, read })
  })
  const result = []
  for (const [name, { dir, mode, read }] of entries) {
    const parts = name.split('/')
    parts.pop()
    while (parts.length) {
      assertSafe(entries.get(parts.join('/'))?.dir !== false)
      parts.pop()
    }
    if (skip(name)) continue
    const data = read()
    if (!dir) result.push([name, data, mode])
  }
  return result
}
