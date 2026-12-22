const hidden =
  /[\u200b-\u200f\u2060\ufeff\u202a-\u202e\u2066-\u2069\u{e0000}-\u{e007f}]/gu
export function normalize(source) {
  const marks = []
  const lines = source
    .replace(/^\ufeff/, '')
    .split(/\r\n?|\n/)
    .map((line, i) => {
      let count = 0,
        tags = '',
        codes = new Set()
      const plain = line.replace(hidden, (c) => {
        const n = c.codePointAt(0)
        count++
        codes.add('U+' + n.toString(16).toUpperCase())
        if (n >= 0xe0020 && n <= 0xe007e)
          tags += String.fromCharCode(n - 0xe0000)
        return ''
      })
      if (count) marks.push({ line: i + 1, count, codes: [...codes], tags })
      return plain
    })
  return { lines, marks }
}
