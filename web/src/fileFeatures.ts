// The local model accepts only numeric summaries of a supported Windows PE.
// No executable is opened by Windows, mapped into memory or sent to the API.
// This order is shared with scripts/file_features.py (feature schema 1).
const frequencies = [
  0, 1, 2, 3, 4, 8, 10, 13, 16, 32, 46, 48, 64, 65, 77, 80, 85, 90, 97, 101, 111, 116, 127, 128, 144, 195,
  204, 232, 233, 255,
]
const bit = (x: number, mask: number) => Number((x & mask) !== 0)

export async function windowsShape(buffer: ArrayBuffer): Promise<number[] | undefined> {
  const bytes = new Uint8Array(buffer)
  const size = bytes.length
  if (size < 512 || size > 256 * 1024 * 1024 || bytes[0] !== 77 || bytes[1] !== 90) return
  const view = new DataView(buffer)
  const u16 = (off: number) => view.getUint16(off, true)
  const u32 = (off: number) => view.getUint32(off, true)
  const pe = u32(60)
  if (pe < 64 || pe + 26 > size || u32(pe) !== 0x4550) return
  const machine = u16(pe + 4),
    sections = u16(pe + 6),
    optSize = u16(pe + 20),
    flags = u16(pe + 22)
  const start = pe + 24,
    table = start + optSize,
    magic = u16(start)
  const wide = magic === 0x20b
  if (!((magic === 0x10b && machine === 0x14c) || (wide && machine === 0x8664))) return
  const dirs = wide ? 112 : 96
  if (optSize < dirs || sections === 0 || sections > 96 || table + 40 * sections > size) return
  const image = u32(start + 56)
  if (!image) return
  const subsys = u16(start + 68),
    dll = u16(start + 70),
    numDirs = u32(start + dirs - 4)
  const reserve = (offset: number) =>
    wide ? Number(view.getBigUint64(start + offset, true)) : u32(start + offset)
  if (dirs + 8 * Math.min(16, numDirs) > optSize) return
  const entries = [0, 1, 2, 3, 4, 5, 6, 9, 10, 12, 13, 14].map((i) =>
    i < numDirs ? u32(start + dirs + i * 8 + 4) : 0,
  )
  const names: string[] = []
  let maxRaw = 0,
    maxVirtual = 0,
    wx = 0,
    exec = 0,
    write = 0
  for (let i = 0; i < sections; i++) {
    const at = table + 40 * i
    const raw = u32(at + 16),
      loc = u32(at + 20)
    if (raw > size || (raw > 0 && (loc === 0 || loc + raw > size))) return
    let name = ''
    for (let j = 0; j < 8 && bytes[at + j]; j++) name += String.fromCharCode(bytes[at + j])
    names.push(name.toLowerCase())
    maxRaw = Math.max(maxRaw, raw)
    maxVirtual = Math.max(maxVirtual, u32(at + 8))
    const mode = u32(at + 36),
      x = bit(mode, 0x20000000),
      w = bit(mode, 0x80000000)
    exec += x
    write += w
    wx += x * w
  }
  const hist = new Uint32Array(256)
  const bands = new Uint32Array(32)
  const chunk = 4 * 1024 * 1024
  for (let start = 0; start < size; start += chunk) {
    if (start > 0) await new Promise<void>((resolve) => setTimeout(resolve, 0))
    const end = Math.min(start + chunk, size)
    for (let j = start; j < end; j++) hist[bytes[j]]++
  }
  let entropy = 0,
    used = 0
  for (let j = 0; j < 256; j++) {
    bands[j >> 3] += hist[j]
    if (hist[j]) {
      used++
      const p = hist[j] / size
      entropy -= p * Math.log2(p)
    }
  }
  const code = u32(start + 4),
    init = u32(start + 8),
    entry = u32(start + 16)
  const values = [
    size,
    Math.round(entropy * 1e5) / 1e5,
    used,
    pe,
    sections,
    Number(wide),
    Number(subsys === 2),
    Number(subsys === 3),
    Number(subsys === 1),
    Number(u32(start + 64) !== 0),
    bytes[start + 2],
    bytes[start + 3],
    code,
    init,
    u32(start + 12),
    entry,
    u32(start + 20),
    u32(start + 32),
    ...[40, 42, 44, 46, 48, 50].map((i) => u16(start + i)),
    image,
    u32(start + 60),
    ...[0, 1, 2, 3].map((i) => reserve(72 + i * (wide ? 8 : 4))),
    numDirs,
    ...[1, 4, 8, 32, 256, 512, 8192].map((mask) => bit(flags, mask)),
    ...[32, 64, 256, 1024, 16384, 32768].map((mask) => bit(dll, mask)),
    ...entries,
    code / size,
    image / size,
    init / size,
    entry / image,
    maxRaw / size,
    maxVirtual / image,
    wx,
    exec,
    write,
    ...['', '.text', '.rsrc', '.data'].map((n) => Number(names.includes(n))),
    Number(names.some((n) => /^(upx|\.upx|\.aspack|\.vmp)/.test(n))),
    ...Array.from(bands, (n) => n / size),
    ...frequencies.map((i) => hist[i] / size),
  ]
  if (values.length === 132 && values.every(Number.isFinite)) return values.map(Math.fround)
}

export async function summarizeFile(file: File, useModel: boolean) {
  if (file.size > 256 * 1024 * 1024)
    throw new Error('Choose a file up to 256 MiB. For larger files, enter the SHA-256 digest.')
  if (!window.crypto.subtle)
    throw new Error('Local hashing is unavailable in this window. Enter the SHA-256 digest instead.')
  const buffer = await file.arrayBuffer()
  if (buffer.byteLength !== file.size) throw new Error('The file changed. Choose it again.')
  const hash = await window.crypto.subtle.digest('SHA-256', buffer)
  const target = Array.from(new Uint8Array(hash), (v) => v.toString(16).padStart(2, '0')).join('')
  const shape = useModel ? await windowsShape(buffer) : undefined
  return { target, shape }
}
