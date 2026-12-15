// Offline checks for the reader. Every byte is synthetic, with no executable
// payload. The test never opens a user file or starts an external program.
import { strict as assert } from 'node:assert'
import { windowsShape } from '../src/fileFeatures.ts'

function header(wide) {
  const b = new ArrayBuffer(1536)
  const v = new DataView(b)
  const put = (at, x) => v.setUint32(at, x, true)
  const half = (at, x) => v.setUint16(at, x, true)
  const pe = 128,
    base = pe + 24,
    opt = wide ? 240 : 224
  half(0, 0x5a4d)
  put(60, pe)
  put(pe, 0x4550)
  half(pe + 4, wide ? 0x8664 : 0x14c)
  half(pe + 6, 2)
  half(pe + 20, opt)
  half(pe + 22, wide ? 0x2022 : 0x010e)
  half(base, wide ? 0x20b : 0x10b)
  v.setUint8(base + 2, 14)
  v.setUint8(base + 3, 38)
  put(base + 4, 512)
  put(base + 8, 512)
  put(base + 16, 4096)
  put(base + 20, 4096)
  put(base + 32, 4096)
  put(base + 36, 512)
  half(base + 40, 6)
  half(base + 48, 6)
  put(base + 56, 12288)
  put(base + 60, 512)
  half(base + 68, 3)
  half(base + 70, 0x8160)
  for (let j = 0; j < 4; j++) put(base + 72 + j * (wide ? 8 : 4), [1048576, 4096, 262144, 2048][j])
  const dir = base + (wide ? 112 : 96)
  put(dir - 4, 16)
  put(dir + 12, 30)
  put(dir + 20, 65)
  for (let n = 0; n < 2; n++) {
    const at = base + opt + 40 * n
    new Uint8Array(b).set(new TextEncoder().encode(n ? '.rsrc' : '.text'), at)
    put(at + 8, n ? 365 : 192)
    put(at + 12, 4096 * (n + 1))
    put(at + 16, 512)
    put(at + 20, 512 * (n + 1))
    put(at + 36, n ? 0x40000040 : 0x60000020)
  }
  return b
}

const fixtures = []
for (const wide of [false, true]) {
  const b = header(wide)
  const row = await windowsShape(b)
  assert.equal(row.length, 132)
  assert.deepEqual(row.slice(3, 10), [128, 2, Number(wide), 0, 1, 0, 0])
  assert.deepEqual(row.slice(26, 31), [1048576, 4096, 262144, 2048, 16])
  assert.deepEqual(row.slice(44, 47), [0, 30, 65])
  assert.deepEqual(row.slice(62, 70), [0, 1, 0, 0, 1, 1, 0, 0])
  assert.ok(Math.abs(row.slice(70, 102).reduce((a, b) => a + b, 0) - 1) < 1e-6)
  assert.ok(row.every((v) => Number.isFinite(v) && v >= 0))
  fixtures.push(row)
  assert.equal(await windowsShape(b.slice(0, 1023)), undefined)
  for (const pos of [0, 60, 128, 132, 134, 148, 152, 152 + 56]) {
    const bad = b.slice(0)
    new DataView(bad).setUint32(pos, pos === 60 ? 0xffffffff : 0, true)
    assert.equal(await windowsShape(bad), undefined)
  }
}
for (const n of [0, 8, 256, 511, 512, 65536]) assert.equal(await windowsShape(new ArrayBuffer(n)), undefined)
if (process.argv.includes('--json')) console.log(JSON.stringify(fixtures))
else console.log('Verified both header formats, byte distributions and rejection of malformed files.')
