import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { diff } from '../diff/index.js'
import { scan } from '../scan/index.js'
import { writeReport } from '../utils/report-output.js'

vi.mock('node:fs/promises', async importOriginal => {
  const fs = await importOriginal<typeof import('node:fs/promises')>()
  return { ...fs, readFile: vi.fn(fs.readFile), readdir: vi.fn(fs.readdir), writeFile: vi.fn(fs.writeFile) }
})

let root: string
beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), 'hexlens-file-'))
})
afterEach(async () => {
  vi.clearAllMocks()
  await rm(root, { recursive: true, force: true })
})

const wasm = Buffer.from([0, 97, 115, 109, 1, 0, 0, 0])

it('diff reads each binary once for both byte and report comparisons', async () => {
  const a = join(root, 'a.wasm')
  const b = join(root, 'b.wasm')
  await Promise.all([writeFile(a, wasm), writeFile(b, wasm)])
  expect((await diff(a, b)).identical).toBe(true)
  expect(vi.mocked(readFile).mock.calls.map(([path]) => path).sort()).toEqual([a, b])
})

it('YARA and the scan report use the same full read', async () => {
  const binary = join(root, 'test.wasm')
  const yara = join(root, 'test.yar')
  await writeFile(binary, wasm)
  await writeFile(yara, 'rule tiny { condition: filesize == 8 }')
  const summary = await scan(binary, { yara })
  expect(summary.files[0]?.yaraMatches).toHaveLength(1)
  expect(vi.mocked(readFile).mock.calls.filter(([path]) => path === binary)).toHaveLength(1)
})

it('retains readable siblings when a nested directory cannot be listed', async () => {
  await mkdir(join(root, 'blocked'))
  await writeFile(join(root, 'good.wasm'), wasm)
  const fs = await vi.importActual<typeof import('node:fs/promises')>('node:fs/promises')
  vi.mocked(readdir).mockImplementationOnce(fs.readdir)
    .mockRejectedValueOnce(Object.assign(new Error('permission denied'), { code: 'EACCES' }))
  const summary = await scan(root)
  expect(summary.errors).toEqual([{ path: 'blocked', message: 'permission denied' }])
  expect(summary.files.map(file => file.relativePath)).toEqual(['good.wasm'])
})

it('cleans up after a partial write and allows retrying the same output', async () => {
  const output = join(root, 'report.txt')
  const fs = await vi.importActual<typeof import('node:fs/promises')>('node:fs/promises')
  vi.mocked(writeFile).mockImplementationOnce(async path => {
    await fs.writeFile(path, 'partial')
    throw Object.assign(new Error('disk full'), { code: 'ENOSPC' })
  })
  await expect(writeReport(output, 'complete')).rejects.toThrow('disk full')
  expect(await readdir(root)).toEqual([])
  await writeReport(output, 'complete')
  expect(await readFile(output, 'utf8')).toBe('complete')
})

it('publishes one complete report when writers race', async () => {
  const output = join(root, 'report.txt')
  const reports = ['a'.repeat(100_000), 'b'.repeat(100_000)]
  const results = await Promise.allSettled(reports.map(report => writeReport(output, report)))
  const winner = results.findIndex(result => result.status === 'fulfilled')
  expect(winner).toBeGreaterThanOrEqual(0)
  expect(results[1 - winner]).toMatchObject({ status: 'rejected', reason: new Error(`Refusing to overwrite existing file: ${output}. Choose a new --output path.`) })
  expect(await readFile(output, 'utf8')).toBe(reports[winner])
  expect(await readdir(root)).toEqual(['report.txt'])
})
