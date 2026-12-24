import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { build } from 'tsup'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import { spawnSync } from 'node:child_process'

let testDir: string

beforeAll(async () => {
  testDir = await mkdtemp(join(process.cwd(), '.hexlens-package-test-'))
  const metadata = JSON.parse(await readFile(resolve('package.json'), 'utf8'))
  await writeFile(join(testDir, 'package.json'), JSON.stringify(metadata))
  const consumer = 'import { analyze, type BinaryReport } from "hexlens";\nconst result: Promise<BinaryReport> = analyze("sample.bin");\nvoid result;\n'
  await writeFile(join(testDir, 'consumer.cts'), consumer)
  await writeFile(join(testDir, 'consumer.mts'), consumer)
  await build({
    entry: { index: resolve('src/index.ts') },
    format: ['esm', 'cjs'],
    platform: 'node',
    target: 'node18',
    outDir: join(testDir, 'dist'),
    dts: true,
    silent: true,
    clean: false,
  })
}, 30000)

afterAll(async () => {
  if (testDir) await rm(testDir, { recursive: true, force: true })
})

describe('packaged TypeScript entry points', () => {
  it.each(['node16', 'nodenext'])('supports both ESM and CommonJS under %s resolution', module => {
    const result = spawnSync(process.execPath, [
      resolve('node_modules/typescript/bin/tsc'),
      '--noEmit', '--module', module, '--moduleResolution', module,
      '--skipLibCheck', join(testDir, 'consumer.cts'), join(testDir, 'consumer.mts'),
    ], { encoding: 'utf8', timeout: 15000 })
    expect(result.error).toBeUndefined()
    expect(result.status, result.stdout + result.stderr).toBe(0)
  })
})
