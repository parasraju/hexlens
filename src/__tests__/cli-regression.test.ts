import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { build } from 'tsup'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import { spawnSync } from 'node:child_process'
import { buildDEX } from './fixtures.js'

let testDir: string
let cli: string
let sample: string
let second: string

const CLI_TIMEOUT_MS = 15_000

function run(...args: string[]) {
  return spawnSync(process.execPath, [cli, ...args], {
    encoding: 'utf8',
    timeout: CLI_TIMEOUT_MS,
  })
}

beforeAll(async () => {
  testDir = await mkdtemp(join(process.cwd(), '.hexlens-cli-test-'))
  await build({
    entry: [resolve('src/cli.ts')],
    format: ['esm'],
    platform: 'node',
    target: 'node18',
    outDir: testDir,
    dts: false,
    silent: true,
    clean: false,
  })
  cli = join(testDir, 'cli.js')
  sample = join(testDir, 'sample.dex')
  second = join(testDir, 'second.dex')
  const initial = buildDEX()
  await writeFile(sample, initial)
  await writeFile(second, initial)
}, 30000)

afterAll(async () => {
  if (testDir) await rm(testDir, { recursive: true, force: true })
})

// Some cases start the CLI twice; the suite budget must cover both subprocess
// deadlines plus fixture I/O. Each individual subprocess still has a hard limit.
describe('CLI report safety and structured output', { timeout: 2 * CLI_TIMEOUT_MS + 5_000 }, () => {
  it('reports the packaged version from --version', async () => {
    const { version } = JSON.parse(await readFile(resolve('package.json'), 'utf8'))
    const result = run('--version')
    expect(result.status).toBe(0)
    expect(result.stdout.trim()).toBe(version)
  })

  it.each([
    ['analyze', () => [sample]],
    ['scan', () => [sample]],
    ['diff', () => [sample, second]],
    ['diff', () => [second, sample]],
  ] as const)('refuses %s output targeting an input and preserves it', async (command, inputs) => {
    const source = await readFile(sample)
    const result = run(command, ...inputs(), '--format', 'json', '--output', sample)
    expect(result.error).toBeUndefined()
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('Refusing to overwrite existing file')
    expect(await readFile(sample)).toEqual(source)
  })

  it('refuses to overwrite any existing report', async () => {
    const output = join(testDir, 'existing.json')
    await writeFile(output, 'previous report')
    const result = run('analyze', sample, '--format', 'json', '--output', output)
    expect(result.status).not.toBe(0)
    expect(await readFile(output, 'utf8')).toBe('previous report')
  })

  it('writes to a new report path and keeps the input intact', async () => {
    const output = join(testDir, 'new-report.json')
    const source = await readFile(sample)
    const result = run('analyze', sample, '--format', 'json', '--output', output)
    expect(result.status).toBe(0)
    expect(JSON.parse(await readFile(output, 'utf8')).format).toBe('DEX')
    expect(await readFile(sample)).toEqual(source)
    expect(result.stdout).toBe('')
    expect(result.stderr).toContain('Report saved')
  })

  it.each(['json', 'ioc', 'stix', 'sarif'])('emits parseable %s stdout with progress on stderr', (format) => {
    const result = run('analyze', sample, '--format', format)
    expect(result.error).toBeUndefined()
    expect(result.status).toBe(0)
    expect(() => JSON.parse(result.stdout)).not.toThrow()
    expect(result.stderr).toContain('Analyzing binary')
  })

  it.each([
    ['analyze', () => [sample]],
    ['scan', () => [sample]],
    ['diff', () => [sample, second]],
  ] as const)('supports compact JSON for %s without changing the default', (command, inputs) => {
    const defaultResult = run(command, ...inputs(), '--format', 'json')
    const compactResult = run(command, ...inputs(), '--format', 'json', '--no-pretty')
    expect(defaultResult.status).toBe(0)
    expect(compactResult.status).toBe(0)
    expect(defaultResult.stdout.trim()).toContain('\n')
    expect(compactResult.stdout.trim()).not.toContain('\n')
    expect(Object.keys(JSON.parse(compactResult.stdout))).toEqual(Object.keys(JSON.parse(defaultResult.stdout)))
  })

  it.each(['analyze', 'scan'])('rejects unsupported %s output format', (command) => {
    const result = run(command, sample, '--format', 'nonsense')
    expect(result.status).not.toBe(0)
    expect(result.stderr).toContain('Unsupported')
    expect(result.stdout).toBe('')
  })
})
