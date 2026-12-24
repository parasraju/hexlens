import { describe, expect, it } from 'vitest'
import { calculateMetrics } from '../analysis/metrics.js'
import type { SectionInfo } from '../types/index.js'
import { analyze } from '../analyze.js'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const section: SectionInfo = {
  name: 'example', rva: 0, fileOffset: 0, size: 8, entropy: 2, permissions: 'RX', alignment: 1,
}

describe('binary metrics', () => {
  it('normalizes the maximum score to 100', () => {
    const sections = Array.from({ length: 10 }, (_, i) => ({ ...section, rva: i * 8, fileOffset: i * 8, entropy: 7 }))
    expect(calculateMetrics(sections, new Uint8Array(100), 1001, 101, Array(501).fill(80)).complexityScore).toBe(100)
  })
  it('does not award points with no structural evidence', () => {
    expect(calculateMetrics([], new Uint8Array(0), 0, 0).complexityScore).toBe(0)
  })
  it('includes RX code but excludes unbacked sections', () => {
    const result = calculateMetrics([section, { ...section, permissions: 'EXEC NOBITS' }], new Uint8Array(20), 0, 0)
    expect(result.instructionDensity).toBe(40)
  })
  it('uses one or two known function sizes', () => {
    expect(calculateMetrics([section], new Uint8Array(20), 0, 0, [16])).toMatchObject({ functionCount: 1, averageFunctionSize: 16 })
    expect(calculateMetrics([section], new Uint8Array(20), 0, 0, [16, 48])).toMatchObject({ functionCount: 2, averageFunctionSize: 32 })
  })
  it('leaves metrics unavailable for an incomplete recognizable header', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'hexlens-metrics-'))
    try {
      const file = join(dir, 'header.bin')
      await writeFile(file, Uint8Array.from([0x7f, 0x45, 0x4c, 0x46]))
      const report = await analyze(file)
      expect(report.format).toBe('ELF')
      expect(report.metadata.truncated).toBe(true)
      expect(report.metrics).toBeNull()
      expect(report.optimization).toBeNull()
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  })
})
