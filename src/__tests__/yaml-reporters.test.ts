import { describe, it, expect } from 'vitest'
import { parse, parseAllDocuments } from 'yaml'
import type { BinaryReport } from '../types/index.js'
import type { ScanSummary } from '../scan/index.js'
import { toYAML } from '../reporters/yaml.js'
import { toScanYAML } from '../reporters/scan.js'

const report: BinaryReport = {
  file: { name: 'hello.txt', size: 5, sha256: 'abc', sha1: 'def', md5: 'ghi' },
  format: 'Unknown',
  architecture: 'Unknown',
  operatingSystem: 'Unknown',
  endianness: 'little',
  compiler: null,
  language: null,
  optimization: null,
  stripped: false,
  packer: null,
  obfuscation: null,
  domains: [],
  libraries: [],
  imports: [],
  exports: [],
  strings: [{ type: 'ASCII', value: 'ordinary hello', offset: 0 }],
  resources: [],
  capabilities: [],
  graphs: {},
  security: null,
  metadata: {
    path: 'C:\\Users\\Ada\\example.txt',
    note: '"hello"\nworld',
    nested: { 'note: label': [1, false, { details: ['a', 'b'] }] },
    empty: {},
  },
  sections: [],
  metrics: null,
  similarBinaries: [],
  entryPoint: 16,
  timestamp: 0,
}

describe('YAML report serialization', () => {
  it('round trips arrays, nested objects, empty collections and ordinary string escapes', () => {
    const data = parse(toYAML(report))
    expect(data.file).toEqual(report.file)
    expect(data.format).toBe(report.format)
    expect(data.entryPoint).toBe('0x10')
    expect(data.stripped).toBe(false)
    expect(data.timestamp).toBe(0)
    expect(data.domains).toEqual([])
    expect(data.strings).toEqual(report.strings)
    expect(data.metadata).toEqual(report.metadata)
  })

  it('keeps all scan file paths and reports together in a single document', () => {
    const root = 'C:\\Users\\Ada\\Documents'
    const summary: ScanSummary = {
      root,
      skipped: 0,
      errors: [],
      durationMs: 5,
      files: [
        { path: root + '\\hello.txt', relativePath: 'hello.txt', risk: 'none', flags: [], report },
        { path: root + '\\other.txt', relativePath: 'other.txt', risk: 'none', flags: [],
          report: { ...report, file: { ...report.file, name: 'other.txt' } } },
      ],
    }
    const serialized = toScanYAML(summary)
    const docs = parseAllDocuments(serialized)
    expect(docs).toHaveLength(1)
    expect(docs[0]!.errors).toEqual([])
    const data = docs[0]!.toJS()
    expect(data.root).toBe(root)
    expect(data.scanned).toBe(2)
    expect(data.files.map((file: { path: string }) => file.path)).toEqual(['hello.txt', 'other.txt'])
    expect(data.files[0].report.metadata).toEqual(report.metadata)
    expect(data.files[1].report.file.name).toBe('other.txt')
  })

  it('represents an empty scan as an empty file list, not null', () => {
    const summary: ScanSummary = { root: '/tmp/samples', files: [], skipped: 0, errors: [], durationMs: 0 }
    expect(parse(toScanYAML(summary)).files).toEqual([])
  })
})
