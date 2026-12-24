import { stringify } from 'yaml'
import type { BinaryReport } from '../types/index.js'

/** Preserve the report's established YAML fields and optional sections. */
export function yamlReportData(report: BinaryReport): Record<string, unknown> {
  return {
    file: report.file,
    format: report.format,
    architecture: report.architecture,
    operatingSystem: report.operatingSystem,
    endianness: report.endianness,
    ...(report.compiler ? { compiler: report.compiler } : {}),
    ...(report.language ? { language: report.language } : {}),
    ...(report.packer ? { packer: report.packer } : {}),
    ...(report.obfuscation ? { obfuscation: report.obfuscation } : {}),
    ...(report.optimization ? { optimization: report.optimization } : {}),
    stripped: report.stripped,
    timestamp: report.timestamp,
    entryPoint: '0x' + report.entryPoint.toString(16),
    domains: report.domains,
    ...(report.security ? { security: report.security } : {}),
    ...(report.libraries.length > 0 ? { libraries: report.libraries } : {}),
    ...(report.capabilities.length > 0 ? { capabilities: report.capabilities } : {}),
    ...(report.imports.length > 0 ? { imports: report.imports } : {}),
    ...(report.exports.length > 0 ? { exports: report.exports } : {}),
    ...(report.sections.length > 0 ? { sections: report.sections } : {}),
    ...(report.strings.length > 0 ? { strings: report.strings } : {}),
    ...(report.metrics ? { metrics: report.metrics } : {}),
    ...(report.graphs ? { graphs: report.graphs } : {}),
    ...(report.metadata && Object.keys(report.metadata).length > 0 ? { metadata: report.metadata } : {}),
  }
}

/** Emit one YAML document, including proper indentation and scalar escaping. */
export function stringifyYAML(value: Record<string, unknown>): string {
  return stringify(value, {
    defaultStringType: 'QUOTE_DOUBLE',
    defaultKeyType: 'PLAIN',
    lineWidth: 0,
    aliasDuplicateObjects: false,
  }).trimEnd()
}

export function toYAML(report: BinaryReport): string {
  return stringifyYAML(yamlReportData(report))
}
