// Run after the normal build. Install the actual tarball outside the checkout so
// that missing published files cannot be masked by source or devDependencies.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const consumer = mkdtempSync(join(tmpdir(), 'hexlens consumer '))
const manifest = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'))
const npmCli = process.env.npm_execpath
const run = (cwd, args) => execFileSync(process.execPath, args, {
  cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'], timeout: 180_000,
})

try {
  assert.ok(npmCli, 'Use npm run test:packed (or npm run ci:verify)')
  const [pkg] = JSON.parse(run(root, [npmCli, 'pack', '--ignore-scripts', '--json', '--pack-destination', consumer]))
  // npm run invokes the installed bin shim, including the .cmd shim on Windows.
  writeFileSync(join(consumer, 'package.json'), JSON.stringify({
    name: 'hexlens-consumer-check', private: true,
    scripts: { analyze: 'hexlens analyze "tiny module.wasm" --format json', version: 'hexlens --version' },
  }))
  run(consumer, [npmCli, 'install', '--ignore-scripts', '--omit=dev', '--prefer-offline', '--no-audit', '--no-fund', '--no-package-lock', join(consumer, pkg.filename)])
  const shim = process.platform === 'win32' ? 'hexlens.cmd' : 'hexlens'
  assert.ok(existsSync(join(consumer, 'node_modules', '.bin', shim)), 'Missing installed hexlens command')
  assert.equal(run(consumer, [npmCli, 'run', '--silent', 'version']).trim(), manifest.version)

  // A valid empty WebAssembly module: a customer fixture, not package source.
  const bytes = Buffer.from([0, 97, 115, 109, 1, 0, 0, 0])
  const name = 'tiny module.wasm'
  writeFileSync(join(consumer, name), bytes)
  const check = output => {
    const report = JSON.parse(output)
    assert.equal(report.format, 'WASM')
    assert.equal(report.metadata.wasmData.version, 1)
    assert.equal(report.file.name, name)
    assert.equal(report.file.size, bytes.length)
  }
  check(run(consumer, [npmCli, 'run', '--silent', 'analyze']))
  for (const [mode, api] of [
    ['module', "import { analyze } from 'hexlens'"],
    ['commonjs', "const { analyze } = require('hexlens')"],
  ]) {
    check(run(consumer, [`--input-type=${mode}`, '--eval',
      `${api}; analyze(${JSON.stringify(name)}).then(report => console.log(JSON.stringify(report)))`,
    ]))
  }
  console.log('Packed consumer passed: CLI version + WASM analysis via CLI, ESM and CommonJS.')
} finally {
  rmSync(consumer, { recursive: true, force: true, maxRetries: 3 })
}
