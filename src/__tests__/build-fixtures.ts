import { execFile } from 'node:child_process'
import { createRequire } from 'node:module'
import { dirname, join, resolve } from 'node:path'
import { promisify } from 'node:util'

const require = createRequire(import.meta.url)
const tsupCli = join(dirname(require.resolve('tsup/package.json')), 'dist', 'cli-default.js')
const run = promisify(execFile)

// Run the real bundler in its own Node process. Vite 5's source-map parser can
// misinterpret tsup's literal inline-map template as JSON when transforming its
// implementation (observed on Windows). The fixture build stays the same.
export async function buildFixture(entry: string, outDir: string, withTypes = false) {
  await run(process.execPath, [
    tsupCli, resolve(entry), '--format', withTypes ? 'esm,cjs' : 'esm',
    '--platform', 'node', '--target', 'node18', '--out-dir', outDir,
    '--silent', ...(withTypes ? ['--dts'] : []),
  ], { timeout: 60_000, windowsHide: true })
}
