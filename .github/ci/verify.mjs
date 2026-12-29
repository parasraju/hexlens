import { execSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

// These fixed npm commands work in both cmd.exe and POSIX shells. No optional
// steps: an install, typecheck, test, build or tarball failure must block CI.
const cwd = fileURLToPath(new URL('../../', import.meta.url))
execSync('npm ci --no-audit --no-fund && npm run ci:verify', { cwd, stdio: 'inherit' })
