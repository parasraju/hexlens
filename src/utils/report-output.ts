import { link, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'

export async function writeReport(path: string, report: string): Promise<void> {
  const destination = resolve(path)
  const staging = await mkdtemp(join(dirname(destination), '.hexlens-'))
  const stagedReport = join(staging, 'report')
  try {
    await writeFile(stagedReport, report, 'utf-8')
    // A hard link publishes the completed file atomically and refuses existing names.
    await link(stagedReport, destination)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'EEXIST') {
      throw new Error(`Refusing to overwrite existing file: ${destination}. Choose a new --output path.`)
    }
    throw err
  } finally {
    await rm(staging, { recursive: true, force: true })
  }
}
