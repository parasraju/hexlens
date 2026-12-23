import { writeFile } from 'node:fs/promises'
import { resolve } from 'node:path'

/**
 * Create a report without modifying any existing file. In a forensic
 * workflow even an accidental output path must not destroy source evidence.
 * An exclusive open also protects existing aliases without a check/write race.
 */
export async function writeReport(path: string, report: string): Promise<void> {
  const destination = resolve(path)
  try {
    await writeFile(destination, report, { encoding: 'utf-8', flag: 'wx' })
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'EEXIST') {
      throw new Error(`Refusing to overwrite existing file: ${destination}. Choose a new --output path.`)
    }
    throw err
  }
}
