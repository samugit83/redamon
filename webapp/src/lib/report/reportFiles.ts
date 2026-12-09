import path from 'path'
import { randomBytes } from 'crypto'

/** The one folder that holds every project's report HTML. Read per call, so a
 * test that sets REPORT_OUTPUT_PATH before importing a route is honoured. */
export function reportOutputDir(): string {
  return process.env.REPORT_OUTPUT_PATH || '/data/reports'
}

/**
 * A storage path that is this report's alone.
 *
 * Every project shares the folder, and the readable name is predictable (the
 * project name and the second it was generated) or chosen by an import archive.
 * Storing a report under that name let an import overwrite another project's
 * report, and deleting the copy removed the original's file. The random part
 * keeps each file distinct; callers still write with exclusive create (`wx`), so
 * a collision fails instead of replacing a file. The readable name stays in the
 * row's `filename` for downloads and exports.
 */
export function newReportFilePath(readableName: string): string {
  const { name, ext } = path.parse(readableName)
  return path.join(reportOutputDir(), `${name}_${randomBytes(8).toString('hex')}${ext || '.html'}`)
}
