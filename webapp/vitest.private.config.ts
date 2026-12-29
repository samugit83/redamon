/** The tests of a private Core plugin's webapp part, which redamon.sh copies to src/core-plugins/<id>. */
import { existsSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { mergeConfig } from 'vitest/config'
import base from './vitest.config'

// Its generated files take the public ones' place, as in the image it is built into.
const edition = process.env.REDAMON_EDITION_DIR
const generated = {
  name: 'core-plugin-edition',
  enforce: 'pre' as const,
  load(id: string) {
    const copy = edition && path.join(edition, 'webapp', path.relative(__dirname, id.split('?')[0]))
    return copy && existsSync(copy) ? readFileSync(copy, 'utf8') : null
  },
}

const config = mergeConfig(base, { plugins: [generated] })
config.test!.include = ['src/core-plugins/**/*.test.{ts,tsx}']
config.test!.exclude = ['**/node_modules/**']
export default config
