/** The tests of a private Core plugin's webapp part, which redamon.sh copies to src/core-plugins/<id>. */
import { mergeConfig } from 'vitest/config'
import base from './vitest.config'

const config = mergeConfig(base, {})
config.test!.include = ['src/core-plugins/**/*.test.{ts,tsx}']
config.test!.exclude = ['**/node_modules/**']
export default config
