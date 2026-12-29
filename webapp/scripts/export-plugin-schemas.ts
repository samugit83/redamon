/**
 * Writes the JSON Schema files of the plugin contracts: the Sandboxed ones, which the plugin
 * repository's CI validates plugins against, and the Core ones, which the updater reads. Run after changing a schema: `npm run plugins:schemas`.
 */
import { writeFileSync } from 'fs'
import path from 'path'
import { exportCoreSchemas, exportPluginSchemas, schemaFileText } from '../src/lib/plugins/schemas/export'

const lib = path.resolve(__dirname, '../src/lib')
const write = (dir: string, schemas: Record<string, Record<string, unknown>>) => {
  for (const [name, json] of Object.entries(schemas)) {
    const file = path.join(lib, dir, `${name}.schema.json`)
    writeFileSync(file, schemaFileText(json))
    console.log(`wrote ${path.relative(process.cwd(), file)}`)
  }
}
write('plugins/schemas/json', exportPluginSchemas())
write('corePlugins/schemas/json', exportCoreSchemas())
