/**
 * Write the settings registry the browser loads: src/lib/reconSettings/registry.slim.json, the full
 * registry.json without its prose.
 *
 *   node scripts/gen-registry-slim.mjs           write it, print whether it changed
 *   node scripts/gen-registry-slim.mjs --check   change nothing, exit 1 if it is stale
 *
 * Run from webapp/, after every `python3 recon_settings/build.py` and after changing the columns a
 * `<RegistryFields keys={[...]}>` block renders. The full registry stays the source and stays the
 * server's (the MCP server, the RoE parse, the wiki reference read its prose); the browser needs
 * every column and every rule but not the ~160 KB of `meaning` text (registrySlim.ts says how the
 * client moves to it).
 *
 * Kept: every field and tool, with every property but the prose. Dropped: a field's `meaning`,
 * a tool's `description` and `footguns`, and `runtime_only` (no column, nothing the form reads).
 * One exception: the columns a RegistryFields block renders keep their `meaning`, which it shows
 * under each input. They are read from the form's source the way the parity test reads them, as
 * the literal `keys={[...]}` lists.
 */
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join, relative } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const WEBAPP = join(dirname(fileURLToPath(import.meta.url)), '..')

export const SOURCE = 'src/lib/reconSettings/registry.json'
export const TARGET = 'src/lib/reconSettings/registry.slim.json'
export const FORM_DIR = 'src/components/projects/ProjectForm'

export const FIELD_PROSE = ['meaning']
export const TOOL_PROSE = ['description', 'footguns']

const omit = (obj, keys) => Object.fromEntries(Object.entries(obj).filter(([k]) => !keys.includes(k)))

/** The columns the form's RegistryFields blocks render, from their literal `keys={[...]}` lists. */
export function registryFieldsKeys(root = WEBAPP) {
  const keys = new Set()
  const walk = (dir) => {
    for (const name of readdirSync(dir)) {
      const full = join(dir, name)
      if (statSync(full).isDirectory()) walk(full)
      else if (/\.(ts|tsx)$/.test(name) && !name.includes('.test.')) {
        for (const m of readFileSync(full, 'utf8').matchAll(/keys=\{\[([^\]]*)\]\}/g)) {
          for (const k of m[1].matchAll(/'([A-Za-z0-9_]+)'/g)) keys.add(k[1])
        }
      }
    }
  }
  walk(join(root, FORM_DIR))
  return keys
}

/** The slim registry of `full`, keeping `meaning` for the columns in `shownMeanings`. */
export function slimRegistry(full, shownMeanings) {
  const fields = {}
  for (const [key, spec] of Object.entries(full.fields)) {
    fields[key] = shownMeanings.has(key) ? { ...spec } : omit(spec, FIELD_PROSE)
  }
  const tools = {}
  for (const [id, spec] of Object.entries(full.tools)) tools[id] = omit(spec, TOOL_PROSE)
  return {
    _generated: `GENERATED FILE - DO NOT EDIT. Source: ${SOURCE} without its prose. Rebuild with: node scripts/gen-registry-slim.mjs`,
    version: full.version,
    fields,
    tools,
  }
}

export function render(root = WEBAPP) {
  const full = JSON.parse(readFileSync(join(root, SOURCE), 'utf8'))
  return `${JSON.stringify(slimRegistry(full, registryFieldsKeys(root)), null, 1)}\n`
}

/** Returns the stale target (and writes it unless `check`), or null when it is up to date. */
export function run({ check = false, root = WEBAPP } = {}) {
  const want = render(root)
  const path = join(root, TARGET)
  const have = existsSync(path) ? readFileSync(path, 'utf8') : null
  if (have === want) return null
  if (!check) writeFileSync(path, want)
  return relative(root, path)
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const check = process.argv.includes('--check')
  const stale = run({ check })
  if (check && stale) {
    console.error(`stale: ${stale}; run node scripts/gen-registry-slim.mjs`)
    process.exit(1)
  }
  console.log(stale && !check ? `wrote ${stale}` : 'slim registry up to date')
}
