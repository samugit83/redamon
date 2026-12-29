/**
 * Check that a Core plugin's webapp part keeps to the contract. It imports only @/lib/coreHooks, the
 * `@/` modules in core_hooks/allowed_imports.yaml, the packages the webapp has and its own files, it
 * uses no hook in a way that the example plugin does not, because only those ways are tested, and each
 * of its screens says that it runs in the browser.
 *
 *   node scripts/core-plugin-contract-check.mjs <plugin folder>
 *
 * Prints one line per refusal and exits 1. The code is parsed, never run. The Python half is
 * tooling/core_plugins/contract_check.py, which says what the check is for.
 */
import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { builtinModules } from 'node:module'
import { dirname, join, posix, relative } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'

const WEBAPP = join(dirname(fileURLToPath(import.meta.url)), '..')
const HOOKS = /^@\/lib\/coreHooks\/[A-Za-z]+$/
const EXAMPLE = join(WEBAPP, '..', 'tests', 'fixtures', 'core_plugin_example')
/** Each value of these is a hook of its own: another place on the screen, another kind of tool. */
const BY_VALUE = new Set(['SlotEntry.slot', 'McpTool.effect'])
/** They load code by a name this check cannot read, or open a way around the webapp's own. */
const REFUSED = new Set(['module', 'vm', 'net', 'tls', 'dgram', 'child_process', 'worker_threads', 'cluster', 'inspector', 'repl'])
const CODE = /\.[cm]?[jt]sx?$/

const snapshot = () => JSON.parse(readFileSync(join(WEBAPP, '..', 'core_hooks', 'contract.snapshot.json'), 'utf8'))

/** `addSlotEntry` takes a `SlotEntry`; `coreFeatureAvailable` is no type, so importing it is a use. */
export function readContract() {
  const methods = new Map()
  const values = new Set()
  for (const entries of Object.values(snapshot().typescript)) {
    for (const [key, what] of Object.entries(entries)) {
      const method = /\.(add[A-Za-z]+)\(\w+\)$/.exec(key)?.[1]
      if (method) methods.set(method, what.split(' ')[0])
      else if (/^\w+$/.test(key) && !/^(interface|type|class)\b/.test(what)) values.add(key)
    }
  }
  return { methods, values }
}

function allowedImports() {
  // The snapshot holds allowed_imports.yaml as JSON, and its own test keeps the two equal.
  const { allowedImports } = snapshot()
  return new Map(Object.entries(allowedImports).filter(([m]) => m.startsWith('@/')).map(([m, names]) => [m, new Set(Object.keys(names))]))
}

function packages() {
  const { dependencies = {} } = JSON.parse(readFileSync(join(WEBAPP, 'package.json'), 'utf8'))
  return new Set(Object.keys(dependencies))
}

const packageOf = (specifier) => specifier.split('/').slice(0, specifier.startsWith('@') ? 2 : 1).join('/')

/** The names an import takes, or null for all of them. */
function namesOf(node) {
  if (ts.isImportDeclaration(node)) {
    const clause = node.importClause
    if (!clause || clause.name || !clause.namedBindings || !ts.isNamedImports(clause.namedBindings)) return null
    return clause.namedBindings.elements.map((e) => (e.propertyName ?? e.name).text)
  }
  if (ts.isExportDeclaration(node) && node.exportClause && ts.isNamedExports(node.exportClause)) {
    return node.exportClause.elements.map((e) => (e.propertyName ?? e.name).text)
  }
  return null
}

const isUseClient = (first) => first !== undefined && ts.isExpressionStatement(first) && ts.isStringLiteral(first.expression) && first.expression.text === 'use client'

const defaults = () => ({ allowed: allowedImports(), installed: packages(), contract: readContract() })

/** What is refused in one file, and its uses of the hooks, each as [line, what]. `file` is its path in
 *  the plugin's webapp part. */
export function checkSource(file, source, options) {
  const { allowed, installed, contract } = { ...defaults(), ...options }
  const tree = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, /x$/.test(file) ? ts.ScriptKind.TSX : ts.ScriptKind.TS)
  const found = []
  const uses = []
  const lineOf = (node) => tree.getLineAndCharacterOfPosition(node.getStart()).line + 1
  const say = (node, what) => found.push([lineOf(node), what])

  function hookCall(node, method) {
    const type = contract.methods.get(method)
    const [entry] = node.arguments
    uses.push([lineOf(node), method])
    if (!entry || !ts.isObjectLiteralExpression(entry) || entry.properties.some((p) => !p.name || ts.isComputedPropertyName(p.name))) {
      say(node, `does not write out what it passes to ${method}, so this check cannot read it`)
      return
    }
    for (const property of entry.properties) {
      const use = `${type}.${property.name.text}`
      if (!BY_VALUE.has(use)) uses.push([lineOf(property), use])
      else if (property.initializer && ts.isStringLiteralLike(property.initializer)) uses.push([lineOf(property), `${use}=${property.initializer.text}`])
      else say(property, `${use} is not a plain text, so this check cannot read it`)
    }
  }

  function specifier(node, text, names) {
    if (text.startsWith('.')) {
      if (posix.normalize(posix.join(posix.dirname(file), text)).startsWith('..')) say(node, `imports ${text}, which is outside the plugin's own files`)
    } else if (text.startsWith('@/') || text.startsWith('/') || text.startsWith('#')) {
      if (HOOKS.test(text)) {
        for (const name of names ?? []) if (contract.values.has(name)) uses.push([lineOf(node), name])
        return
      }
      const listed = allowed.get(text)
      if (!listed) say(node, `imports ${text}, which core_hooks/allowed_imports.yaml does not list`)
      else if (!names) say(node, `imports ${text} whole: name what it takes from it`)
      else for (const name of names) if (!listed.has(name)) say(node, `imports ${name} from ${text}, which is not on the list`)
    } else {
      const name = text.replace(/^node:/, '')
      if (REFUSED.has(name.split('/')[0]) && (text.startsWith('node:') || builtinModules.includes(name))) say(node, `imports ${text}`)
      else if (!text.startsWith('node:') && !builtinModules.includes(name) && !installed.has(packageOf(text))) say(node, `imports ${text}, a package the webapp does not have`)
    }
  }

  const visit = (node) => {
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier) {
      specifier(node, node.moduleSpecifier.text, namesOf(node))
    } else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference)) {
      say(node, 'uses import = require()')
    } else if (ts.isImportTypeNode(node)) {
      if (ts.isLiteralTypeNode(node.argument)) specifier(node, node.argument.literal.text, node.qualifier ? [node.qualifier.getText().split('.')[0]] : null)
    } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
      const [target] = node.arguments
      if (target && ts.isStringLiteralLike(target)) specifier(node, target.text, null)
      else say(node, 'imports by a name that is not a plain text')
    } else if (ts.isIdentifier(node) && node.text === 'require' && !(ts.isPropertyAssignment(node.parent) && node.parent.name === node)
      && !(ts.isPropertyAccessExpression(node.parent) && node.parent.name === node)) {
      say(node, 'uses require')
    } else if (ts.isIdentifier(node) && (node.text === 'eval'
      || (node.text === 'Function' && (ts.isNewExpression(node.parent) || ts.isCallExpression(node.parent)) && node.parent.expression === node))) {
      say(node, `uses ${node.text}`)
    }
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && contract.methods.has(node.expression.name.text)) {
      hookCall(node, node.expression.name.text)
    }
    ts.forEachChild(node, visit)
  }
  // The server reads the plugin's index, so a screen without it, once it uses a React hook, ends the build of the image.
  if (/x$/.test(file) && !isUseClient(tree.statements[0])) say(tree, "does not begin with 'use client', as every screen must")
  visit(tree)
  return { found, uses }
}

function read(plugin, options) {
  const manifest = JSON.parse(readFileSync(join(plugin, 'core-plugin.json'), 'utf8'))
  if (!manifest.webapp) return []
  const part = join(plugin, manifest.webapp)
  return readdirSync(part, { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile() && CODE.test(e.name) && !/\.(test|spec)\./.test(e.name))
    .map((e) => relative(part, join(e.parentPath, e.name)))
    .filter((f) => !/(^|\/)(tests|__tests__|__testing__|node_modules)\//.test(f))
    .sort()
    .map((file) => ({ where: posix.join(manifest.webapp, file), ...checkSource(file, readFileSync(join(part, file), 'utf8'), options) }))
}

export const usesOf = (plugin, options = defaults()) => new Set(read(plugin, options).flatMap(({ uses }) => uses.map(([, use]) => use)))

export function problems(plugin, options = defaults()) {
  const manifest = JSON.parse(readFileSync(join(plugin, 'core-plugin.json'), 'utf8'))
  if (manifest.webapp && !existsSync(join(plugin, manifest.webapp))) return [`${manifest.webapp}: there is no such folder`]
  const tested = usesOf(EXAMPLE, options)
  return read(plugin, options).flatMap(({ where, found, uses }) => [
    ...found.map(([line, what]) => `${where}:${line}: ${what}`),
    ...uses.filter(([, use]) => !tested.has(use)).map(([line, use]) => `${where}:${line}: uses ${use}, which the example plugin does not use`),
  ])
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    if (process.argv.length !== 3) throw new Error('usage: core-plugin-contract-check.mjs <plugin folder>')
    const found = problems(process.argv[2])
    for (const line of found) console.log(line)
    console.log(found.length ? `webapp contract: ${found.length} problem(s)` : 'webapp contract: ok')
    process.exitCode = found.length ? 1 : 0
  } catch (error) {
    console.error(`core-plugin-contract-check: ${error.message}`)
    process.exitCode = 2
  }
}
