/**
 * The modules a client entry loads before its first paint, read from the syntax tree: every static
 * import that brings a value, followed file by file. A type-only import (`import type`, or one whose
 * every name is `type`) is erased by the compiler and loads nothing; an `import()` is a separate
 * chunk, fetched later, so it is recorded but not followed. This is the graph the bundler puts in
 * the page's chunks, close enough to hold a module out of it; the build's manifest is the measure.
 */
import { existsSync, readFileSync, statSync } from 'node:fs'
import path from 'node:path'
import ts from 'typescript'

export const SRC = path.resolve(__dirname, '../../..')

const EXTENSIONS = ['.ts', '.tsx', '.js', '.mjs', '.json', '/index.ts', '/index.tsx', '/index.js']

function resolveSpecifier(from: string, spec: string): string | null {
  let base: string
  if (spec.startsWith('@/')) base = path.join(SRC, spec.slice(2))
  else if (spec.startsWith('.')) base = path.resolve(path.dirname(from), spec)
  else return null
  if (existsSync(base) && statSync(base).isFile()) return base
  for (const ext of EXTENSIONS) if (existsSync(base + ext)) return base + ext
  return null
}

function isTypeOnly(node: ts.ImportDeclaration | ts.ExportDeclaration): boolean {
  if (ts.isExportDeclaration(node)) {
    if (node.isTypeOnly) return true
    const clause = node.exportClause
    return !!clause && ts.isNamedExports(clause) && clause.elements.length > 0 && clause.elements.every(e => e.isTypeOnly)
  }
  const clause = node.importClause
  if (!clause) return false // `import './x.css'` runs the module
  if (clause.isTypeOnly) return true
  if (clause.name) return false
  const bindings = clause.namedBindings
  return !!bindings && ts.isNamedImports(bindings) && bindings.elements.length > 0 && bindings.elements.every(e => e.isTypeOnly)
}

export interface ModuleImports {
  /** Specifiers a value is imported from, as written. */
  values: string[]
  /** `import('...')` specifiers. */
  lazy: string[]
}

export function importsOf(file: string): ModuleImports {
  const text = readFileSync(file, 'utf8')
  const source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, file.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS)
  const values: string[] = []
  const lazy: string[] = []
  const visit = (node: ts.Node): void => {
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
      if (!isTypeOnly(node)) values.push(node.moduleSpecifier.text)
    } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
      const arg = node.arguments[0]
      if (arg && ts.isStringLiteral(arg)) lazy.push(arg.text)
    }
    ts.forEachChild(node, visit)
  }
  visit(source)
  return { values, lazy }
}

export interface ClientGraph {
  /** src-relative path -> the src-relative path that first imported it (null for an entry). */
  files: Map<string, string | null>
  /** package specifier -> the src-relative files that import a value from it. */
  packages: Map<string, string[]>
  /** The files of the graph that import a value from `file` (src-relative). */
  importersOf(file: string): string[]
  /** The chain of importers from `file` back to an entry, for a failure message. */
  why(file: string): string
}

const rel = (abs: string) => path.relative(SRC, abs).split(path.sep).join('/')

/** The static value-import closure of `entries` (src-relative paths). */
export function clientGraph(entries: string[]): ClientGraph {
  const files = new Map<string, string | null>()
  const packages = new Map<string, string[]>()
  const edges = new Map<string, string[]>()
  const queue: Array<[string, string | null]> = entries.map(e => [path.join(SRC, e), null])
  while (queue.length) {
    const [abs, parent] = queue.shift()!
    const key = rel(abs)
    if (files.has(key)) continue
    files.set(key, parent)
    if (!/\.(ts|tsx|js|mjs)$/.test(abs)) continue
    const targets: string[] = []
    edges.set(key, targets)
    for (const spec of importsOf(abs).values) {
      const target = resolveSpecifier(abs, spec)
      if (target) {
        targets.push(rel(target))
        queue.push([target, key])
      } else if (!spec.startsWith('.') && !spec.startsWith('@/')) {
        packages.set(spec, [...(packages.get(spec) ?? []), key])
      }
    }
  }
  return {
    files,
    packages,
    importersOf(file) {
      return [...edges].filter(([, targets]) => targets.includes(file)).map(([from]) => from).sort()
    },
    why(file) {
      const chain: string[] = []
      for (let at: string | null | undefined = file; at; at = files.get(at)) chain.push(at)
      return chain.join(' <- ')
    },
  }
}
