/**
 * Print, as JSON, everything a Core plugin can use of src/lib/coreHooks: the TypeScript half of
 * core_hooks/contract.snapshot.json, which tooling/scripts/core_hooks_snapshot.py writes.
 *
 *   node scripts/core-hooks-surface.mjs
 *
 * {file: {entry: declaration}}, one entry per name, member and parameter, so a comparison can tell
 * an addition from a change. An optional one is `? <type>`. Comments are left out.
 */
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'

const LIB = join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'lib')
const HOOKS = join(LIB, 'coreHooks')

/** The core types the contract names, and the list each is made from: a value taken out of the
 *  list breaks a plugin that uses it as much as a change in coreHooks does. */
const NAMED_LISTS = {
  McpScope: ['@/lib/mcpAuth', 'MCP_SCOPES'],
  ProjectLevel: ['@/lib/authz/permissions', 'PROJECT_LEVELS'],
}

function listOf(type, from, name) {
  const [module, list] = NAMED_LISTS[type] ?? []
  if (module !== from) throw new Error(`${name}: add ${type} of ${from} to NAMED_LISTS, or a change of it goes unseen`)
  const path = join(LIB, `${from.slice('@/lib/'.length)}.ts`)
  const file = ts.createSourceFile(path, readFileSync(path, 'utf8'), ts.ScriptTarget.ES2022, true)
  const declared = file.statements.filter(ts.isVariableStatement).flatMap((s) => [...s.declarationList.declarations])
    .find((d) => d.name.getText(file) === list)?.initializer
  const items = declared && ts.isAsExpression(declared) && ts.isArrayLiteralExpression(declared.expression)
    ? declared.expression.elements : []
  if (items.length === 0 || !items.every(ts.isStringLiteral)) throw new Error(`${name}: ${list} of ${from} is not a list of texts`)
  return Object.fromEntries([[type, 'list'], ...items.map((i) => [`${type}.${i.text}`, 'item'])])
}

function entriesOf(source, name) {
  const { outputText, diagnostics } = ts.transpileDeclaration(source, {
    fileName: name, reportDiagnostics: true,
    compilerOptions: { removeComments: true, target: ts.ScriptTarget.ES2022 },
  })
  if (diagnostics.length > 0) {
    // An inferred type is not in the file, so its change would go unseen.
    throw new Error(`${name}: ${diagnostics.map((d) => ts.flattenDiagnosticMessageText(d.messageText, ' ')).join('; ')}`)
  }
  const file = ts.createSourceFile(name, outputText, ts.ScriptTarget.ES2022, true)
  const text = (node) => node.getText(file).replace(/\s+/g, ' ')
  const typed = (node) => `${node.questionToken ? '? ' : ''}${node.dotDotDotToken ? '...' : ''}${node.type ? text(node.type) : ''}`
  const out = {}

  const generics = (node) => node.typeParameters?.length ? `<${node.typeParameters.map(text).join(', ')}>` : ''

  function callable(name, node) {
    let entry = name
    for (let n = 2; entry in out; n++) entry = `${name}~${n}` // an overload
    out[entry] = `${node.questionToken ? '? ' : ''}${generics(node)}() => ${node.type ? text(node.type) : 'void'}`
    node.parameters.forEach((p, i) => { out[`${entry}(${text(p.name)})`] = `${typed(p)} #${i}` })
  }

  for (const node of file.statements) {
    if (ts.isImportDeclaration(node) && node.moduleSpecifier.text.startsWith('@/')) {
      for (const { name: id } of node.importClause.namedBindings.elements) Object.assign(out, listOf(text(id), node.moduleSpecifier.text, name))
      continue
    }
    if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node) && !node.moduleSpecifier && !node.exportClause?.elements.length) continue
    if (ts.isVariableStatement(node)) {
      for (const { name: id, type, initializer } of node.declarationList.declarations) {
        const tuple = type && ts.isTypeOperatorNode(type) && ts.isTupleTypeNode(type.type) ? type.type.elements : null
        out[text(id)] = tuple ? 'list' : text(type ?? initializer)
        tuple?.forEach((item) => { out[`${text(id)}.${item.literal?.text ?? text(item)}`] = 'item' })
      }
    } else if (ts.isTypeAliasDeclaration(node)) {
      out[text(node.name)] = `type${generics(node)} = ${text(node.type)}`
    } else if (ts.isFunctionDeclaration(node)) {
      callable(text(node.name), node)
    } else if (ts.isInterfaceDeclaration(node) || ts.isClassDeclaration(node)) {
      const own = text(node.name)
      const kind = ts.isClassDeclaration(node) ? 'class' : 'interface'
      out[own] = [kind + generics(node), ...(node.heritageClauses ?? []).map(text)].join(' ')
      for (const member of node.members) {
        // The core builds the hooks objects, and a private member is nobody else's.
        if (ts.isConstructorDeclaration(member) || member.name && ts.isPrivateIdentifier(member.name)) continue
        if (!member.name) {
          // An index, call or construct signature: its text is all it has.
          out[`${own}.${text(member)}`] = 'signature'
          continue
        }
        const entry = `${own}.${text(member.name)}`
        if (ts.isMethodDeclaration(member) || ts.isMethodSignature(member)) callable(entry, member)
        else out[entry] = typed(member)
      }
    } else {
      throw new Error(`${name}: can't describe ${text(node).slice(0, 80)}`)
    }
  }
  return out
}

export function surface(folder = HOOKS) {
  const files = readdirSync(folder).filter((f) => /\.tsx?$/.test(f) && !/\.test\.tsx?$/.test(f) && f !== 'version.ts').sort()
  return Object.fromEntries(files.map((f) => [f.replace(/\.tsx?$/, ''), entriesOf(readFileSync(join(folder, f), 'utf8'), f)]))
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.stdout.write(`${JSON.stringify(surface(), null, 2)}\n`)
}
