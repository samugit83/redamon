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

const HOOKS = join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'lib', 'coreHooks')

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

  function callable(entry, node) {
    out[entry] = `() => ${node.type ? text(node.type) : 'void'}`
    node.parameters.forEach((p, i) => { out[`${entry}(${text(p.name)})`] = `${typed(p)} #${i}` })
  }

  for (const node of file.statements) {
    if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node) && !node.moduleSpecifier && !node.exportClause?.elements.length) continue
    if (ts.isVariableStatement(node)) {
      for (const { name: id, type, initializer } of node.declarationList.declarations) {
        const tuple = type && ts.isTypeOperatorNode(type) && ts.isTupleTypeNode(type.type) ? type.type.elements : null
        out[text(id)] = tuple ? 'list' : text(type ?? initializer)
        tuple?.forEach((item) => { out[`${text(id)}.${item.literal?.text ?? text(item)}`] = 'item' })
      }
    } else if (ts.isTypeAliasDeclaration(node)) {
      out[text(node.name)] = `type = ${text(node.type)}`
    } else if (ts.isFunctionDeclaration(node)) {
      callable(text(node.name), node)
    } else if (ts.isInterfaceDeclaration(node) || ts.isClassDeclaration(node)) {
      const own = text(node.name)
      const kind = ts.isClassDeclaration(node) ? 'class' : 'interface'
      out[own] = [kind, ...(node.heritageClauses ?? []).map(text)].join(' ')
      for (const member of node.members) {
        // The core builds the hooks objects, and a private member is nobody else's.
        if (ts.isConstructorDeclaration(member) || !member.name || ts.isPrivateIdentifier(member.name)) continue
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
