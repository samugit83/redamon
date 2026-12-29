import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'

/** A vault master key of this test's own, with REDAMON_VAULT_KEY naming it. `remove` puts both back. */
export function makeVaultKey(): { file: string; replace: () => void; remove: () => void } {
  const before = process.env.REDAMON_VAULT_KEY
  const dir = mkdtempSync(path.join(tmpdir(), 'vault-key-'))
  const file = path.join(dir, 'redamon_vault.key')
  const replace = () => writeFileSync(file, `${randomBytes(32).toString('hex')}\n`, { mode: 0o600 })
  replace()
  process.env.REDAMON_VAULT_KEY = file
  return {
    file,
    replace,
    remove: () => {
      rmSync(dir, { recursive: true, force: true })
      if (before === undefined) delete process.env.REDAMON_VAULT_KEY
      else process.env.REDAMON_VAULT_KEY = before
    },
  }
}
