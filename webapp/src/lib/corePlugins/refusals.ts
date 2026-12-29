import { AccessKeyRefused } from '@/lib/plugins/access/pasteKey'
import { CatalogError } from '@/lib/plugins/catalog'
import { DistRepoError } from '@/lib/plugins/distRepo'
import { LifecycleError } from '@/lib/plugins/lifecycleCommon'
import { CorePackageError } from './coreCatalog'
import { DataDeletionFailed } from './dataDeletion'
import { CoreInstallRefused } from './install'
import { CoreOperationBusy } from './operation'
import { CoreRemovalRefused } from './removal'

/** Why a Core operation was refused, for Root: what to do, and never anything of an access key. */
export interface CoreRefusal {
  status: number
  code: string
  error: string
  details?: string[]
}

const KEY_STATUS: Partial<Record<AccessKeyRefused['code'], number>> = { not_checked: 502, vault_unavailable: 503 }

/** The answer to an error of the library, or null for one it did not mean: that is a 500. */
export function coreRefusal(e: unknown): CoreRefusal | null {
  if (e instanceof CoreInstallRefused) return refusal(409, e.code, e.message, e.details)
  if (e instanceof CoreRemovalRefused) return refusal(409, e.code, e.message, e.work)
  if (e instanceof CoreOperationBusy) return refusal(409, 'core_plugin_operation', e.message)
  if (e instanceof CorePackageError) return refusal(422, e.code, e.message, e.details)
  if (e instanceof AccessKeyRefused) return refusal(KEY_STATUS[e.code] ?? 422, `access_key_${e.code}`, e.message)
  if (e instanceof DistRepoError) return refusal(e.code === 'unknown' ? 502 : 422, `repository_${e.code}`, e.message)
  if (e instanceof CatalogError) return refusal(422, 'catalog_invalid', e.message)
  if (e instanceof LifecycleError) return refusal(e.status, e.code, e.message, e.details)
  if (e instanceof DataDeletionFailed) {
    console.error('[core-plugins] deleting the data of a plugin failed:', e.cause ?? e.left)
    return refusal(500, 'data_deletion_failed', `Not everything was deleted: ${e.left}. The plugin is still installed. Remove it again to delete the rest.`)
  }
  return null
}

const refusal = (status: number, code: string, error: string, details: string[] = []): CoreRefusal =>
  ({ status, code, error, ...(details.length > 0 ? { details } : {}) })
