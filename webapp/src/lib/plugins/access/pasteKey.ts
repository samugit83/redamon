import { writeAuditTx } from '@/lib/audit'
import { actorFields, type AuditActor } from '@/lib/auditActor'
import { auditedTransaction } from '@/lib/auditForward'
import prisma from '@/lib/prisma'
import { VaultError, readMasterKey } from '@/lib/vault/crypto'
import { now } from '../clock'
import { checkDistAccess } from '../distRepo'
import type { FetchDeps } from '../fetchRemote'
import { AccessKeyError, parseAccessKey, pluginIdOfRepository, type AccessKeyPart } from './accessKey'
import { insertAccessKey } from './keyStore'

/**
 * Storing a pasted access key: read strictly, checked against GitHub for every repository it names,
 * then encrypted. Nothing is stored unless every check answered, so a key on record is one that
 * worked, with an end date. A refusal says what to do and never repeats the key.
 */
export type AccessKeyRefusal = AccessKeyPart | 'other_plugin' | 'not_accepted' | 'no_end_date' | 'not_checked' | 'vault_unavailable'

export class AccessKeyRefused extends Error {
  constructor(
    readonly code: AccessKeyRefusal,
    message: string,
    /** For `not_checked` and `vault_unavailable`: why, as a code. */
    readonly reason?: string,
  ) {
    super(message)
    this.name = 'AccessKeyRefused'
  }
}

export interface StoredAccessKey {
  accessKeyId: string
  repositories: string[]
  endDate: Date
  /** The installed plugins that use it now. */
  pluginIds: string[]
}

function parse(accessKey: unknown) {
  try {
    return parseAccessKey(accessKey)
  } catch (e) {
    if (e instanceof AccessKeyError) throw new AccessKeyRefused(e.part, e.message)
    throw e
  }
}

/** Refused before GitHub is asked: a key that can't be encrypted here is never stored. */
function requireVault(): void {
  try {
    readMasterKey().fill(0)
  } catch (e) {
    if (e instanceof VaultError) throw new AccessKeyRefused('vault_unavailable', `This access key could not be stored. ${e.message}`, e.code)
    throw e
  }
}

export interface PastedKey {
  /** The plugin it was pasted for; the first one it names when nobody said. */
  pluginId?: string
  accessKey: unknown
  actor: AuditActor
}

/**
 * `admit` may refuse a key that works, by throwing, before anything is stored: it is given what the
 * key opens, and is the one caller outside this file that ever holds the token.
 */
export async function storeAccessKey(
  { pluginId: pastedFor, accessKey, actor }: PastedKey,
  deps: FetchDeps = {},
  admit: (repositories: readonly string[], credential: { token: string }) => Promise<void> = async () => {},
): Promise<StoredAccessKey> {
  const { repositories, token } = parse(accessKey)
  const pluginId = pastedFor ?? pluginIdOfRepository(repositories[0])
  if (!repositories.some((r) => pluginIdOfRepository(r) === pluginId)) {
    throw new AccessKeyRefused('other_plugin', `This access key doesn't open ${pluginId}: it is for ${repositories.map(pluginIdOfRepository).join(', ')}.`)
  }

  requireVault()

  const answers = await Promise.all(repositories.map((r) => checkDistAccess(r, { token }, deps)))
  const ends: Date[] = []
  let seenAt: Date | null = null
  for (const [i, answer] of answers.entries()) {
    if (answer.result === 'ended') {
      throw new AccessKeyRefused('not_accepted', `GitHub doesn't accept this access key for ${repositories[i]}. It may have ended or been withdrawn: ask whoever gave it to you for a new one.`)
    }
    if (answer.result === 'unknown') {
      throw new AccessKeyRefused('not_checked', `This access key could not be checked with GitHub (${answer.reason}), so it was not stored. Try again.`, answer.reason)
    }
    if (answer.endDate === null) {
      throw new AccessKeyRefused('no_end_date', 'This access key has no end date. RedAmon only takes keys that end: ask whoever gave it to you for one.')
    }
    ends.push(answer.endDate)
    if (answer.date && (seenAt === null || answer.date > seenAt)) seenAt = answer.date
  }
  const endDate = ends.reduce((a, b) => (a < b ? a : b))
  await admit(repositories, { token })

  const stored = await auditedTransaction(prisma, async (tx) => {
    const done = await insertAccessKey(tx, {
      pluginId, repositories, token, endDate, seenAt, checkedAt: now(), createdByUserId: actor.actorId,
    })
    await writeAuditTx(tx, {
      ...actorFields(actor),
      action: 'plugin.access_key_stored',
      targetType: 'plugin',
      targetId: pluginId,
      after: { repositories, endDate: endDate.toISOString(), plugins: done.pluginIds },
      source: 'admin',
    })
    return done
  })
  return { ...stored, repositories, endDate }
}
