import prisma from '@/lib/prisma'
import { DistRepoError, type DistCredential } from '../distRepo'
import { privateInstalls } from './installs'
import { keysFor, type StoredKey } from './keyStore'

/**
 * Reads a distribution repository with whichever stored key opens it: first the one its installed
 * plugin uses, then the newest. Without a stored key it is read as anybody could, so a repository that
 * is open to everyone needs none.
 */
export async function readWithStoredKey<T>(
  repository: string, read: (credential: DistCredential) => Promise<T>,
): Promise<{ value: T; key: StoredKey | null }> {
  const keys = await keysFor(repository)
  if (keys.length === 0) return { value: await read(null), key: null }
  const used = new Set((await privateInstalls(prisma, [repository])).map((i) => i.accessKeyId))
  keys.sort((a, b) => Number(used.has(b.id)) - Number(used.has(a.id)))
  let refused: unknown
  for (const key of keys) {
    try {
      return { value: await read({ accessKeyId: key.id }), key }
    } catch (e) {
      if (!(e instanceof DistRepoError && e.code === 'access_ended')) throw e
      refused = e
    }
  }
  throw refused
}
