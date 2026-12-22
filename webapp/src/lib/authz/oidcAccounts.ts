import type { Prisma } from '@prisma/client'
import { writeAuditTx } from '@/lib/audit'
import { auditedTransaction } from '@/lib/auditForward'
import prisma from '@/lib/prisma'
import { normalizeEmail } from './accountEmail'

interface IdentityClaims {
  iss: string
  sub: string
  email?: unknown
  email_verified?: unknown
  name?: unknown
}

const signInFields = { id: true, status: true, role: true, sessionVersion: true, mustChangePassword: true } as const

function existingIdentity(issuer: string, subject: string) {
  return prisma.oidcIdentity.findUnique({
    where: { issuer_subject: { issuer, subject } },
    select: { user: { select: signInFields } },
  })
}

function activeAccount(user: Prisma.UserGetPayload<{ select: typeof signInFields }> | undefined) {
  return user?.status === 'active' && !user.mustChangePassword ? user : null
}

export async function resolveOidcAccount(claims: IdentityClaims) {
  const { iss: issuer, sub: subject } = claims
  const existing = await existingIdentity(issuer, subject)
  if (existing) return activeAccount(existing.user)

  if (claims.email_verified !== true || typeof claims.email !== 'string') return null
  const email = normalizeEmail(claims.email.trim())
  if (email.length > 320 || !/^[^\s@]+@[^\s@]+$/.test(email)) return null
  const name = (typeof claims.name === 'string' ? claims.name.trim().slice(0, 200) : '') || email.slice(0, 200)

  try {
    return await auditedTransaction(prisma, async tx => {
      // Even a verified email is not proof that the IdP identity owns a local account.
      const matches = await tx.$queryRaw<{ id: string }[]>`
        SELECT id FROM users WHERE lower(email) = lower(${email}) LIMIT 1`
      if (matches.length) return null
      const user = await tx.user.create({
        data: { name, email, password: '', role: 'standard', status: 'active', oidcIdentity: { create: { issuer, subject } } },
        select: signInFields,
      })
      await writeAuditTx(tx, { actorId: user.id, targetType: 'user', targetId: user.id, action: 'user.oidc_provisioned' })
      return user
    })
  } catch (error) {
    if (typeof error === 'object' && error !== null && 'code' in error && error.code === 'P2002') {
      // Another callback may have created this identity. Never retry by looking up the email.
      return activeAccount((await existingIdentity(issuer, subject))?.user)
    }
    throw error
  }
}
