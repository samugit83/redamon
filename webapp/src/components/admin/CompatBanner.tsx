'use client'

import { useContext, useEffect } from 'react'
import { ShieldAlert, KeyRound } from 'lucide-react'
import { GuardedLink as Link } from '@/components/GuardedLink'
import { AuthContext } from '@/providers/authContext'
import type { AdminNotices } from '@/providers/AuthProvider'
import { LEGACY_GRANTS_CHANGED_EVENT, LEGACY_REVIEW_ANCHOR, plural } from './updateNotes'
import { RootBanner } from './RootBanner'
import { RootTransferBanner } from './RootTransferBanner'
import styles from './AdminNotices.module.css'

/** Red while the escape hatch is on (HD-30): it reopens shared tools, so admins must not forget it. */
export function CompatBanner() {
  return (
    <div role="status" aria-label="Compatibility mode is on" className={`${styles.banner} ${styles.compat}`}>
      <ShieldAlert size={14} className={styles.icon} aria-hidden />
      <span>
        <strong>Compatibility mode is on.</strong> REDAMON_SHARED_TOOLS_COMPAT gives every account created before the
        upgrade the shared tools without a grant; every use is audited. Turn it off in .env once nobody needs it.
      </span>
    </div>
  )
}

export function LegacyReviewBanner({ pending }: { pending: number }) {
  return (
    <div role="status" aria-label="Legacy access waits for review" className={`${styles.banner} ${styles.review}`}>
      <KeyRound size={14} className={styles.icon} aria-hidden />
      <span>
        {plural(pending, 'legacy grant from the previous version waits', 'legacy grants from the previous version wait')}{' '}
        for your review.{' '}
        <Link href={`/settings/users#${LEGACY_REVIEW_ANCHOR}`} className={styles.bannerLink}>Review on the Users page</Link>
      </span>
    </div>
  )
}

/** Red: whoever holds the private half can put code on this server that runs with full access to it. */
export function CoreDevKeyBanner({ keyIds }: { keyIds: readonly string[] }) {
  return (
    <div role="status" aria-label="A development key is trusted" className={`${styles.banner} ${styles.compat}`}>
      <ShieldAlert size={14} className={styles.icon} aria-hidden />
      <span>
        <strong>This RedAmon trusts {keyIds.length === 1 ? 'the development key' : 'the development keys'} {keyIds.join(', ')}.</strong>{' '}
        Whoever holds {keyIds.length === 1 ? 'it' : 'one of them'} can take over this server with a Core plugin. Remove
        REDAMON_CORE_DEV_KEYS from .env once the development is done.
      </span>
    </div>
  )
}

interface AdminBannersProps {
  /** The signed-in account is an administrator account (Root or an admin): the banners are theirs. */
  adminAccount: boolean
  /** AuthProvider's `user.rbac`, as the header passes it: the banners keep no copy of their own. */
  rbac: AdminNotices | undefined
  pathname: string
}

/**
 * The header's banner slot: admins only, from /api/auth/me's `rbac` block. No banner blocks
 * anything; the Root one (step 2.5) shows while Root is unconfirmed or missing, and the Root
 * transfer one (step 2.6, identity switch on) while an offer waits for Root or its recipient. A
 * decision on the Users page fires LEGACY_GRANTS_CHANGED_EVENT, and the session is read again then,
 * through AuthProvider, so every reader of the count sees the new one (SHELL-17).
 */
export function AdminBanners({ adminAccount, rbac: notices, pathname }: AdminBannersProps) {
  // The context itself, not useAuth(): the banners also render alone, outside an AuthProvider.
  const refresh = useContext(AuthContext)?.refresh

  useEffect(() => {
    if (!adminAccount || !refresh) return
    // AuthProvider's read keeps what it showed when it fails, and drops an answer a newer read overtook.
    const reread = () => { void refresh() }
    window.addEventListener(LEGACY_GRANTS_CHANGED_EVENT, reread)
    return () => window.removeEventListener(LEGACY_GRANTS_CHANGED_EVENT, reread)
  }, [adminAccount, refresh])

  if (!adminAccount || !notices) return null
  const pending = notices.legacyGrantsPending ?? 0
  const showReview = pending > 0 && pathname !== '/settings/users'
  const showRoot = notices.root === null || (notices.root !== undefined && !notices.root.confirmed)
  const transfers = notices.identity === true
  const { coreDevKeys } = notices
  if (!notices.compat && !coreDevKeys && !showReview && !showRoot && !transfers) return null
  return (
    <div className={styles.slot}>
      {notices.compat && <CompatBanner />}
      {coreDevKeys && <CoreDevKeyBanner keyIds={coreDevKeys} />}
      {showRoot && <RootBanner root={notices.root} />}
      {transfers && <RootTransferBanner />}
      {showReview && <LegacyReviewBanner pending={pending} />}
    </div>
  )
}
