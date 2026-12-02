'use client'

import { usePathname } from 'next/navigation'
import { Bone, LoadingStatus, PageSkeleton, RowBones, skeletonStyles as s } from '@/components/layout/AppLayout/RouteSkeleton'
import styles from '@/components/settings/Settings.module.css'

/** Also the boundary of /settings/users (the header's Users link), which is a list, not tabs. */
export default function SettingsLoading() {
  const pathname = usePathname() ?? ''
  if (pathname !== '/settings') return <PageSkeleton label="Loading the users…" maxWidth={1320} />
  return (
    <div className={styles.page} aria-busy="true">
      <LoadingStatus label="Loading the settings…" />
      <Bone width={320} height={28} className={styles.pageTitle} />
      <Bone width="55%" height={14} className={s.gapBelow} />
      <div className={styles.tabBar}>
        {Array.from({ length: 8 }, (_, i) => (
          <span key={i} className={styles.tab}><Bone width={96} height={14} /></span>
        ))}
      </div>
      <div className={styles.section}>
        <div className={s.stack}>
          <div className={s.row}>
            <Bone width={160} height={18} />
            <span className={s.spacer} />
            <Bone width={120} height={30} />
          </div>
          <RowBones rows={5} height={44} />
        </div>
      </div>
    </div>
  )
}
