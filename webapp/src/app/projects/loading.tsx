'use client'

import { usePathname } from 'next/navigation'
import {
  Bone, LoadingStatus, PageSkeleton, ProjectSettingsSkeleton, skeletonStyles as s,
} from '@/components/layout/AppLayout/RouteSkeleton'
import styles from './page.module.css'

/**
 * A prefetch stops at the first loading.tsx on the way down, so from outside /projects this
 * boundary also stands in for the pages below it: it draws the one being opened (the header's
 * Ops Config opens /projects/<id>/settings, the project menu /projects/new).
 */
export default function ProjectsLoading() {
  const pathname = usePathname() ?? ''
  if (pathname === '/projects/new' || /^\/projects\/[^/]+\/settings\/?$/.test(pathname)) {
    return <ProjectSettingsSkeleton />
  }
  if (pathname !== '/projects') return <PageSkeleton />
  return (
    <div className={styles.container} aria-busy="true">
      <LoadingStatus label="Loading the projects…" />
      <div className={styles.header}>
        <div className={styles.headerLeft}>
          <Bone width={20} height={20} />
          <Bone width={100} height={20} />
        </div>
        <div className={styles.headerActions}>
          <Bone width={28} height={28} />
          <Bone width={130} height={30} />
          <Bone width={120} height={30} />
        </div>
      </div>
      <div className={styles.grid}>
        {Array.from({ length: 6 }, (_, i) => (
          <div key={i} className={s.card}>
            <Bone width="60%" height={16} />
            <Bone width="45%" height={12} />
            <Bone width="35%" height={12} />
          </div>
        ))}
      </div>
    </div>
  )
}
