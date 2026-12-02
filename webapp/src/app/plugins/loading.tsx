'use client'

import { usePathname } from 'next/navigation'
import { LoadingStatus, PageSkeleton } from '@/components/layout/AppLayout/RouteSkeleton'
import styles from './page.module.css'

/**
 * Static: no plugin, catalog or access data. A plugin's own page decides on the server who may
 * open it (`[pluginId]/[[...screen]]/page.tsx`), below this boundary, so that check still runs on
 * every navigation; this only fills the wait for its answer.
 */
export default function PluginsLoading() {
  const pathname = usePathname() ?? ''
  if (pathname !== '/plugins') return <PageSkeleton label="Loading the plugin…" maxWidth={1100} />
  // The catalog page's own first frame (PluginsPageClient while /api/plugins loads), so the
  // page replaces it without a jump.
  return (
    <div className={styles.page} aria-busy="true">
      <LoadingStatus label="Loading the plugins…" />
      <div className="skeleton skeletonTitle" />
      <div className={styles.grid}>
        {[0, 1, 2].map((i) => <div key={i} className="skeleton skeletonCard" />)}
      </div>
    </div>
  )
}
