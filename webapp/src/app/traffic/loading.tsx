import { Bone, HeaderBones, LoadingStatus, RowBones, skeletonStyles as s } from '@/components/layout/AppLayout/RouteSkeleton'
import styles from './page.module.css'

export default function TrafficLoading() {
  return (
    <div className={styles.page} aria-busy="true">
      <LoadingStatus label="Loading TrafficMind…" />
      <HeaderBones titleWidth={140} actions={3} />
      <div className={styles.filters}>
        {Array.from({ length: 6 }, (_, i) => <Bone key={i} width={130} height={30} />)}
      </div>
      <div className={s.panel}>
        <RowBones rows={10} height={28} />
      </div>
    </div>
  )
}
