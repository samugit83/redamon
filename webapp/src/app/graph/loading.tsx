import { Bone, LoadingStatus, skeletonStyles as s } from '@/components/layout/AppLayout/RouteSkeleton'
import styles from './page.module.css'

export default function GraphLoading() {
  return (
    <div className={styles.page} aria-busy="true">
      <LoadingStatus label="Loading the graph…" />
      <div className={s.graphToolbar}>
        <Bone width={160} height={28} />
        <Bone width={120} height={28} />
        <span className={s.spacer} />
        {Array.from({ length: 6 }, (_, i) => <Bone key={i} width={28} height={28} />)}
      </div>
      <div className={s.graphTabs}>
        {Array.from({ length: 5 }, (_, i) => <Bone key={i} width={84} height={18} />)}
      </div>
      <div className={styles.body}>
        <div className={styles.content} />
      </div>
      <div className={s.graphBottomBar}>
        <Bone width={60} height={20} />
        {Array.from({ length: 6 }, (_, i) => <Bone key={i} width={72} height={20} />)}
      </div>
    </div>
  )
}
