import { Bone, LoadingStatus, RowBones, skeletonStyles as s } from '@/components/layout/AppLayout/RouteSkeleton'
import styles from './page.module.css'

export default function CypherFixLoading() {
  return (
    <div className={styles.page} aria-busy="true">
      <LoadingStatus label="Loading CypherFix…" />
      <div className={s.strip}>
        <Bone width={18} height={18} />
        <Bone width={180} height={18} />
        <span className={s.spacer} />
        <Bone width={110} height={28} />
        <Bone width={28} height={28} />
      </div>
      <div className={`${s.strip} ${s.stripMuted}`}>
        {Array.from({ length: 4 }, (_, i) => <Bone key={i} width={120} height={26} />)}
      </div>
      <div className={s.listBody}>
        <RowBones rows={8} height={40} />
      </div>
    </div>
  )
}
