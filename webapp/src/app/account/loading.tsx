import { Bone, LoadingStatus, RowBones } from '@/components/layout/AppLayout/RouteSkeleton'
import styles from './page.module.css'

export default function AccountLoading() {
  return (
    <main className={styles.page} aria-busy="true">
      <LoadingStatus label="Loading your account…" />
      <div className={styles.header}>
        <Bone width={160} height={24} />
        <Bone width="60%" height={14} />
      </div>
      {[3, 4, 3].map((rows, i) => (
        <section key={i} className={styles.section}>
          <Bone width={140} height={16} />
          <RowBones rows={rows} height={30} />
        </section>
      ))}
    </main>
  )
}
