import { LoadingStatus } from '@/components/layout/AppLayout/RouteSkeleton'
import styles from './AgentTab.module.css'

/** The tab's own placeholder: the graph's skeleton (toolbar, tabs, bottom bar) is not this page. */
export default function AgentTabLoading() {
  return (
    <div className={styles.app} aria-busy="true">
      <LoadingStatus label="Loading the agent…" />
    </div>
  )
}
