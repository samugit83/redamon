import type { CSSProperties, ReactNode } from 'react'
import styles from './RouteSkeleton.module.css'

/**
 * The pieces every loading.tsx under app/ is built from. A skeleton holds no data and makes no
 * request: it stands in for the page while the server answers, inside the page's own frame.
 */

export function Bone({ width = '100%', height = 12, radius, className }: {
  width?: CSSProperties['width']
  height?: CSSProperties['height']
  radius?: CSSProperties['borderRadius']
  className?: string
}) {
  return (
    <span
      aria-hidden="true"
      className={className ? `${styles.bone} ${className}` : styles.bone}
      style={{ width, height, borderRadius: radius }}
    />
  )
}

/** The words a screen reader hears while the skeleton is up. */
export function LoadingStatus({ label }: { label: string }) {
  return <span role="status" className={styles.srOnly}>{label}</span>
}

/** A title row: icon, title and, on the right, `actions` button-sized bones. */
export function HeaderBones({ titleWidth = 160, actions = 2 }: { titleWidth?: number; actions?: number }) {
  return (
    <div className={styles.row}>
      <Bone width={18} height={18} />
      <Bone width={titleWidth} height={18} />
      <span className={styles.spacer} />
      {Array.from({ length: actions }, (_, i) => <Bone key={i} width={96} height={28} />)}
    </div>
  )
}

export function RowBones({ rows, height = 14 }: { rows: number; height?: number }) {
  return (
    <div className={styles.stack}>
      {Array.from({ length: rows }, (_, i) => <Bone key={i} height={height} width={i % 3 === 2 ? '70%' : '100%'} />)}
    </div>
  )
}

export function PanelBones({ rows = 4, children }: { rows?: number; children?: ReactNode }) {
  return (
    <div className={styles.panel}>
      <Bone width={180} height={14} />
      {children ?? <RowBones rows={rows} />}
    </div>
  )
}

export function CardGridBones({ cards = 6 }: { cards?: number }) {
  return (
    <div className={styles.cardGrid}>
      {Array.from({ length: cards }, (_, i) => (
        <div key={i} className={styles.card}>
          <Bone width="60%" height={16} />
          <Bone width="40%" height={12} />
          <Bone width="80%" height={12} />
        </div>
      ))}
    </div>
  )
}

/** A page with no skeleton of its own: a title row and a panel of rows, `maxWidth` wide and centred. */
export function PageSkeleton({ label = 'Loading the page…', maxWidth }: { label?: string; maxWidth?: number }) {
  return (
    <div className={styles.page} style={maxWidth ? { width: '100%', maxWidth, margin: '0 auto' } : undefined} aria-busy="true">
      <LoadingStatus label={label} />
      <HeaderBones />
      <PanelBones rows={6} />
    </div>
  )
}

/** /projects/<id>/settings: the project form's header bar, tab row and first sections. */
export function ProjectSettingsSkeleton() {
  return (
    <div className={styles.fill} aria-busy="true">
      <LoadingStatus label="Loading the project settings…" />
      <div className={styles.formHeader}>
        <Bone width={180} height={20} />
        <span className={styles.spacer} />
        <Bone width={170} height={30} />
        <Bone width={110} height={30} />
        <Bone width={90} height={30} />
      </div>
      <div className={styles.formTabs}>
        {Array.from({ length: 7 }, (_, i) => <Bone key={i} width={110} height={30} />)}
      </div>
      <div className={styles.formBody}>
        <PanelBones rows={3} />
        <PanelBones rows={5} />
      </div>
    </div>
  )
}

export { styles as skeletonStyles }
