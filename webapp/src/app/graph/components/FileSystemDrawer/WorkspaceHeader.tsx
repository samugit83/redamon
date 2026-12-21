'use client'

import type { ReactNode } from 'react'
import { FolderOpen } from 'lucide-react'
import strip from '@/components/ui/BrandStrip/BrandStrip.module.css'
import styles from './FileSystemDrawer.module.css'

interface WorkspaceHeaderProps {
  /** The folder on screen, relative to the workspace root ('.' or '' for the root). */
  path: string
  projectName?: string | null
  /** Background jobs running now; the chip opens the Jobs tab. */
  runningJobs: number
  onShowJobs: () => void
  /** The drawer's wiki link and close button; the full-screen tab has neither. */
  actions?: ReactNode
  className?: string
}

/** The workspace path as the agent sees it. */
export function workspacePathLabel(path: string): string {
  const rel = path.replace(/^\.?\/*/, '').replace(/\/+$/, '')
  return rel ? `/workspace/${rel}` : '/workspace'
}

/**
 * The Agent Workspace's header: the AI Agent's world-map strip, the folder on screen, the project and
 * the jobs running. The same in the graph page's drawer and in the agent's full-screen tab.
 */
export function WorkspaceHeader({ path, projectName, runningJobs, onShowJobs, actions, className = '' }: WorkspaceHeaderProps) {
  const where = workspacePathLabel(path)
  return (
    <div className={`${strip.strip} ${styles.wsHeader} ${className}`}>
      <div className={styles.wsHeaderLeft}>
        <div className={strip.icon}>
          <FolderOpen size={16} aria-hidden="true" />
        </div>
        <div className={styles.wsHeaderText}>
          <h2 className={strip.title}>Agent Workspace</h2>
          <div className={`${strip.chips} ${styles.wsChips}`}>
            <span className={`${strip.chip} ${styles.wsPathChip}`} title={`Current folder: ${where}`}>{where}</span>
            {projectName && <span className={`${strip.chip} ${styles.wsProjectChip}`} title="Project">{projectName}</span>}
            {runningJobs > 0 && (
              <button type="button" className={strip.runChip} onClick={onShowJobs} title="Show the Jobs tab">
                <span className={strip.runDot} aria-hidden="true" />
                {runningJobs} {runningJobs === 1 ? 'job' : 'jobs'} running
              </button>
            )}
          </div>
        </div>
      </div>
      {actions && <div className={styles.wsHeaderActions}>{actions}</div>}
    </div>
  )
}
