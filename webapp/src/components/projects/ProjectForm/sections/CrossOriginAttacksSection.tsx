'use client'

import type { Project } from '@prisma/client'
import { Toggle } from '@/components/ui/Toggle/Toggle'
import { WikiInfoButton } from '@/components/ui/WikiInfoButton'
import styles from '../ProjectForm.module.css'

type FormData = Omit<Project, 'id' | 'userId' | 'createdAt' | 'updatedAt' | 'user'>

interface CrossOriginAttacksSectionProps {
  data: FormData
  updateField: <K extends keyof FormData>(field: K, value: FormData[K]) => void
}

export function CrossOriginAttacksSection({ data, updateField }: CrossOriginAttacksSectionProps) {
  const on = data.crossOriginStateChangeEnabled ?? false

  return (
    <div className={styles.skillSettings}>
      <div className={styles.skillSettingsHead}>
        <p className={styles.sectionDescription}>
          Choose which sub-workflows the agent prompt carries. A block whose switch is off is left
          out of the prompt, and the agent is told not to use it.
        </p>
        <WikiInfoButton target="https://github.com/samugit83/redamon/wiki/Agent-Skills#cross-origin-attacks" title="Open Agent Skills wiki page" />
      </div>

      <h3 className={styles.subSectionTitle}>Impact (off by default)</h3>

      <div className={styles.toggleRow}>
        <div>
          <span className={styles.toggleLabel}>Changes sent from another site</span>
          <p className={styles.toggleDescription}>
            Let the agent prove a forged request: a page of another site, which exists only in the
            browser of the agent, changes one harmless text value of your second test account (a
            nickname, a note), and the agent puts the old value back with the form of the page. It
            needs two test accounts of yours. Payments, orders, deletions, messages, e-mail
            addresses and passwords are never touched. Off: the agent stops the form inside its
            browser and names a suspicion. Not used in stealth mode or when the engagement forbids
            exploitation.
          </p>
          {on && (
            <p className={`${styles.fieldHint} ${styles.fieldHintCaution}`}>
              Use test accounts only. If a run is cut off, look at the value it changed.
            </p>
          )}
        </div>
        <Toggle
          checked={on}
          onChange={(checked) => updateField('crossOriginStateChangeEnabled', checked)}
          aria-label="Changes sent from another site"
        />
      </div>
    </div>
  )
}
