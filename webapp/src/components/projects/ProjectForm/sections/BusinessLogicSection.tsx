'use client'

import type { Project } from '@prisma/client'
import { Toggle } from '@/components/ui/Toggle/Toggle'
import { WikiInfoButton } from '@/components/ui/WikiInfoButton'
import styles from '../ProjectForm.module.css'

type FormData = Omit<Project, 'id' | 'userId' | 'createdAt' | 'updatedAt' | 'user'>

interface BusinessLogicSectionProps {
  data: FormData
  updateField: <K extends keyof FormData>(field: K, value: FormData[K]) => void
}

export function BusinessLogicSection({ data, updateField }: BusinessLogicSectionProps) {
  const on = data.businessLogicStateChangeEnabled ?? false

  return (
    <div className={styles.skillSettings}>
      <div className={styles.skillSettingsHead}>
        <p className={styles.sectionDescription}>
          Choose which sub-workflows the agent prompt carries. A block whose switch is off is left
          out of the prompt, and the agent is told not to use it.
        </p>
        <WikiInfoButton target="https://github.com/samugit83/redamon/wiki/Agent-Skills" title="Open Agent Skills wiki page" />
      </div>

      <h3 className={styles.subSectionTitle}>Impact (off by default)</h3>

      <div>
        <div className={styles.toggleRow}>
          <div>
            <span className={styles.toggleLabel}>Complete value-changing actions</span>
            <p className={styles.toggleDescription}>
              Let the agent finish a checkout, payment, refund or reward on your own test order to prove the
              impact. Off: it stops at the last number before the order and reports the rest as suspected. Only
              for a shop in test mode: never give the agent a real card number. Not used in stealth mode or
              when the engagement forbids exploitation.
            </p>
            {on && (
              <p className={`${styles.fieldHint} ${styles.fieldHintCaution}`}>
                The agent will create orders and refunds on the target. Use a shop in test mode, name one test
                item, and be ready to reverse what is left.
              </p>
            )}
          </div>
          <Toggle
            checked={on}
            onChange={(checked) => updateField('businessLogicStateChangeEnabled', checked)}
            aria-label="Complete value-changing actions"
          />
        </div>
      </div>
    </div>
  )
}
