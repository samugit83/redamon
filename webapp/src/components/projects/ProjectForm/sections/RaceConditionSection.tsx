'use client'

import type { Project } from '@prisma/client'
import { Toggle } from '@/components/ui/Toggle/Toggle'
import { WikiInfoButton } from '@/components/ui/WikiInfoButton'
import styles from '../ProjectForm.module.css'

type FormData = Omit<Project, 'id' | 'userId' | 'createdAt' | 'updatedAt' | 'user'>

interface RaceConditionSectionProps {
  data: FormData
  updateField: <K extends keyof FormData>(field: K, value: FormData[K]) => void
}

export function RaceConditionSection({ data, updateField }: RaceConditionSectionProps) {
  const on = data.raceConditionStateChangeEnabled ?? false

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
            <span className={styles.toggleLabel}>Race orders, payments and balances</span>
            <p className={styles.toggleDescription}>
              Let the agent send simultaneous orders, redemptions, refunds or transfers on your own test
              accounts to prove that a balance or voucher can be spent twice. Off: it races only what the test
              account can take back itself, such as a coupon on a cart, and reports the rest as suspected. Only
              for a system in test mode: a won race leaves wrong orders or balances that you must correct. Not
              used in stealth mode or when the engagement forbids exploitation.
            </p>
            {on && (
              <p className={`${styles.fieldHint} ${styles.fieldHintCaution}`}>
                A won race leaves wrong orders or balances on the target. Use a system in test mode and be
                ready to correct them.
              </p>
            )}
          </div>
          <Toggle
            checked={on}
            onChange={(checked) => updateField('raceConditionStateChangeEnabled', checked)}
            aria-label="Race orders, payments and balances"
          />
        </div>
      </div>
    </div>
  )
}
