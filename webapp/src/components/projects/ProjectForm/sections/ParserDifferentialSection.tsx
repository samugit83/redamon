'use client'

import type { Project } from '@prisma/client'
import { Toggle } from '@/components/ui/Toggle/Toggle'
import { WikiInfoButton } from '@/components/ui/WikiInfoButton'
import styles from '../ProjectForm.module.css'

type FormData = Omit<Project, 'id' | 'userId' | 'createdAt' | 'updatedAt' | 'user'>

interface ParserDifferentialSectionProps {
  data: FormData
  updateField: <K extends keyof FormData>(field: K, value: FormData[K]) => void
}

export function ParserDifferentialSection({ data, updateField }: ParserDifferentialSectionProps) {
  const on = data.parserDifferentialStateChangeEnabled ?? false

  return (
    <div className={styles.skillSettings}>
      <div className={styles.skillSettingsHead}>
        <p className={styles.sectionDescription}>
          Choose which sub-workflows the agent prompt carries. A block whose switch is off is left
          out of the prompt, and the agent is told not to use it.
        </p>
        <WikiInfoButton target="https://github.com/samugit83/redamon/wiki/Agent-Skills#parser-differentials" title="Open Agent Skills wiki page" />
      </div>

      <h3 className={styles.subSectionTitle}>Impact (off by default)</h3>

      <div className={styles.toggleRow}>
        <div>
          <span className={styles.toggleLabel}>Create test accounts</span>
          <p className={styles.toggleDescription}>
            Let the agent sign up at most two accounts with the addresses you give it, one of them
            with the same name in other letters, to show that two names open one account. It signs
            in with both, changes nothing in them, and lists them at the end for you to delete. Off:
            it only compares how pages read a name. In stealth mode, or when the engagement forbids
            exploitation, it does none of this.
          </p>
          {on && (
            <p className={`${styles.fieldHint} ${styles.fieldHintCaution}`}>
              Two new accounts can stay in the application until you delete them. Give the agent
              addresses of your own.
            </p>
          )}
        </div>
        <Toggle
          checked={on}
          onChange={(checked) => updateField('parserDifferentialStateChangeEnabled', checked)}
          aria-label="Create test accounts"
        />
      </div>
    </div>
  )
}
