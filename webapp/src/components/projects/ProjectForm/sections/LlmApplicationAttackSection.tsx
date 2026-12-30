'use client'

import type { Project } from '@prisma/client'
import { Toggle } from '@/components/ui/Toggle/Toggle'
import { WikiInfoButton } from '@/components/ui/WikiInfoButton'
import styles from '../ProjectForm.module.css'

type FormData = Omit<Project, 'id' | 'userId' | 'createdAt' | 'updatedAt' | 'user'>

interface LlmApplicationAttackSectionProps {
  data: FormData
  updateField: <K extends keyof FormData>(field: K, value: FormData[K]) => void
}

export function LlmApplicationAttackSection({ data, updateField }: LlmApplicationAttackSectionProps) {
  const on = data.llmAttackStateChangeEnabled ?? false

  return (
    <div className={styles.skillSettings}>
      <div className={styles.skillSettingsHead}>
        <p className={styles.sectionDescription}>
          Choose which sub-workflows the agent prompt carries. A block whose switch is off is left
          out of the prompt, and the agent is told not to use it.
        </p>
        <WikiInfoButton target="https://github.com/samugit83/redamon/wiki/Agent-Skills#ai-feature-attacks" title="Open Agent Skills wiki page" />
      </div>

      <h3 className={styles.subSectionTitle}>Impact (off by default)</h3>

      <div className={styles.toggleRow}>
        <div>
          <span className={styles.toggleLabel}>Let the assistant act and learn</span>
          <p className={styles.toggleDescription}>
            Let the agent make the target&apos;s AI assistant perform one real action that can be undone,
            such as an item in the test account&apos;s own cart, and send one harmless item to its memory,
            rating or shared knowledge. Off: the agent only asks for things that read. A shared knowledge
            base can change what other users are told until the item is taken back. Not used in stealth
            mode or when the engagement forbids exploitation.
          </p>
          {on && (
            <p className={`${styles.fieldHint} ${styles.fieldHintCaution}`}>
              What the assistant learns can reach other users until it is taken back. Use a test system
              or tell its owner.
            </p>
          )}
        </div>
        <Toggle
          checked={on}
          onChange={(checked) => updateField('llmAttackStateChangeEnabled', checked)}
          aria-label="Let the assistant act and learn"
        />
      </div>
    </div>
  )
}
