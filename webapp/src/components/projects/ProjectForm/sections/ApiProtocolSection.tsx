'use client'

import type { Project } from '@prisma/client'
import { Toggle } from '@/components/ui/Toggle/Toggle'
import { WikiInfoButton } from '@/components/ui/WikiInfoButton'
import styles from '../ProjectForm.module.css'

type FormData = Omit<Project, 'id' | 'userId' | 'createdAt' | 'updatedAt' | 'user'>

interface ApiProtocolSectionProps {
  data: FormData
  updateField: <K extends keyof FormData>(field: K, value: FormData[K]) => void
}

export function ApiProtocolSection({ data, updateField }: ApiProtocolSectionProps) {
  const on = data.apiProtocolStateChangeEnabled ?? false

  return (
    <div className={styles.skillSettings}>
      <div className={styles.skillSettingsHead}>
        <p className={styles.sectionDescription}>
          Choose which sub-workflows the agent prompt carries. A block whose switch is off is left
          out of the prompt, and the agent is told not to use it.
        </p>
        <WikiInfoButton target="https://github.com/samugit83/redamon/wiki/Agent-Skills#api-protocol-attacks" title="Open Agent Skills wiki page" />
      </div>

      <h3 className={styles.subSectionTitle}>Impact (off by default)</h3>

      <div className={styles.toggleRow}>
        <div>
          <span className={styles.toggleLabel}>Make real changes on test objects</span>
          <p className={styles.toggleDescription}>
            Let the agent change one harmless value of its own test account through a function that only
            administrators should have, send one webhook message with an effect, or send a real delivery
            about its own object again. It puts the value back. Off: the agent may still run such a function
            once with the value that is already there. The value stays the same, but the call is real and
            can leave a line in the history. It then sends no webhook message that could start a build, a
            deployment, a payment, an order or an e-mail. In stealth mode, or when the engagement forbids
            exploitation, it does none of this.
          </p>
          {on && (
            <p className={`${styles.fieldHint} ${styles.fieldHintCaution}`}>
              The agent changes real values of the test account and puts them back. A webhook can start
              builds or messages.
            </p>
          )}
        </div>
        <Toggle
          checked={on}
          onChange={(checked) => updateField('apiProtocolStateChangeEnabled', checked)}
          aria-label="Make real changes on test objects"
        />
      </div>
    </div>
  )
}
