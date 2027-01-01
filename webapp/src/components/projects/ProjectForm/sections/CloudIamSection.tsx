'use client'

import type { Project } from '@prisma/client'
import { Toggle } from '@/components/ui/Toggle/Toggle'
import { WikiInfoButton } from '@/components/ui/WikiInfoButton'
import styles from '../ProjectForm.module.css'

type FormData = Omit<Project, 'id' | 'userId' | 'createdAt' | 'updatedAt' | 'user'>

interface CloudIamSectionProps {
  data: FormData
  updateField: <K extends keyof FormData>(field: K, value: FormData[K]) => void
}

export function CloudIamSection({ data, updateField }: CloudIamSectionProps) {
  const on = data.cloudIamMutationEnabled ?? false

  return (
    <div className={styles.skillSettings}>
      <div className={styles.skillSettingsHead}>
        <p className={styles.sectionDescription}>
          Choose which sub-workflows the agent prompt carries. A block whose switch is off is left
          out of the prompt, and the agent is told not to use it.
        </p>
        <WikiInfoButton target="https://github.com/samugit83/redamon/wiki/Agent-Skills#cloud-iam" title="Open Agent Skills wiki page" />
      </div>

      <h3 className={styles.subSectionTitle}>Impact (off by default)</h3>

      <div className={styles.toggleRow}>
        <div>
          <span className={styles.toggleLabel}>Create one test object in the cloud account</span>
          <p className={styles.toggleDescription}>
            Let the agent create one harmless object of its own in the cloud account you name, read
            it back and delete it, to show that changes really get through: a policy attached to
            nothing (AWS), a disabled custom role without rights (Google), a role definition
            assigned to nobody (Azure). It never gives an identity more rights, never makes a key or
            a login, never passes a role. Google keeps the name of the deleted role for up to 44
            days, and the log of the owner shows both steps. If the object cannot be deleted, the
            agent stops and tells you its name. Off: the agent only reads and simulates. Not used in
            stealth mode or when the engagement forbids exploitation.
          </p>
          {on && (
            <p className={`${styles.fieldHint} ${styles.fieldHintCaution}`}>
              Tell the owner of the cloud account before you use this.
            </p>
          )}
        </div>
        <Toggle
          checked={on}
          onChange={(checked) => updateField('cloudIamMutationEnabled', checked)}
          aria-label="Create one test object in the cloud account"
        />
      </div>
    </div>
  )
}
