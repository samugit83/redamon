'use client'

import type { Project } from '@prisma/client'
import { Toggle } from '@/components/ui/Toggle/Toggle'
import { WikiInfoButton } from '@/components/ui/WikiInfoButton'
import styles from '../ProjectForm.module.css'

type FormData = Omit<Project, 'id' | 'userId' | 'createdAt' | 'updatedAt' | 'user'>

interface FederatedIdentitySectionProps {
  data: FormData
  updateField: <K extends keyof FormData>(field: K, value: FormData[K]) => void
}

export function FederatedIdentitySection({ data, updateField }: FederatedIdentitySectionProps) {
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
            <span className={styles.toggleLabel}>Create or link test accounts</span>
            <p className={styles.toggleDescription}>
              Lets the agent register accounts on the target with addresses you own, and link or unlink a
              sign-in provider on your test accounts. Needed for the account squatting test and for the
              linking-flow check. It leaves accounts behind that you must delete. When off, those tests are
              skipped and reported as not tested.
            </p>
          </div>
          <Toggle
            checked={data.federatedIdentityAccountChangesEnabled ?? false}
            onChange={(checked) => updateField('federatedIdentityAccountChangesEnabled', checked)}
            aria-label="Create or link test accounts"
          />
        </div>
      </div>
    </div>
  )
}
