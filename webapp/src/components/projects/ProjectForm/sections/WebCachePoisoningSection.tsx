'use client'

import type { Project } from '@prisma/client'
import { Toggle } from '@/components/ui/Toggle/Toggle'
import { WikiInfoButton } from '@/components/ui/WikiInfoButton'
import styles from '../ProjectForm.module.css'

type FormData = Omit<Project, 'id' | 'userId' | 'createdAt' | 'updatedAt' | 'user'>

interface WebCachePoisoningSectionProps {
  data: FormData
  updateField: <K extends keyof FormData>(field: K, value: FormData[K]) => void
}

/** The agent's skill. The recon scanner's settings are in WebCachePoisonSection. */
export function WebCachePoisoningSection({ data, updateField }: WebCachePoisoningSectionProps) {
  const on = data.webCacheInputTestsEnabled ?? false

  return (
    <div className={styles.skillSettings}>
      <div className={styles.skillSettingsHead}>
        <p className={styles.sectionDescription}>
          Choose which sub-workflows the agent prompt carries. A block whose switch is off is left
          out of the prompt, and the agent is told not to use it.
        </p>
        <WikiInfoButton target="https://github.com/samugit83/redamon/wiki/Agent-Skills#web-cache-poisoning" title="Open Agent Skills wiki page" />
      </div>

      <h3 className={styles.subSectionTitle}>Impact (off by default)</h3>

      <div className={styles.toggleRow}>
        <div>
          <span className={styles.toggleLabel}>Send test values to caches</span>
          <p className={styles.toggleDescription}>
            Let the agent send harmless test values to shared caches, each on a private copy of a page that
            nobody else opens, after it has proven that the copy is separate. One rare case cannot be
            excluded: a menu or footer that the site keeps once for all pages may hold a test value for a
            short time, and real visitors would see it. It is built to lead to the right page, and the agent
            stops and tells you. Off: the agent only looks and names suspicions. Not used in stealth mode or
            when the engagement forbids exploitation.
          </p>
          {on && (
            <p className={`${styles.fieldHint} ${styles.fieldHintCaution}`}>
              Tell the owner of the site before you use this on a live system.
            </p>
          )}
        </div>
        <Toggle
          checked={on}
          onChange={(checked) => updateField('webCacheInputTestsEnabled', checked)}
          aria-label="Send test values to caches"
        />
      </div>
    </div>
  )
}
