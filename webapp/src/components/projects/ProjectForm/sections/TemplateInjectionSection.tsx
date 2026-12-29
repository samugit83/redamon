'use client'

import { useId } from 'react'
import type { Project } from '@prisma/client'
import { Toggle } from '@/components/ui/Toggle/Toggle'
import { WikiInfoButton } from '@/components/ui/WikiInfoButton'
import styles from '../ProjectForm.module.css'

type FormData = Omit<Project, 'id' | 'userId' | 'createdAt' | 'updatedAt' | 'user'>

interface TemplateInjectionSectionProps {
  data: FormData
  updateField: <K extends keyof FormData>(field: K, value: FormData[K]) => void
}

export function TemplateInjectionSection({ data, updateField }: TemplateInjectionSectionProps) {
  const providerId = useId()
  const oobOn = data.templateInjectionOobCallbackEnabled ?? true

  return (
    <div className={styles.skillSettings}>
      <div className={styles.skillSettingsHead}>
        <p className={styles.sectionDescription}>
          Choose which sub-workflows the agent prompt carries. A block whose switch is off is left
          out of the prompt, and the agent is told not to use it.
        </p>
        <WikiInfoButton target="https://github.com/samugit83/redamon/wiki/Agent-Skills#template-injection" title="Open Agent Skills wiki page" />
      </div>

      <h3 className={styles.subSectionTitle}>Confirmation channels</h3>

      <div>
        <div className={styles.toggleRow}>
          <div>
            <span className={styles.toggleLabel}>Out-of-band callbacks</span>
            <p className={styles.toggleDescription}>
              For blind fields with no visible reaction, make the server look up a name on the OOB
              provider. No command is run. Turn it off when the rules of engagement forbid third-party
              callback services. Not used in stealth mode.
            </p>
          </div>
          <Toggle
            checked={oobOn}
            onChange={(checked) => updateField('templateInjectionOobCallbackEnabled', checked)}
            aria-label="Out-of-band callbacks"
          />
        </div>
      </div>

      {oobOn && (
        <div className={`${styles.fieldRow} ${styles.fieldRowHalf}`}>
          <div className={styles.fieldGroup}>
            <label className={styles.fieldLabel} htmlFor={providerId}>OOB provider</label>
            <input
              id={providerId}
              type="text"
              className="textInput"
              value={data.templateInjectionOobProvider ?? 'oast.fun'}
              onChange={(e) => updateField('templateInjectionOobProvider', e.target.value)}
              placeholder="oast.fun"
            />
            <span className={styles.fieldHint}>
              interactsh server used for the callbacks. Use your own server if oast.fun is blocked or
              not allowed. Empty means oast.fun.
            </span>
          </div>
        </div>
      )}

      <h3 className={styles.subSectionTitle}>Impact (off by default)</h3>

      <div>
        <div className={styles.toggleRow}>
          <div>
            <span className={styles.toggleLabel}>Stored template probes</span>
            <p className={styles.toggleDescription}>
              Let the agent save a test value in one field of its own account, look where it is rendered
              later, and put the old value back. Off: it only names the field.
            </p>
          </div>
          <Toggle
            checked={data.templateInjectionStoredProbesEnabled ?? false}
            onChange={(checked) => updateField('templateInjectionStoredProbesEnabled', checked)}
            aria-label="Stored template probes"
          />
        </div>

        <div className={styles.toggleRow}>
          <div>
            <span className={styles.toggleLabel}>Sandbox escape to command execution</span>
            <p className={styles.toggleDescription}>
              After evaluation is proven, let the agent run one harmless command (<code>id</code>) through
              the template engine as proof. Off: it stops at the engine name and a version. Never used
              when the engagement forbids exploitation.
            </p>
            <p className={`${styles.fieldHint} ${styles.fieldHintCaution}`}>
              Runs a command on the target. Turn it on only when the rules of engagement allow it.
            </p>
          </div>
          <Toggle
            checked={data.templateInjectionExecEnabled ?? false}
            onChange={(checked) => updateField('templateInjectionExecEnabled', checked)}
            aria-label="Sandbox escape to command execution"
          />
        </div>
      </div>
    </div>
  )
}
