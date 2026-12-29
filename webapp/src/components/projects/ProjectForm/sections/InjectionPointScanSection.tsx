'use client'

import { useState } from 'react'
import { ChevronDown, Play, Syringe } from 'lucide-react'
import { Toggle, WikiInfoButton } from '@/components/ui'
import type { Project } from '@prisma/client'
import styles from '../ProjectForm.module.css'
import { NodeInfoTooltip } from '../NodeInfoTooltip'

type FormData = Omit<Project, 'id' | 'userId' | 'createdAt' | 'updatedAt' | 'user'>

interface InjectionPointScanSectionProps {
  data: FormData
  updateField: <K extends keyof FormData>(field: K, value: FormData[K]) => void
  onRun?: () => void
  /** Opens AI Agent > Agent Skills, where the skills that prove the leads are turned on. */
  onOpenAgentSkills?: () => void
}

/** The steps that report input fields. Ffuf and Kiterunner find paths, not fields. */
const FIELD_SOURCES = [
  'katanaEnabled', 'hakrawlerEnabled', 'zapAjaxSpiderEnabled', 'jsluiceEnabled', 'gauEnabled',
  'paramspiderEnabled', 'arjunEnabled', 'openapiEnabled', 'jsReconEnabled',
] as const satisfies readonly (keyof FormData)[]

function hasFieldSource(data: FormData): boolean {
  return (data.scanModules ?? []).includes('resource_enum') && FIELD_SOURCES.some(key => !!data[key])
}

/**
 * Injection Point Scan: a GROUP 6 Phase A step over the input fields recon found.
 * The main switch labels them and writes SSRF leads for the agent, and sends nothing.
 */
export function InjectionPointScanSection({ data, updateField, onRun, onOpenAgentSkills }: InjectionPointScanSectionProps) {
  const [isOpen, setIsOpen] = useState(true)
  const enabled = !!data.injectionPointScanEnabled
  // Read as the agent reads it (get_enabled_builtin_skills): only a truthy value is on.
  const builtIn = (data.attackSkillConfig as { builtIn?: Record<string, unknown> } | null)?.builtIn ?? {}

  return (
    <div className={`${styles.section} ${styles.formSkin}`}>
      <div className={styles.sectionHeader} onClick={() => setIsOpen(!isOpen)}>
        <h2 className={styles.sectionTitle}>
          <Syringe size={16} />
          Injection Point Scan
          <NodeInfoTooltip section="InjectionPointScan" />
          <WikiInfoButton target="InjectionPointScan" />
          <span className={styles.badgePassive}>Passive</span>
        </h2>
        <div className={styles.sectionHeaderRight}>
          {onRun && enabled && (
            <button
              type="button"
              onClick={(e) => { e.stopPropagation(); onRun() }}
              className={styles.runPartialButton}
              title="Run Injection Point Scan"
            >
              <Play size={10} /> Run partial recon
            </button>
          )}
          <div onClick={(e) => e.stopPropagation()}>
            <Toggle
              checked={enabled}
              onChange={(checked) => updateField('injectionPointScanEnabled', checked ?? false)}
              aria-label="Enable Injection Point Scan"
            />
          </div>
          <ChevronDown size={16} className={`${styles.sectionIcon} ${isOpen ? styles.sectionIconOpen : ''}`} />
        </div>
      </div>

      {isOpen && (
        <div className={styles.sectionContent}>
          <p className={styles.sectionDescription}>
            Labels the input fields recon found and points out the ones the server may fetch. Sends no request.
          </p>

          {enabled && !hasFieldSource(data) && (
            <p className={`${styles.fieldHint} ${styles.fieldHintCaution}`} role="alert">
              Nothing finds input fields for this scan. Turn on a crawler.
            </p>
          )}

          {enabled && !builtIn.ssrf && (
            <p className={`${styles.fieldHint} ${styles.fieldHintCaution}`} role="alert">
              <strong>Half a cycle.</strong> Recon writes leads, but nothing confirms them: turn on SSRF in{' '}
              {onOpenAgentSkills ? (
                <button
                  type="button"
                  onClick={onOpenAgentSkills}
                  style={{ background: 'none', border: 0, padding: 0, color: 'var(--accent-primary)',
                           fontWeight: 500, cursor: 'pointer' }}
                >
                  AI Agent &gt; Agent Skills
                </button>
              ) : 'AI Agent > Agent Skills'}.
            </p>
          )}
        </div>
      )}
    </div>
  )
}
