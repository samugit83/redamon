'use client'

import { memo } from 'react'
import { AlertTriangle, Link, Terminal } from 'lucide-react'
import { ExternalLink } from '@/components/ui'
import { capecToUrl, cveToUrl, cweToUrl } from '@/lib/url-utils'
import { affectedAssetLabels, affectedAssetTotal, type Remediation } from '@/lib/cypherfix-types'
import styles from './RemediationDetail.module.css'

interface EvidenceSectionProps {
  remediation: Remediation
}

export const EvidenceSection = memo(function EvidenceSection({ remediation }: EvidenceSectionProps) {
  const assets = affectedAssetLabels(remediation.affectedAssets)
  const total = affectedAssetTotal(remediation)

  return (
    <div className={styles.section}>
      <h4 className={styles.sectionTitle}>
        <AlertTriangle size={14} />
        Evidence
      </h4>

      {/* Affected Assets */}
      {assets.length > 0 && (
        <div className={styles.subsection}>
          <h5 className={styles.subsectionTitle}>
            <Link size={12} />
            {total > assets.length
              ? `Affected Assets (${total}), showing ${assets.length}`
              : `Affected Assets (${total})`}
          </h5>
          <div className={styles.assetList}>
            {assets.map((asset, i) => (
              <div key={i} className={styles.assetItem}>
                <span className={styles.assetName}>{asset}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* CVE/CWE/CAPEC */}
      {(remediation.cveIds.length > 0 || remediation.cweIds.length > 0) && (
        <div className={styles.subsection}>
          <h5 className={styles.subsectionTitle}>Identifiers</h5>
          <div className={styles.identifiers}>
            {remediation.cveIds.map(id => (
              <span key={id} className={styles.cveTag}><ExternalLink href={cveToUrl(id)}>{id}</ExternalLink></span>
            ))}
            {remediation.cweIds.map(id => (
              <span key={id} className={styles.cweTag}><ExternalLink href={cweToUrl(id)}>{id}</ExternalLink></span>
            ))}
            {remediation.capecIds.map(id => (
              <span key={id} className={styles.capecTag}><ExternalLink href={capecToUrl(id)}>{id}</ExternalLink></span>
            ))}
          </div>
        </div>
      )}

      {/* Raw Evidence */}
      {remediation.evidence && (
        <div className={styles.subsection}>
          <h5 className={styles.subsectionTitle}>
            <Terminal size={12} />
            Raw Evidence
          </h5>
          <pre className={styles.evidenceBlock}>{remediation.evidence}</pre>
        </div>
      )}

      {/* Attack Chain Path */}
      {remediation.attackChainPath && (
        <div className={styles.subsection}>
          <h5 className={styles.subsectionTitle}>Attack Chain Path</h5>
          <pre className={styles.evidenceBlock}>{remediation.attackChainPath}</pre>
        </div>
      )}
    </div>
  )
})
