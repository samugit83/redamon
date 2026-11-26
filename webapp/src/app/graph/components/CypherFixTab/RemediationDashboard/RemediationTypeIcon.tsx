'use client'

import { memo } from 'react'
import { CircleHelp, Code, Eye, Package, Server, Settings, type LucideIcon } from 'lucide-react'
import {
  remediationTypeLabel,
  remediationTypeOf,
  type RemediationType,
} from '@/lib/cypherfix-types'

export const TYPE_ICONS: Record<RemediationType, LucideIcon> = {
  code_fix: Code,
  config_change: Settings,
  dependency_upgrade: Package,
  infrastructure: Server,
  manual_review: Eye,
}

/** Not the Code icon: an unknown type is not a code fix. */
export const OTHER_TYPE_ICON: LucideIcon = CircleHelp

interface RemediationTypeIconProps {
  /** The stored value, legacy names included. */
  type: string
  size?: number
  showLabel?: boolean
}

export const RemediationTypeIcon = memo(function RemediationTypeIcon({
  type,
  size = 14,
  showLabel = true,
}: RemediationTypeIconProps) {
  const known = remediationTypeOf(type)
  const Icon = known === 'other' ? OTHER_TYPE_ICON : TYPE_ICONS[known]
  const label = remediationTypeLabel(type)

  return (
    <span
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: '4px',
        fontSize: '11px',
        color: 'var(--text-secondary)',
      }}
    >
      <Icon size={size} />
      {showLabel && <span>{label}</span>}
    </span>
  )
})
