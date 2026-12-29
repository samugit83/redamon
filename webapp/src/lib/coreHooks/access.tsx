'use client'

/**
 * What a plugin's screens do when the access to it ends: the core's words, the core's rules. While the
 * plugin is locked it starts nothing new, and what it made stays readable. The server refuses a start
 * whatever a screen shows, so this only tells the person before they try.
 *
 * It works only inside a screen that the plugin added to a slot.
 */
import type { ReactElement, ReactNode } from 'react'
import { ScreenAccessBanner } from '@/components/corePlugins/access/AccessBanners'
import { AccessGate } from '@/components/corePlugins/access/AccessGate'
import { usePluginAccess } from '@/components/corePlugins/access/usePluginAccess'
import { usePluginScope } from '@/lib/corePlugins/pluginScope'

export interface PluginAccess {
  locked: boolean
  /** Why nothing starts, or null while it does. */
  reason: string | null
  /** Whether `action` can be done now, under the name the plugin's route gives it. Always true for
   *  what the manifest lists in `alwaysAvailable`, and for reading, exporting and deleting. */
  allows(action: string): boolean
}

/** For a screen that is laid out differently while the plugin is locked. A button takes PluginAccessGate. */
export function useCoreAccessState(): PluginAccess {
  return usePluginAccess(usePluginScope())
}

export interface PluginAccessGateProps {
  action: string
  children: ReactNode
}

/** Around the buttons and fields of one action: greyed, with the reason on hover, while it can't be done. */
export function PluginAccessGate({ action, children }: PluginAccessGateProps): ReactElement {
  return <AccessGate pluginId={usePluginScope()} action={action}>{children}</AccessGate>
}

/** What the reader is told about the access, where the plugin places it. Nothing, most of the time. */
export function PluginAccessBanner(): ReactElement | null {
  return <ScreenAccessBanner pluginId={usePluginScope()} />
}
