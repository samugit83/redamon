'use client'

/**
 * The plugin's own docs, from its own screens. `webapp/docTargets.ts` names the pages once:
 *
 *   export const PluginDocButton = pluginDocButton({ setup: { page: 'Setup', anchor: 'first-steps' } })
 *   <PluginDocButton target="setup" />
 *
 * A misspelt target fails the type check. Which plugin's docs open is decided by the screen, so a
 * plugin never writes an address, and works only inside a screen it added to a slot.
 */
import type { ReactElement } from 'react'
import { FirstUseHint } from '@/components/corePlugins/docs/FirstUseHint'
import { WikiInfoButton } from '@/components/ui/WikiInfoButton'
import { pluginDocsHref } from '@/lib/corePlugins/docs/href'
import { usePluginScope } from '@/lib/corePlugins/pluginScope'

/** A page of the plugin's docs, and the heading on it: the text's own anchor, `first-steps` for "First steps". */
export interface DocTarget {
  page: string
  anchor?: string
}

export interface PluginDocButtonProps<Target extends string> {
  target: Target
  /** Text beside the book. */
  label?: string
  /** The tooltip. */
  title?: string
}

/** The small book button, for the pages of one table. */
export function pluginDocButton<Targets extends Record<string, DocTarget>>(
  targets: Targets,
): (props: PluginDocButtonProps<Extract<keyof Targets, string>>) => ReactElement {
  return function PluginDocButton({ target, label, title = 'Read about this in the plugin’s docs' }) {
    const pluginId = usePluginScope()
    const { page, anchor } = targets[target]
    return <WikiInfoButton target={pluginDocsHref(pluginId, page, anchor)} label={label} title={title} />
  }
}

/** One line that offers Getting Started, once per person: for the first screen a new user meets. */
export function PluginFirstUseHint(): ReactElement | null {
  return <FirstUseHint pluginId={usePluginScope()} />
}
