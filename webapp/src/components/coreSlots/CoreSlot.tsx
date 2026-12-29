'use client'

/**
 * Draws a Core plugin's screens where a core page has a place for them. With no plugin nothing is
 * added to the page, not even an empty element. A screen that fails to load or to draw says so in
 * its own place: the page around it goes on.
 */
import { Component, createElement, useEffect, type ComponentType, type ReactNode } from 'react'
import dynamic from 'next/dynamic'
import { loadChunk } from '@/components/ui/LazyChunk/LazyChunk'
import type { SlotEntry, SlotProps } from '@/lib/coreHooks/webapp'
import { showSlot } from '@/lib/corePlugins/activeSlot'
import { PluginScope } from '@/lib/corePlugins/pluginScope'
import { pluginIdOf } from '@/lib/corePlugins/qualifiedId'
import { CORE_PLUGIN_REGISTRY, slotEntry } from '@/lib/corePlugins/runtime'

const SCREENS: ReadonlyMap<string, ComponentType<SlotProps>> = new Map(
  CORE_PLUGIN_REGISTRY.slotEntries.map((entry) => [
    entry.id,
    dynamic(() => loadChunk(() => entry.load().then((m) => m.default), { label: entry.label }), { ssr: false }),
  ]),
)

class SlotBoundary extends Component<{ label: string; children: ReactNode }, { failed: boolean }> {
  state = { failed: false }

  static getDerivedStateFromError() {
    return { failed: true }
  }

  componentDidCatch(error: unknown) {
    console.error(`[core-plugins] ${this.props.label} failed to draw:`, error)
  }

  render() {
    return this.state.failed
      ? <p role="alert">The plugin screen “{this.props.label}” failed. Reload the page to try again.</p>
      : this.props.children
  }
}

/** A plugin's screen as one part of a core page, which stays the page's subject. */
export function CoreSlotPart({ entry, projectId }: { entry: SlotEntry; projectId: string }) {
  const screen = SCREENS.get(entry.id)
  if (!screen) return null
  return (
    <PluginScope.Provider value={pluginIdOf(entry.id)}>
      <SlotBoundary label={entry.label}>{createElement(screen, { projectId })}</SlotBoundary>
    </PluginScope.Provider>
  )
}

/** The screen `id` in the place of a page's own content. */
export function CoreSlotScreen({ id, projectId }: { id: string; projectId: string }) {
  const entry = slotEntry(id)
  const shown = entry?.id
  useEffect(() => (shown ? showSlot(shown) : undefined), [shown])
  return entry ? <CoreSlotPart key={entry.id} entry={entry} projectId={projectId} /> : null
}
