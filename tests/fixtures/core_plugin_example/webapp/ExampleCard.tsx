'use client'

import type { SlotProps } from '@/lib/coreHooks/webapp'

export default function ExampleCard({ projectId }: SlotProps) {
  return <p>The example plugin’s card, for project {projectId}.</p>
}
