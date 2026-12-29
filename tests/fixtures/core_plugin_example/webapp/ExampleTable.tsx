'use client'

import type { SlotProps } from '@/lib/coreHooks/webapp'

export default function ExampleTable({ projectId }: SlotProps) {
  return <p>The example plugin’s table, for project {projectId}.</p>
}
