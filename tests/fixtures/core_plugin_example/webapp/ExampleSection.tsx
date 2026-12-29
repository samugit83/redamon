'use client'

import { useCoreAccessState } from '@/lib/coreHooks/access'
import { pluginDocButton } from '@/lib/coreHooks/docs'
import type { SlotProps } from '@/lib/coreHooks/webapp'
import { docTargets } from './docTargets'

const DocButton = pluginDocButton(docTargets)

export default function ExampleSection({ projectId }: SlotProps) {
  const { locked, reason } = useCoreAccessState()
  return (
    <>
      <p>The example plugin’s settings, for project {projectId}. <DocButton target="section" label="Docs" title="What the example feature does" /></p>
      <p>{locked ? reason : 'A change is used from the next job on.'}</p>
    </>
  )
}
