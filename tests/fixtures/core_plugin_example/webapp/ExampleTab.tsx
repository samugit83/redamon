import type { SlotProps } from '@/lib/coreHooks/webapp'

export default function ExampleTab({ projectId }: SlotProps) {
  return <p>The example plugin’s tab, for project {projectId}.</p>
}
