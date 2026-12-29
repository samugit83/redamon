import type { SlotProps } from '@/lib/coreHooks/webapp'

export default function ExampleSection({ projectId }: SlotProps) {
  return <p>The example plugin’s settings, for project {projectId}.</p>
}
