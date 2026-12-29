'use client'

import { useState } from 'react'
import { PluginAccessBanner, PluginAccessGate } from '@/lib/coreHooks/access'
import { pluginDocButton, PluginFirstUseHint } from '@/lib/coreHooks/docs'
import type { SlotProps } from '@/lib/coreHooks/webapp'
import { docTargets } from './docTargets'

const DocButton = pluginDocButton(docTargets)

export default function ExampleTab({ projectId }: SlotProps) {
  const [answer, setAnswer] = useState('')
  const post = async (path: string) => {
    const res = await fetch(`/api/example-core-plugin/${encodeURIComponent(projectId)}/${path}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}',
    })
    setAnswer(res.ok ? 'Done.' : `It answered ${res.status}.`)
  }
  return (
    <section aria-label="Example tab">
      <PluginAccessBanner />
      <PluginFirstUseHint />
      <p>The example plugin’s tab, for project {projectId}. <DocButton target="tab" /></p>
      <PluginAccessGate action="start_job"><button type="button" onClick={() => void post('job')}>Start the example job</button></PluginAccessGate>
      {/* It ends work, so the manifest lists it in alwaysAvailable. */}
      <PluginAccessGate action="stop_job"><button type="button" onClick={() => void post('job/stop')}>Stop it</button></PluginAccessGate>
      <p role="status">{answer}</p>
    </section>
  )
}
