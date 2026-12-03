import { useEffect, useEffectEvent } from 'react'
import { subscribeTradecraftCounts, type TradecraftCountsChange } from './channels'

/** Calls `onChange` for every notice about `projectId` or every project (any notice when it is null). */
export function useTradecraftCountsChanged(
  projectId: string | null,
  onChange: (change: TradecraftCountsChange) => void,
): void {
  const notify = useEffectEvent(onChange)
  useEffect(() => subscribeTradecraftCounts((c) => {
    if (!projectId || c.projectId === null || c.projectId === projectId) notify(c)
  }), [projectId])
}
