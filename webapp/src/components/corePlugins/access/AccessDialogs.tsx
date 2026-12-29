'use client'

import type { StateNotice } from '@/lib/corePlugins/coreState'
import { RemoveDialog } from '../manage/RemoveDialog'
import { useNoticeMark } from '../client'
import { AccessKeyDialog } from './AccessKeyDialog'
import { HowToRenew } from './AccessHelp'
import { LockedDialog } from './LockedDialog'

export type AccessChoice = 'renew' | 'help' | 'choose' | 'remove' | 'remove-data'

type Plugin = Pick<StateNotice, 'pluginId' | 'displayName' | 'runtime' | 'endsAt' | 'locksAt' | 'accessHelp'>

interface AccessDialogsProps {
  plugin: Plugin
  choice: AccessChoice
  onChoose: (choice: AccessChoice | null) => void
  onRemoving?: () => void
}

/** The dialogs behind the access buttons, the same from a banner, a card or a plugin's own screen. */
export function AccessDialogs({ plugin, choice, onChoose, onRemoving }: AccessDialogsProps) {
  const mark = useNoticeMark()
  const close = () => onChoose(null)
  switch (choice) {
    case 'renew':
      return <AccessKeyDialog plugin={plugin} onClose={close} />
    case 'help':
      return <HowToRenew displayName={plugin.displayName} accessHelp={plugin.accessHelp ?? ''} onClose={close} />
    case 'choose': {
      // Any of the choices is an answer: it opened by itself once, and from here on only when asked.
      const answered = (next: AccessChoice | null) => { void mark(plugin.pluginId, 'close_locked_dialog'); onChoose(next) }
      return (
        <LockedDialog
          notice={plugin} onClose={() => answered(null)} onRenew={() => answered('renew')}
          onRemove={(deleteData) => answered(deleteData ? 'remove-data' : 'remove')}
        />
      )
    }
    case 'remove':
    case 'remove-data':
      return (
        <RemoveDialog
          pluginId={plugin.pluginId} displayName={plugin.displayName} deleteData={choice === 'remove-data'}
          onStarted={() => { close(); onRemoving?.() }} onClose={close}
        />
      )
  }
}
