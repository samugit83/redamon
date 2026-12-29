'use client'

import type { OfferedPlugin } from '@/lib/corePlugins/addPlugin'
import type { CoreCard } from '@/lib/corePlugins/cardModel'
import { AccessDialogs, type AccessChoice } from '../access/AccessDialogs'
import { AddPluginDialog } from './AddPluginDialog'
import type { CoreCardAction } from './CoreCard'
import { InstallDialog } from './InstallDialog'
import { RemoveDialog } from './RemoveDialog'

export type PageDialog =
  | { kind: 'add' }
  | { kind: 'offer'; offer: OfferedPlugin }
  | { kind: 'card'; action: CoreCardAction; card: CoreCard }

const ACCESS_CHOICES: readonly string[] = ['renew', 'help', 'choose', 'remove', 'remove-data'] satisfies AccessChoice[]
const isAccessChoice = (action: CoreCardAction): action is AccessChoice => ACCESS_CHOICES.includes(action)

interface CorePluginDialogsProps {
  dialog: PageDialog
  /** The reader is the confirmed Root. */
  root: boolean
  onDialog: (dialog: PageDialog | null) => void
}

/** Every dialog about Core plugins that the Plugins page opens, and Add plugin. */
export function CorePluginDialogs({ dialog, root, onDialog }: CorePluginDialogsProps) {
  const close = () => onDialog(null)
  if (dialog.kind === 'add') return <AddPluginDialog root={root} onClose={close} onInstall={(offer) => onDialog({ kind: 'offer', offer })} />
  if (dialog.kind === 'offer') {
    const { offer } = dialog
    return <InstallDialog pluginId={offer.id} displayName={offer.displayName} offer={offer} onStarted={close} onClose={close} />
  }
  const { action, card } = dialog
  const { id: pluginId, displayName } = card
  if (isAccessChoice(action)) {
    const { endsAt = null, locksAt = null, accessHelp } = card.root?.accessState ?? {}
    return (
      <AccessDialogs
        plugin={{ pluginId, displayName, runtime: 'core', endsAt, locksAt, accessHelp }} choice={action}
        onChoose={(choice) => onDialog(choice && { kind: 'card', action: choice, card })}
      />
    )
  }
  if (action === 'versions') return <InstallDialog pluginId={pluginId} displayName={displayName} onStarted={close} onClose={close} />
  return <RemoveDialog pluginId={pluginId} displayName={displayName} deleteData dataOnly onStarted={close} onClose={close} />
}
