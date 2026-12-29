import { cardAccessText, uncheckedText } from '@/lib/corePlugins/copy'
import type { CardAccess } from '@/lib/plugins/access/cardAccess'
import styles from '../manage/manage.module.css'

const TONE: Partial<Record<CardAccess['state'], string>> = { ending: styles.amber, grace: styles.red, locked: styles.red }

/** The access to a private plugin on its card, for whoever manages it. */
export function AccessLine({ access, now = new Date() }: { access: CardAccess; now?: Date }) {
  return (
    <>
      <span className={TONE[access.state]} data-testid="plugin-access">
        Access: {cardAccessText(access.state, access.endsAt, access.locksAt, now)}{access.keyStopped && ', the access key no longer works'}
      </span>
      {access.uncheckedSince && <span>{uncheckedText(access.uncheckedSince, access.endsAt)}</span>}
    </>
  )
}
