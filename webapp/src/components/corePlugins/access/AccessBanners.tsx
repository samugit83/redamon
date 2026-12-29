'use client'

import { useState } from 'react'
import { KeyRound, Lock, CircleCheck } from 'lucide-react'
import { useRouter } from 'next/navigation'
import banner from '@/components/admin/AdminNotices.module.css'
import { noticeText } from '@/lib/corePlugins/copy'
import type { StateNotice } from '@/lib/corePlugins/coreState'
import { useCoreState, useNoticeMark } from '../client'
import { AccessDialogs, type AccessChoice } from './AccessDialogs'
import styles from './access.module.css'

const LOOK = {
  ending: { tone: banner.review, icon: KeyRound },
  grace: { tone: banner.compat, icon: KeyRound },
  locked: { tone: styles.grey, icon: Lock },
  restored: { tone: styles.green, icon: CircleCheck },
} as const

/** Everyone but a plugin's manager gets the sentence, in a quieter colour, and no button. */
export function AccessBanner({ notice, onChoose }: { notice: StateNotice; onChoose: (choice: AccessChoice) => void }) {
  const mark = useNoticeMark()
  const { state, manages, pluginId } = notice
  const { tone, icon: Icon } = state === 'grace' && !manages ? LOOK.ending : LOOK[state]
  const button = (label: string, onClick: () => void) => (
    <button type="button" className={banner.bannerAction} onClick={onClick}>{label}</button>
  )
  return (
    <div role="status" aria-label={`Access to ${notice.displayName}`} className={`${banner.banner} ${tone}`}>
      <Icon size={14} className={banner.icon} aria-hidden />
      <span>{noticeText(notice, new Date())}</span>
      {manages && (state === 'ending' || state === 'grace') && (
        <>
          {button('Paste a new access key', () => onChoose('renew'))}
          {button('How to renew', () => onChoose('help'))}
        </>
      )}
      {manages && state === 'ending' && button('Remind me in 7 days', () => void mark(pluginId, 'snooze_ending'))}
      {manages && state === 'grace' && notice.runtime === 'core' && button('Remove plugin…', () => onChoose('remove'))}
      {manages && state === 'grace' && button('Not today', () => void mark(pluginId, 'dismiss_grace_today'))}
      {manages && state === 'locked' && button('Choose what to do…', () => onChoose('choose'))}
      {manages && state === 'restored' && button('Close', () => void mark(pluginId, 'restored_seen'))}
    </div>
  )
}

/** A plugin's own place for its notice, on its screens (coreHooks/access.tsx). What the header shows on every page is not said twice. */
export function ScreenAccessBanner({ pluginId }: { pluginId: string }) {
  const router = useRouter()
  const [choice, setChoice] = useState<AccessChoice | null>(null)
  const notice = useCoreState()?.notices.find((n) => n.pluginId === pluginId && n.runtime === 'core' && !n.everywhere)
  if (!notice) return null
  return (
    <>
      <AccessBanner notice={notice} onChoose={setChoice} />
      {choice && <AccessDialogs plugin={notice} choice={choice} onChoose={setChoice} onRemoving={() => router.push('/plugins')} />}
    </>
  )
}

/**
 * The header's place for them. On every page what must be seen everywhere, and the locked dialog once;
 * on the Plugins page every notice of a plugin the reader manages. A plugin shows its own on its own
 * screens (coreHooks/access.tsx). Nothing is shown, and nothing is asked again, when the read fails.
 */
export function AccessBanners({ pathname }: { pathname: string }) {
  const state = useCoreState()
  const router = useRouter()
  const [open, setOpen] = useState<{ pluginId: string; choice: AccessChoice } | null>(null)
  // The dialog that opened by itself stays closed once answered, whatever becomes of the note about it.
  const [answered, setAnswered] = useState<readonly string[]>([])
  const notices = state?.notices ?? []
  const shown = notices.filter((n) => n.everywhere || (n.manages && pathname === '/plugins'))
  const due = open === null ? notices.find((n) => n.dialogDue && !answered.includes(n.pluginId)) : undefined
  const active = open ?? (due ? { pluginId: due.pluginId, choice: 'choose' as const } : null)
  const plugin = active && notices.find((n) => n.pluginId === active.pluginId)
  if (shown.length === 0 && !plugin) return null
  return (
    <>
      {shown.length > 0 && (
        <div className={banner.slot}>
          {shown.map((n) => <AccessBanner key={n.pluginId} notice={n} onChoose={(choice) => setOpen({ pluginId: n.pluginId, choice })} />)}
        </div>
      )}
      {plugin && active && (
        <AccessDialogs
          plugin={plugin} choice={active.choice} onRemoving={() => router.push('/plugins')}
          onChoose={(choice) => {
            setAnswered([...answered, plugin.pluginId])
            setOpen(choice && { pluginId: plugin.pluginId, choice })
          }}
        />
      )}
    </>
  )
}
