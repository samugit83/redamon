'use client'

import { usePathname } from 'next/navigation'
import { GlobalHeader } from '../GlobalHeader'
import { Footer } from '../Footer'
import { DisclaimerGate } from '../DisclaimerGate'
import { UpdateNotification } from '../UpdateNotification'
import { AccessNoticeToast } from '../AccessNoticeToast'
import { NavigatorRoot } from '@/components/navigator/NavigatorRoot'
import styles from './AppLayout.module.css'

interface AppLayoutProps {
  children: React.ReactNode
}

/** The pages a signed-out browser may stay on: the middleware's public pages (AuthProvider's list). */
const SIGNED_OUT_PAGES = ['/login', '/invite']

/**
 * Whether `pathname` gets the bare shell. The header's selectors, the footer's meter and version
 * check and the update notice all read signed-in data: on these pages each was a 401 and the
 * login form sat over them in a fixed overlay.
 */
function isSignedOutPage(pathname: string): boolean {
  return SIGNED_OUT_PAGES.some((p) => pathname === p || pathname.startsWith(`${p}/`))
}

/**
 * The pages that are one tool full screen (the agent's tab): no header, footer, update notice or
 * Navigator, only the page and the notice of an access lost.
 */
const FOCUS_PAGES = ['/graph/agent']

function isFocusPage(pathname: string): boolean {
  return FOCUS_PAGES.some((p) => pathname === p || pathname.startsWith(`${p}/`))
}

export function AppLayout({ children }: AppLayoutProps) {
  const pathname = usePathname() ?? '/'

  if (isFocusPage(pathname)) {
    return (
      <div className={styles.layout}>
        <main className={styles.main}>
          <DisclaimerGate>{children}</DisclaimerGate>
        </main>
        <AccessNoticeToast />
      </div>
    )
  }

  if (isSignedOutPage(pathname)) {
    return (
      <div className={styles.layout}>
        <main className={styles.main}>
          {/* The disclaimer is accepted before sign-in too. */}
          <DisclaimerGate>{children}</DisclaimerGate>
        </main>
      </div>
    )
  }

  return (
    <div className={styles.layout}>
      <GlobalHeader />
      <main className={styles.main}>
        <DisclaimerGate>
          {children}
          {/* Inside the gate: nothing of AI Navigator shows before the disclaimer is accepted. */}
          <NavigatorRoot />
        </DisclaimerGate>
      </main>
      <Footer />
      <UpdateNotification />
      <AccessNoticeToast />
    </div>
  )
}
