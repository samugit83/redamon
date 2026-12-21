import { useEffect, useRef, type MutableRefObject } from 'react'

/**
 * Clears the drawer when the live session id changes (a new chat, "Ask agent" from a node), but
 * not on the one change a restore makes: a restore puts a timeline on screen, sets
 * `isRestoringConversation`, then moves the socket (to the session it opened, or, for a read-only
 * session, to a fresh one of the viewer's own), and that change must keep the timeline.
 *
 * The session the drawer mounts with (or its first, when it mounts before the page made one) is no
 * change: nothing is on screen yet to clear, and the reset
 * would cancel a restore handed over at mount (a `?chat=` link, the agent tab's link), which then
 * opened a new chat instead. React's development double run of a mount's effects sees the same id
 * again, which is no change either.
 */
export function useSessionChangeReset(
  sessionId: string,
  isRestoringConversation: MutableRefObject<boolean>,
  reset: () => void,
) {
  const shownRef = useRef<string | null>(null)
  useEffect(() => {
    const previous = shownRef.current
    shownRef.current = sessionId
    if (!previous || previous === sessionId) return
    if (isRestoringConversation.current) {
      isRestoringConversation.current = false
      return
    }
    reset()
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sessionId])
}
