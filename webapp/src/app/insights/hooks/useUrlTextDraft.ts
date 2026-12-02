'use client'

import { useEffect, useRef, useState } from 'react'

export const URL_TEXT_DEBOUNCE_MS = 300

/**
 * A text box whose value lives in the address. The box holds its own draft and
 * writes the address once per pause in typing: the address reaches the page
 * through a transition, and a controlled input fed by a transition drops
 * keystrokes and jumps its caret.
 *
 * `normalize` is what the address keeps of a value (Insights trims and caps
 * it), so a draft that only differs by a trailing space is not written again.
 * A value the address takes by other means (a chart drill, Clear, Back) replaces
 * the draft; the box's own writes coming back are recognised and leave it alone,
 * even when the person has typed on since.
 */
export function useUrlTextDraft(
  urlValue: string,
  write: (value: string) => void,
  normalize: (value: string) => string,
): [string, (value: string) => void] {
  const [draft, setDraft] = useState(urlValue)
  const written = useRef<string[]>([])
  const agreed = useRef(urlValue)
  // A caller's `write` is usually a fresh closure each render; the pause must not restart with it.
  const writeRef = useRef(write)
  useEffect(() => { writeRef.current = write })

  useEffect(() => {
    const mine = written.current.indexOf(urlValue)
    if (mine >= 0) {
      written.current = written.current.slice(mine + 1)
      agreed.current = urlValue
      return
    }
    if (urlValue === agreed.current) return
    agreed.current = urlValue
    written.current = []
    // eslint-disable-next-line react-hooks/set-state-in-effect -- the address is the outside source this box follows
    setDraft(urlValue)
  }, [urlValue])

  useEffect(() => {
    const want = normalize(draft)
    const latest = written.current.at(-1) ?? agreed.current
    if (want === latest) return
    const t = setTimeout(() => {
      written.current = [...written.current, want]
      writeRef.current(want)
    }, URL_TEXT_DEBOUNCE_MS)
    return () => clearTimeout(t)
  }, [draft, normalize])

  return [draft, setDraft]
}
