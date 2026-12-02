'use client'

import { useEffect, useRef } from 'react'
import { useLoadingWord } from './hooks/useLoadingWord'
import styles from './AIAssistantDrawer.module.css'

/**
 * The "agent is working" row: the beating eye and the status word. A leaf of its own (DRAWER-1), so
 * the rotating word and the heartbeat re-render this row only, and only while a run shows it; at
 * the drawer's top they re-rendered the whole chat, open or closed, every 2.5 s.
 */
export function LoadingIndicator({ word, wordKey }: {
  /** A word that replaces the rotating one (a rate-limit wait, the sandbox starting, a loop step). */
  word: string | null
  /** Re-animates the word when it changes; a countdown keeps its key while its text ticks. */
  wordKey: string | null
}) {
  const rotating = useLoadingWord()
  const shown = word ?? rotating
  const eyeRef = useRef<HTMLImageElement>(null)

  // A random heartbeat for the loading eye.
  useEffect(() => {
    let timeout: ReturnType<typeof setTimeout>
    const beat = () => {
      const el = eyeRef.current
      if (!el) return
      el.style.transition = 'transform 0.15s ease-out'
      el.style.transform = 'scale(1.25)'
      setTimeout(() => {
        el.style.transform = 'scale(1)'
        setTimeout(() => {
          el.style.transform = 'scale(1.15)'
          setTimeout(() => {
            el.style.transform = 'scale(1)'
          }, 150)
        }, 120)
      }, 150)
      timeout = setTimeout(beat, 4000 + Math.random() * 6000)
    }
    timeout = setTimeout(beat, 2000 + Math.random() * 4000)
    return () => clearTimeout(timeout)
  }, [])

  return (
    <div className={`${styles.message} ${styles.messageAssistant}`}>
      <div className={`${styles.messageIcon} ${styles.loadingEyeIcon}`}>
        <div className={styles.eyeContainer}>
          <img src="/logo.png" alt="RedAmon" width={34} height={21} className={styles.loadingEye} ref={eyeRef} />
          <div className={styles.eyePupil} />
        </div>
      </div>
      <div className={styles.messageContent}>
        <div className={styles.loadingIndicator}>
          <span key={wordKey ?? shown} className={styles.loadingWord}>
            {shown}
          </span>
        </div>
      </div>
    </div>
  )
}
