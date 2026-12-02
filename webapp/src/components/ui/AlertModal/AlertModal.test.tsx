/**
 * AlertProvider queues dialogs and answers every caller (SHELL-12): two calls in one tick both
 * resolve, in order, and the dialog functions keep their identity while dialogs open and close.
 *
 * Run: npx vitest run --no-file-parallelism src/components/ui/AlertModal/AlertModal.test.tsx
 */
import { describe, test, expect, afterEach } from 'vitest'
import { render, screen, cleanup, fireEvent, act } from '@testing-library/react'
import { AlertProvider, useAlertModal } from './AlertModal'

afterEach(() => cleanup())

type Dialogs = ReturnType<typeof useAlertModal>

function Grab({ onRender }: { onRender: (d: Dialogs) => void }) {
  onRender(useAlertModal())
  return null
}

function setup() {
  const seen: Dialogs[] = []
  render(<AlertProvider><Grab onRender={(d) => seen.push(d)} /></AlertProvider>)
  return { seen, dialogs: () => seen[seen.length - 1] }
}

describe('AlertProvider', () => {
  test('two dialogs asked in one tick both resolve, in the order they were asked', async () => {
    const { dialogs } = setup()
    const answers: string[] = []
    let first!: Promise<boolean>
    let second!: Promise<void>
    act(() => {
      first = dialogs().confirm('Delete the first target?', 'First').then((v) => { answers.push(`first:${v}`); return v })
      second = dialogs().alert('The second notice').then(() => { answers.push('second') })
    })

    expect(screen.getByText('Delete the first target?')).toBeInTheDocument()
    expect(screen.queryByText('The second notice')).toBeNull()

    fireEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    await expect(first).resolves.toBe(true)
    expect(screen.getByText('The second notice')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'OK' }))
    await expect(second).resolves.toBeUndefined()

    expect(answers).toEqual(['first:true', 'second'])
    expect(screen.queryByText('The second notice')).toBeNull()
  })

  test('a dialog asked while another is open waits for it and is answered on its own', async () => {
    const { dialogs } = setup()
    let first!: Promise<boolean>
    act(() => { first = dialogs().dangerConfirm('Remove the scan?', 'Remove') })
    let later!: Promise<boolean>
    act(() => { later = dialogs().confirm('Run triage now?', 'Triage') })

    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    await expect(first).resolves.toBe(false)
    expect(screen.getByText('Run triage now?')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    await expect(later).resolves.toBe(true)
  })

  test('opening and closing dialogs does not change the functions callers hold', async () => {
    const { seen, dialogs } = setup()
    let p!: Promise<void>
    act(() => { p = dialogs().alertError('Could not save') })
    fireEvent.click(screen.getByRole('button', { name: 'OK' }))
    await p
    expect(new Set(seen).size).toBe(1)
  })
})
