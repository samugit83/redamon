/**
 * The Drawer's opt-in modal mode (Insights v2, plan §6): the shared Drawer is a
 * panel, and only `modal` makes it a dialog. A modal drawer takes focus, keeps
 * Tab inside, closes on Escape and gives focus back to what opened it; a plain
 * drawer does none of that.
 */
import { afterEach, describe, test, expect, vi } from 'vitest'
import { cleanup, render, screen, fireEvent } from '@testing-library/react'
import { useState } from 'react'
import { Drawer } from './Drawer'
import { Modal } from '../Modal/Modal'

vi.mock('@/components/navigator/obstacles', () => ({ useNavigatorObstacle: () => {} }))
afterEach(cleanup)

function Harness({ modal = true }: { modal?: boolean }) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <button onClick={() => setOpen(true)}>opener</button>
      <button>outside</button>
      {open && (
        <Drawer isOpen onClose={() => setOpen(false)} mode="overlay" position="right" modal={modal} ariaLabel="Evidence">
          <button>first</button>
          <button>last</button>
        </Drawer>
      )}
    </>
  )
}

describe('Drawer modal', () => {
  test('is a labelled modal dialog that takes focus', () => {
    render(<Harness />)
    fireEvent.click(screen.getByText('opener'))
    const dialog = screen.getByRole('dialog', { name: 'Evidence' })
    expect(dialog).toHaveAttribute('aria-modal', 'true')
    expect(document.activeElement).toBe(dialog)
  })

  test('Tab and Shift+Tab stay inside', () => {
    render(<Harness />)
    fireEvent.click(screen.getByText('opener'))
    screen.getByText('last').focus()
    fireEvent.keyDown(document, { key: 'Tab' })
    expect(document.activeElement).toBe(screen.getByText('first'))
    fireEvent.keyDown(document, { key: 'Tab', shiftKey: true })
    expect(document.activeElement).toBe(screen.getByText('last'))
  })

  test('Escape closes it and focus returns to the opener', () => {
    render(<Harness />)
    const opener = screen.getByText('opener')
    opener.focus()
    fireEvent.click(opener)
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(document.activeElement).toBe(opener)
  })

  test('Escape in a Modal opened from the drawer closes the Modal only', () => {
    function Layered() {
      const [drawerOpen, setDrawerOpen] = useState(true)
      const [modalOpen, setModalOpen] = useState(false)
      if (!drawerOpen) return null
      return (
        <Drawer isOpen onClose={() => setDrawerOpen(false)} mode="overlay" position="right" modal ariaLabel="Evidence">
          <button onClick={() => setModalOpen(true)}>ask</button>
          <Modal isOpen={modalOpen} onClose={() => setModalOpen(false)} title="Confirm">
            <button>confirm</button>
          </Modal>
        </Drawer>
      )
    }
    render(<Layered />)
    fireEvent.click(screen.getByText('ask'))
    fireEvent.keyDown(screen.getByText('confirm'), { key: 'Escape' })
    expect(screen.queryByRole('dialog', { name: 'Confirm' })).toBeNull()
    expect(screen.getByRole('dialog', { name: 'Evidence' })).toBeInTheDocument()
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(screen.queryByRole('dialog', { name: 'Evidence' })).toBeNull()

    // Focus outside the Modal: the drawer's document listener runs before the Modal's.
    render(<Layered />)
    fireEvent.click(screen.getByText('ask'))
    ;(document.activeElement as HTMLElement | null)?.blur()
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(screen.queryByRole('dialog', { name: 'Confirm' })).toBeNull()
    expect(screen.getByRole('dialog', { name: 'Evidence' })).toBeInTheDocument()
  })

  test('a plain drawer is no dialog and leaves focus and Escape alone', () => {
    render(<Harness modal={false} />)
    fireEvent.click(screen.getByText('opener'))
    expect(screen.queryByRole('dialog')).toBeNull()
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(screen.getByText('first')).toBeInTheDocument()
  })
})
