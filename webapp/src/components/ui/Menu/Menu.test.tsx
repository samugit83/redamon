/**
 * The menu with the keyboard alone: its items stand outside the page's tab order, so focus has to be
 * brought to them when it opens, and back to the button when it closes.
 */
import { afterEach, expect, test, vi } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { Menu, MenuItem, MenuLabel, MenuLink } from './Menu'

afterEach(cleanup)

function open(with_: 'Enter' | ' ' | 'click' = 'Enter') {
  const chosen = vi.fn()
  render(
    <>
      <Menu trigger="Docs" ariaLabel="Documentation">
        <MenuLabel>Read</MenuLabel>
        <MenuItem disabled>Nothing</MenuItem>
        <MenuLink href="/one">One</MenuLink>
        <MenuItem onClick={chosen}>Two</MenuItem>
      </Menu>
      <button type="button">Elsewhere</button>
    </>,
  )
  const trigger = screen.getByRole('button', { name: 'Documentation' })
  trigger.focus()
  if (with_ === 'click') fireEvent.click(trigger)
  else fireEvent.keyDown(trigger, { key: with_ })
  return { trigger, chosen }
}
const press = (key: string) => fireEvent.keyDown(document.activeElement!, { key })
const item = (name: string) => screen.getByRole('menuitem', { name })

test.each(['Enter', ' ', 'click'] as const)('opened with %j, it takes the focus to its first item that can be chosen', (with_) => {
  open(with_)
  expect(item('One')).toHaveFocus()
})

test('the arrows go through the items, from the last to the first again', () => {
  open()
  press('ArrowDown')
  expect(item('Two')).toHaveFocus()
  press('ArrowDown')
  expect(item('One')).toHaveFocus()
  press('End')
  expect(item('Two')).toHaveFocus()
})

test.each(['Escape', 'Tab'])('%s closes it and gives the focus back to its button', (key) => {
  const { trigger } = open()
  press(key)
  expect(screen.queryByRole('menu')).toBeNull()
  expect(trigger).toHaveFocus()
})

test('choosing an item does the same', () => {
  const { trigger, chosen } = open()
  press('ArrowDown')
  press('Enter')
  expect(chosen).toHaveBeenCalledTimes(1)
  expect(screen.queryByRole('menu')).toBeNull()
  expect(trigger).toHaveFocus()
})

test('a click elsewhere closes it and leaves the focus where the click put it', () => {
  open('click')
  const elsewhere = screen.getByRole('button', { name: 'Elsewhere' })
  fireEvent.mouseDown(elsewhere)
  elsewhere.focus()
  expect(screen.queryByRole('menu')).toBeNull()
  expect(elsewhere).toHaveFocus()
})
