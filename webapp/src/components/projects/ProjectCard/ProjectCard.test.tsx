/**
 * The /projects grid prefetches a card's settings route on intent only (PROJ-15): Next's viewport
 * prefetch asked one route per card as the grid scrolled into view. Pointing at or focusing the
 * settings link warms it, so its click still paints at once.
 *
 * Run: npx vitest run --no-file-parallelism src/components/projects/ProjectCard/ProjectCard.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, cleanup, fireEvent } from '@testing-library/react'
import React from 'react'

const mockRouter = { push: vi.fn(), prefetch: vi.fn() }

vi.mock('next/navigation', () => ({ useRouter: () => mockRouter }))
vi.mock('next/link', () => ({
  __esModule: true,
  // Link's own `prefetch` prop is shown as an attribute, so the test reads what the card asked for.
  default: ({ href, children, prefetch, ...rest }: React.AnchorHTMLAttributes<HTMLAnchorElement> & { href: string; prefetch?: boolean | null }) => (
    <a href={href} data-prefetch={String(prefetch)} {...rest}>{children}</a>
  ),
}))

import { ProjectCard } from './ProjectCard'

const card = (id: string) => (
  <ProjectCard key={id} id={id} name={`Project ${id}`} target="example.com" createdAt="2026-01-01T00:00:00Z" onSelect={vi.fn()} />
)

beforeEach(() => {
  mockRouter.prefetch.mockReset()
  mockRouter.push.mockReset()
})
afterEach(() => cleanup())

describe('ProjectCard settings link', () => {
  test('a grid of cards prefetches nothing until one is pointed at', () => {
    render(<>{['p1', 'p2', 'p3'].map(card)}</>)
    const links = screen.getAllByTitle('Project Settings')
    expect(links.map((a) => a.getAttribute('data-prefetch'))).toEqual(['false', 'false', 'false'])
    expect(mockRouter.prefetch).not.toHaveBeenCalled()
  })

  test('pointing at the link prefetches that card\'s settings, and only it', () => {
    render(<>{['p1', 'p2'].map(card)}</>)
    fireEvent.pointerEnter(screen.getAllByTitle('Project Settings')[1])
    expect(mockRouter.prefetch.mock.calls).toEqual([['/projects/p2/settings']])
  })

  test('focusing the link (keyboard) prefetches it too', () => {
    render(card('p1'))
    fireEvent.focus(screen.getByTitle('Project Settings'))
    expect(mockRouter.prefetch.mock.calls).toEqual([['/projects/p1/settings']])
  })

  test('clicking the link does not select the card', () => {
    const onSelect = vi.fn()
    render(<ProjectCard id="p1" name="Project p1" target="example.com" createdAt="2026-01-01T00:00:00Z" onSelect={onSelect} />)
    fireEvent.click(screen.getByTitle('Project Settings'))
    expect(onSelect).not.toHaveBeenCalled()
  })
})
