/**
 * sliceMemo (PROJ-10): a section renders again when a column it read changed, or another prop, and
 * not when the form changed elsewhere; a handler of a section that skipped renders reads the form's
 * current values, never older ones; a walk over every key, or values that are not the form's live
 * ones, render as before.
 *
 * Run: npx vitest run src/components/projects/ProjectForm/sliceMemo.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { useRef, type RefObject } from 'react'
import { render, screen, fireEvent, cleanup } from '@testing-library/react'
import { LiveFormData, sliceMemo } from './sliceMemo'

afterEach(() => cleanup())

type Form = Record<string, unknown>

function harness<P extends { data: Form }>(Section: (props: P) => React.ReactNode) {
  const renders = vi.fn()
  const Memo = sliceMemo((props: P) => {
    renders()
    return Section(props)
  })
  function Form({ data, live = true, extra }: { data: Form; live?: boolean; extra?: unknown }) {
    const ref = useRef(data)
    // As the form does: the live values are set while it renders, before its sections compare.
    // eslint-disable-next-line react-hooks/refs
    ref.current = data
    const section = <Memo {...({ data, extra } as unknown as P)} />
    return live ? <LiveFormData.Provider value={ref as RefObject<object>}>{section}</LiveFormData.Provider> : section
  }
  return { renders, Form }
}

describe('sliceMemo', () => {
  test('renders again only when a column it read changes', () => {
    const { renders, Form } = harness(({ data }: { data: Form }) => <p>{String(data.a)}</p>)
    const { rerender } = render(<Form data={{ a: 1, b: 1 }} />)
    rerender(<Form data={{ a: 1, b: 2 }} />)
    rerender(<Form data={{ a: 1, b: 3 }} />)
    expect(renders).toHaveBeenCalledTimes(1)
    rerender(<Form data={{ a: 2, b: 3 }} />)
    expect(renders).toHaveBeenCalledTimes(2)
    expect(screen.getByText('2')).toBeInTheDocument()
  })

  test('another prop that changes renders it', () => {
    const { renders, Form } = harness(({ data }: { data: Form }) => <p>{String(data.a)}</p>)
    const { rerender } = render(<Form data={{ a: 1 }} extra={1} />)
    rerender(<Form data={{ a: 1 }} extra={2} />)
    expect(renders).toHaveBeenCalledTimes(2)
  })

  test('a handler of a skipped section reads the form as it is now', () => {
    const seen: unknown[] = []
    const { renders, Form } = harness(({ data }: { data: Form }) => (
      <button type="button" onClick={() => seen.push(data.b)}>{String(data.a)}</button>
    ))
    const { rerender } = render(<Form data={{ a: 1, b: 'old' }} />)
    rerender(<Form data={{ a: 1, b: 'new' }} />)
    expect(renders).toHaveBeenCalledTimes(1)
    fireEvent.click(screen.getByRole('button'))
    expect(seen).toEqual(['new'])
    // Read once, `b` is followed from then on.
    rerender(<Form data={{ a: 1, b: 'newer' }} />)
    expect(renders).toHaveBeenCalledTimes(2)
  })

  test('a section that walks every key (a spread) renders on any change', () => {
    const { renders, Form } = harness(({ data }: { data: Form }) => <p>{Object.keys({ ...data }).length}</p>)
    const { rerender } = render(<Form data={{ a: 1, b: 1 }} />)
    rerender(<Form data={{ a: 1, b: 2 }} />)
    expect(renders).toHaveBeenCalledTimes(2)
  })

  test('values that are not the form live ones are compared whole', () => {
    const { renders, Form } = harness(({ data }: { data: Form }) => <p>{String(data.a)}</p>)
    const { rerender } = render(<Form data={{ a: 1, b: 1 }} live={false} />)
    rerender(<Form data={{ a: 1, b: 2 }} live={false} />)
    expect(renders).toHaveBeenCalledTimes(2)
  })

  test('the view reads like the values: in, keys, spread, JSON', () => {
    let view: Form = {}
    const { Form } = harness(({ data }: { data: Form }) => {
      view = data
      return null
    })
    render(<Form data={{ a: 1, list: ['x'] }} />)
    expect('a' in view).toBe(true)
    expect('zz' in view).toBe(false)
    expect(Object.keys(view)).toEqual(['a', 'list'])
    expect({ ...view }).toEqual({ a: 1, list: ['x'] })
    expect(JSON.parse(JSON.stringify(view))).toEqual({ a: 1, list: ['x'] })
    expect(view.list).toEqual(['x'])
  })
})
