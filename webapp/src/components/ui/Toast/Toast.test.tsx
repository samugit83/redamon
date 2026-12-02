/**
 * The toast actions are one stable value: a component that only calls `toast.*` does not re-render
 * when a toast shows or hides (SHELL-12). The list is drawn by the container alone.
 *
 * Run: npx vitest run --no-file-parallelism src/components/ui/Toast/Toast.test.tsx
 */
import { describe, test, expect, afterEach, vi } from 'vitest'
import { render, screen, cleanup, fireEvent, act } from '@testing-library/react'
import { ToastProvider, useToast } from './Toast'

afterEach(() => cleanup())

function Caller({ onRender }: { onRender: (toast: ReturnType<typeof useToast>) => void }) {
  const toast = useToast()
  onRender(toast)
  return (
    <>
      <button type="button" onClick={() => toast.success('Saved the project', 'Done')}>show</button>
      <button type="button" onClick={() => toast.error('Could not save')}>fail</button>
    </>
  )
}

describe('ToastProvider', () => {
  test('showing and dismissing toasts does not re-render a component that only calls the actions', async () => {
    const seen: Array<ReturnType<typeof useToast>> = []
    render(
      <ToastProvider defaultDuration={0}>
        <Caller onRender={(t) => seen.push(t)} />
      </ToastProvider>,
    )
    expect(seen).toHaveLength(1)

    fireEvent.click(screen.getByText('show'))
    fireEvent.click(screen.getByText('fail'))
    expect(screen.getByText('Saved the project')).toBeInTheDocument()
    expect(screen.getByText('Could not save')).toBeInTheDocument()

    vi.useFakeTimers()
    try {
      fireEvent.click(screen.getAllByLabelText('Dismiss')[0])
      await act(async () => { vi.advanceTimersByTime(200) })
    } finally {
      vi.useRealTimers()
    }
    expect(screen.queryByText('Saved the project')).toBeNull()
    expect(screen.getByText('Could not save')).toBeInTheDocument()

    expect(seen).toHaveLength(1)
  })

  test('the actions keep their identity across toasts', () => {
    const seen: Array<ReturnType<typeof useToast>> = []
    const { rerender } = render(
      <ToastProvider defaultDuration={0}>
        <Caller onRender={(t) => seen.push(t)} />
      </ToastProvider>,
    )
    fireEvent.click(screen.getByText('show'))
    rerender(
      <ToastProvider defaultDuration={0}>
        <Caller onRender={(t) => seen.push(t)} />
      </ToastProvider>,
    )
    expect(seen.length).toBeGreaterThan(1)
    expect(new Set(seen).size).toBe(1)
    expect(seen[0]).not.toHaveProperty('toasts')
  })

  test('the list keeps the newest maxToasts', () => {
    function Many() {
      const toast = useToast()
      return <button type="button" onClick={() => { for (let i = 1; i <= 4; i++) toast.info(`note ${i}`) }}>many</button>
    }
    render(<ToastProvider defaultDuration={0} maxToasts={2}><Many /></ToastProvider>)
    fireEvent.click(screen.getByText('many'))
    expect(screen.queryByText('note 2')).toBeNull()
    expect(screen.getByText('note 3')).toBeInTheDocument()
    expect(screen.getByText('note 4')).toBeInTheDocument()
  })
})
