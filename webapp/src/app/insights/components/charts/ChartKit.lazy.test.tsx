/**
 * Recharts is a chunk of its own on /insights (INS-3): importing the page's tabs evaluates none of
 * it, the Overview draws its flow without it, and the first Recharts chart drawn fetches it once for
 * every chart. The Recharts module is a double whose evaluation is recorded.
 *
 * Run: npx vitest run --no-file-parallelism src/app/insights/components/charts/ChartKit.lazy.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { cleanup, render, screen } from '@testing-library/react'
import type { ChartColors } from '@/app/insights/utils/chartTheme'

const h = vi.hoisted(() => ({ loaded: 0, recharts: 0 }))
vi.mock('recharts', async (orig) => {
  h.recharts += 1
  return orig()
})
vi.mock('./RechartsKit', () => {
  h.loaded += 1
  const double = (name: string) => ({ data }: { data: readonly object[] }) => <div data-testid={name}>{data.length} rows</div>
  return { HStack: double('hstack'), VStack: double('vstack'), HBars: double('hbars'), VBars: double('vbars'), Dots: double('dots') }
})

afterEach(cleanup)

const C = new Proxy({}, { get: () => '#3b82f6' }) as ChartColors

describe('Recharts on /insights', () => {
  test('importing the page and every tab evaluates no Recharts, and the Overview\'s pieces draw without it', async () => {
    await import('../../InsightsPage')
    const { ChartCard, TableTwin } = await import('./ChartKit')
    render(
      <ChartCard q="Where do findings go?" table={{ cols: ['From', 'Count'], rows: [['Graph', 3]] }}>
        <TableTwin cols={['From', 'Count']} rows={[['Graph', 3]]} />
      </ChartCard>,
    )
    expect(screen.getByRole('region', { name: 'Where do findings go?' })).toBeInTheDocument()
    await new Promise((r) => setTimeout(r, 20))
    expect(h.loaded).toBe(0)
    expect(h.recharts).toBe(0)
  })

  test('the first chart drawn loads Recharts, and the next chart uses the same module', async () => {
    const { HStack, VBars } = await import('./ChartKit')
    const hstack = <HStack c={C} data={[{ name: 'a' }, { name: 'b' }]} cat="name" series={[]} />
    // One chart first: vitest's mocker can hand a concurrent import() of a mocked module the real one.
    const { rerender } = render(hstack)
    expect(await screen.findByTestId('hstack')).toHaveTextContent('2 rows')
    rerender(<>{hstack}<VBars c={C} data={[{ bucket: '0–5' }]} cat="bucket" val="count" name="Findings" colorOf={() => '#000'} /></>)
    expect(await screen.findByTestId('vbars')).toHaveTextContent('1 rows')
    expect(h.loaded).toBe(1)
  })
})
