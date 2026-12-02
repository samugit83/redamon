/**
 * The All Nodes export walks each row's 2- and 3-hop lists without caching them (TABLE-5).
 *
 * Through the cached getters, one export left every row's lists alive in the row closures for as
 * long as the graph stayed on screen: N² entries on a connected graph. The export now walks
 * them per row and drops them with it; the getters stay for the rows a person expands.
 *
 * Run: npx vitest run src/app/graph/utils/exportCsv.hops.test.ts
 */
import { describe, test, expect, vi, beforeEach } from 'vitest'
import { renderHook } from '@testing-library/react'

const written = vi.hoisted(() => ({ chunks: [] as string[] }))
vi.mock('./exportHelpers', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./exportHelpers')>()
  return {
    ...actual,
    downloadStreaming: async (_name: string, _mime: string, makeChunks: () => AsyncGenerator<string>) => {
      for await (const chunk of makeChunks()) written.chunks.push(chunk)
      return true
    },
  }
})

import { exportToJson } from './exportCsv'
import { useTableData, type TableRow } from '../hooks/useTableData'
import type { GraphData } from '../types'

/** A chain example.com - www - 192.0.2.10 - port 443 - service https. */
const DATA = {
  nodes: [
    { id: 'd', name: 'example.com', type: 'Domain', properties: {} },
    { id: 's', name: 'www.example.com', type: 'Subdomain', properties: {} },
    { id: 'i', name: '192.0.2.10', type: 'IP', properties: {} },
    { id: 'p', name: '443', type: 'Port', properties: {} },
    { id: 'v', name: 'https', type: 'Service', properties: {} },
  ],
  links: [
    { source: 'd', target: 's', type: 'HAS_SUBDOMAIN' },
    { source: 's', target: 'i', type: 'RESOLVES_TO' },
    { source: 'i', target: 'p', type: 'HAS_PORT' },
    { source: 'p', target: 'v', type: 'RUNS_SERVICE' },
  ],
} as unknown as GraphData

function rows(): TableRow[] {
  return renderHook(() => useTableData(DATA)).result.current
}

beforeEach(() => { written.chunks = [] })

describe('the All Nodes export hop lists', () => {
  test('are the same lists the expanded row shows', () => {
    for (const row of rows()) {
      const walked = row.walkHops!()
      expect(walked.level2).toEqual(row.getLevel2())
      expect(walked.level3).toEqual(row.getLevel3())
    }
  })

  test('are walked per call, never cached', () => {
    const row = rows()[0]
    expect(row.walkHops!().level2).not.toBe(row.walkHops!().level2)
    // The getters, unlike the walk, hand back the same cached list.
    expect(row.getLevel2()).toBe(row.getLevel2())
  })

  test('the export never goes through the caching getters, and writes the right hops', async () => {
    const spied = rows().map(row => ({ ...row, getLevel2: vi.fn(row.getLevel2), getLevel3: vi.fn(row.getLevel3) }))
    await exportToJson(spied)

    for (const row of spied) {
      expect(row.getLevel2).not.toHaveBeenCalled()
      expect(row.getLevel3).not.toHaveBeenCalled()
    }
    const out = JSON.parse(written.chunks.join('')) as Array<Record<string, unknown>>
    const domain = out.find(r => r.Name === 'example.com')!
    expect(domain['Level 2 Detail']).toBe('IP: 192.0.2.10')
    expect(domain['Level 3 Detail']).toBe('Port: 443')
  })

  test('rows built without the walk still export through the getters', async () => {
    const legacy = rows().map(row => {
      const copy = { ...row }
      delete copy.walkHops
      return copy
    })
    await exportToJson(legacy)
    const out = JSON.parse(written.chunks.join('')) as Array<Record<string, unknown>>
    expect(out.find(r => r.Name === 'example.com')!['Level 2']).toBe(1)
  })
})
