/**
 * The form's sections as chunks (P5-2): every section file but the three the first paint draws is
 * fetched when shown, each loader names its own module, and a chunk that does not load shows a
 * Retry where the section would be (not the page's error boundary), which then draws it.
 *
 * Run: npx vitest run src/components/projects/ProjectForm/formSections.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { readdirSync } from 'node:fs'
import path from 'node:path'
import { render, screen, fireEvent, cleanup } from '@testing-library/react'

const h = vi.hoisted(() => ({ chunkFails: false }))

// The retries of a failed chunk, without their wait: they fail too when the chunk is gone.
vi.mock('@/app/graph/components/AIAssistantDrawer/lazyChunk', () => ({
  retryImport: (load: () => Promise<unknown>) => (h.chunkFails ? Promise.reject(new Error('Loading chunk 9 failed')) : load()),
}))
vi.mock('./sections/CveLookupSection', () => ({
  CveLookupSection: ({ data }: { data: { cveLookupEnabled?: boolean } }) => <p>CVE lookup {String(data.cveLookupEnabled)}</p>,
}))

import * as sections from './formSections'
import { SECTION_LOADERS } from './formSections'
import { importsOf } from './clientGraph.testUtils'

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

const FIRST_PAINT = ['AuthenticationSection', 'ScanModulesSection', 'TargetSection']

describe('formSections', () => {
  test('every section the form draws is lazy, except the three of the first paint', () => {
    const exported = Object.keys(sections).filter(k => k.endsWith('Section')).sort()
    expect(Object.keys(SECTION_LOADERS).sort()).toEqual(exported.filter(k => !FIRST_PAINT.includes(k)))
    const { values, lazy } = importsOf(path.join(__dirname, 'formSections.tsx'))
    expect(values.filter(v => v.startsWith('./sections/')).sort()).toEqual(FIRST_PAINT.map(n => `./sections/${n}`))
    expect(lazy.sort()).toEqual(Object.keys(SECTION_LOADERS).map(n => `./sections/${n}`).sort())
  })

  test('each loader loads the section it is named after', async () => {
    const files = new Set(readdirSync(path.join(__dirname, 'sections')).map(f => f.replace(/\.tsx$/, '')))
    for (const [name, load] of Object.entries(SECTION_LOADERS)) {
      expect(files.has(name), name).toBe(true)
      expect(typeof (await load()), name).toBe('function')
    }
  })

  test('a section chunk that does not load shows Retry in its place, and Retry draws it', async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {})
    h.chunkFails = true
    render(<sections.CveLookupSection data={{ cveLookupEnabled: true } as never} updateField={vi.fn()} />)
    const retry = await screen.findByRole('button', { name: 'Retry' })
    expect(screen.getByRole('alert')).toHaveTextContent('Couldn’t load the CVE Lookup settings.')

    h.chunkFails = false
    fireEvent.click(retry)
    expect(await screen.findByText('CVE lookup true')).toBeInTheDocument()
  })
})
