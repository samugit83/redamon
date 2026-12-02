/**
 * The form's sections with their chunks loaded up front, for a test that opens a tab and reads it
 * at once. Each is memoized as the form's own (sliceMemo); only the fetch is gone. In a test file:
 *
 *   vi.mock('./formSections', async () => (await import('./formSections.testUtils')).eagerFormSections())
 */
import { vi } from 'vitest'
import { sliceMemo } from './sliceMemo'

export async function eagerFormSections(): Promise<Record<string, unknown>> {
  const actual = await vi.importActual<typeof import('./formSections')>('@/components/projects/ProjectForm/formSections')
  const eager: Record<string, unknown> = { ...actual }
  await Promise.all(Object.entries(actual.SECTION_LOADERS).map(async ([name, load]) => {
    eager[name] = sliceMemo((await load()) as Parameters<typeof sliceMemo>[0])
  }))
  return eager
}
