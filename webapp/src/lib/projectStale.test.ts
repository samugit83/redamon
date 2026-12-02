/**
 * Same-tab writes whose effect lands on project rows on the server, by a writer that does not hold the
 * rows (W1 review, finding 1), mark the open project's summary stale: ProjectProvider then reads it
 * again at the next navigation, or at once when the writer names the project held
 * (ProjectProvider.writes.test.tsx covers the provider side).
 *
 * Run: npx vitest run --no-file-parallelism src/lib/projectStale.test.ts
 *
 * @vitest-environment node
 */
import { describe, test, expect, vi } from 'vitest'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { markProjectsStale, onProjectsStale } from './projectStale'

describe('the stale mark', () => {
  test('every listener hears it, with the project named or null; an unsubscribed one does not', () => {
    const a = vi.fn()
    const b = vi.fn()
    const offA = onProjectsStale(a)
    const offB = onProjectsStale(b)
    markProjectsStale()
    markProjectsStale('p1')
    offA()
    markProjectsStale('')
    expect(a.mock.calls).toEqual([[null], ['p1']])
    expect(b.mock.calls).toEqual([[null], ['p1'], [null]])
    offB()
  })
})

/**
 * The browser call sites of the writers the review named, each with the request it sends: the file
 * marks the summary stale. A new writer of that kind joins this list.
 */
const WRITERS: Array<{ file: string; sends: string; why: string }> = [
  { file: 'app/settings/page.tsx', sends: '/llm-providers/${providerId}`, { method: \'DELETE\' }', why: 'an LLM provider delete clears jevProviderId' },
  { file: 'components/settings/AgentSkillsTab.tsx', sends: '/attack-skills/${skill.id}`, { method: \'DELETE\' }', why: 'a skill delete strips its toggle from every project' },
  { file: 'components/plugins/review/overridesClient.ts', sends: '/attack-skills/${encodeURIComponent(skillId)}`, { method: \'DELETE\' }', why: 'a skill delete from the versions screen' },
  { file: 'components/plugins/review/overridesClient.ts', sends: '${base(changeSetId)}/approve`', why: 'a proposal saved as a skill and turned on in a project' },
  { file: 'components/userSkills/SkillUploadReviewModal.tsx', sends: '/attack-skills/batch`', why: 'an upload that turns the new skills on in a project' },
  { file: 'components/projects/ProjectForm/UserPresetDrawer.tsx', sends: '/api/presets/${preset.id}?userId=${userId}`, { method: \'DELETE\' }', why: 'a preset delete clears its badge' },
  { file: 'components/projects/ProjectForm/ReconPresetModal.tsx', sends: '/api/presets/${preset.id}?userId=${userId}`', why: 'a preset delete clears its badge' },
  { file: 'app/graph/components/VersionManager/VersionManager.tsx', sends: '/versions/${v.id}/activate`', why: 'an activation moves the row version' },
]

describe('the browser writers mark the summary stale', () => {
  test.each(WRITERS)('$file: $why', ({ file, sends }) => {
    const source = readFileSync(join(__dirname, '..', file), 'utf8')
    expect(source).toContain(sends)
    expect(source).toMatch(/markProjectsStale\(/)
  })
})
