/**
 * Every route a header or project link opens has a loading.tsx (P1-4, G-1): with no boundary a
 * click on a force-dynamic route shows nothing until the server answers, and a prefetch has
 * nothing to cache. A boundary is a skeleton only: it reads no data and asks the server nothing,
 * and the admin and plugin ones stay below the server checks that decide who may open them.
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { existsSync, readFileSync } from 'node:fs'
import path from 'node:path'
import { render, screen, cleanup } from '@testing-library/react'
import type { ComponentType } from 'react'

let mockPathname = '/'
vi.mock('next/navigation', () => ({ usePathname: () => mockPathname }))

import RootLoading from './loading'
import GraphLoading from './graph/loading'
import ProjectsLoading from './projects/loading'
import ProjectSettingsLoading from './projects/[id]/settings/loading'
import InsightsLoading from './insights/loading'
import CypherFixLoading from './cypherfix/loading'
import TrafficLoading from './traffic/loading'
import ReportsLoading from './reports/loading'
import PluginsLoading from './plugins/loading'
import SettingsLoading from './settings/loading'
import AdminLoading from './admin/loading'
import AccountLoading from './account/loading'

const APP = __dirname

/** Segment (relative to src/app, '' for the root), the path it serves, and its boundary. */
const BOUNDARIES: Array<[string, string, ComponentType]> = [
  ['', '/', RootLoading],
  ['graph', '/graph', GraphLoading],
  ['projects', '/projects', ProjectsLoading],
  ['projects/[id]/settings', '/projects/p1/settings', ProjectSettingsLoading],
  ['insights', '/insights', InsightsLoading],
  ['cypherfix', '/cypherfix', CypherFixLoading],
  ['traffic', '/traffic', TrafficLoading],
  ['reports', '/reports', ReportsLoading],
  ['plugins', '/plugins', PluginsLoading],
  ['settings', '/settings', SettingsLoading],
  ['admin', '/admin/users', AdminLoading],
  ['account', '/account', AccountLoading],
]

const source = (segment: string) => readFileSync(path.join(APP, segment, 'loading.tsx'), 'utf8')

let fetchSpy: ReturnType<typeof vi.fn>

beforeEach(() => {
  fetchSpy = vi.fn()
  vi.stubGlobal('fetch', fetchSpy)
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('route loading boundaries', () => {
  test.each(BOUNDARIES)('%s has a loading.tsx with a default export', (segment) => {
    const file = path.join(APP, segment, 'loading.tsx')
    expect(existsSync(file)).toBe(true)
    expect(source(segment)).toMatch(/export default function \w+/)
  })

  test.each(BOUNDARIES)('%s: a skeleton that says it is loading and asks the server nothing', (_segment, pathname, Loading) => {
    mockPathname = pathname
    render(<Loading />)
    expect(screen.getByRole('status').textContent).toMatch(/^Loading .+…$/)
    expect(document.querySelector('[aria-busy="true"]')).not.toBeNull()
    expect(fetchSpy).not.toHaveBeenCalled()
  })

  // These two segments are where a server check decides who may open a page: admin/layout.tsx
  // (the governance switch) and the plugin page (pluginAllowedFor). Their boundary must not read
  // the session, a project, a plugin or the catalog.
  test.each(['admin', 'plugins'])('%s/loading.tsx imports only the skeleton kit, styles and the pathname', (segment) => {
    const imports = [...source(segment).matchAll(/^import .* from '([^']+)'$/gm)].map((m) => m[1])
    for (const from of imports) {
      expect(from).toMatch(/^(@\/components\/layout\/AppLayout\/RouteSkeleton|next\/navigation|\.\/[\w.]+\.module\.css)$/)
    }
    expect(source(segment)).not.toMatch(/\b(fetch|useQuery|useAuth|useOptionalAuth|useProject|useCan)\b/)
  })

  test('admin/layout.tsx still holds the governance check above the boundary', () => {
    const layout = readFileSync(path.join(APP, 'admin', 'layout.tsx'), 'utf8')
    expect(layout).toMatch(/if \(!rbacFlags\(\)\.governance\) notFound\(\)/)
  })

  test("the plugin page still decides on the server who may open it", () => {
    const page = readFileSync(path.join(APP, 'plugins', '[pluginId]', '[[...screen]]', 'page.tsx'), 'utf8')
    expect(page).toMatch(/pluginAllowedFor\(/)
    expect(page).toMatch(/notFound\(\)/)
    expect(existsSync(path.join(APP, 'plugins', '[pluginId]', 'layout.tsx'))).toBe(false)
  })
})

/**
 * A prefetch stops at the first loading.tsx on the way down, so a boundary also stands in for the
 * pages below it when they are opened from elsewhere: it draws the page being opened.
 */
describe('a boundary draws the page below it that is being opened', () => {
  test.each([
    ['projects', ProjectsLoading, '/projects', 'Loading the projects…'],
    ['projects', ProjectsLoading, '/projects/p1/settings', 'Loading the project settings…'],
    ['projects', ProjectsLoading, '/projects/new', 'Loading the project settings…'],
    ['projects', ProjectsLoading, '/projects/p1/activity', 'Loading the page…'],
    ['settings', SettingsLoading, '/settings', 'Loading the settings…'],
    ['settings', SettingsLoading, '/settings/users', 'Loading the users…'],
    ['plugins', PluginsLoading, '/plugins', 'Loading the plugins…'],
    ['plugins', PluginsLoading, '/plugins/echo/main', 'Loading the plugin…'],
  ] as const)('%s boundary on %s', (_segment, Loading, pathname, label) => {
    mockPathname = pathname
    render(<Loading />)
    expect(screen.getByRole('status').textContent).toBe(label)
  })
})
