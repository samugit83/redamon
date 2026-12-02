/**
 * A GitHub source the person's own token can fix offers the token field in place, never a link
 * out to Global Settings: in the Source panel, and inside a failed snapshot whose error is GitHub
 * auth_failed / not_found / rate_limited, beside a Refresh that retries with the saved token.
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { screen, cleanup, fireEvent, waitFor, within } from '@testing-library/react'
import { render } from '@/hooks/__testing__/queryRender'

vi.mock('@/providers/ProjectProvider', () => ({
  useProject: () => ({ userId: 'user-1' }),
  useOptionalProject: () => ({ userId: 'user-1' }),
}))
vi.mock('@/components/ui/AlertModal', () => ({
  useAlertModal: () => ({ confirm: vi.fn(), dangerConfirm: vi.fn(), alertError: vi.fn() }),
  useOptionalAlertModal: () => null,
}))

import { SourceCodeSection, githubTokenFix, type SnapshotView, type SourceCodeStatus } from './SourceCodeSection'

type FormData = React.ComponentProps<typeof SourceCodeSection>['data']

const GITHUB_SOURCE: SourceCodeStatus['source'] = {
  kind: 'github', sourceRef: { owner: 'acme', repo: 'shop', ref: '', subpath: '' }, excludes: [], label: 'acme/shop',
}

function failed(error: string): SnapshotView {
  return {
    id: 'snap-1', status: 'failed', briefStatus: 'none', commitSha: '', manifestSha256: '', label: 'acme/shop',
    kind: 'github', stats: null, error, briefModel: '', createdAt: new Date().toISOString(), pinnedBy: 0,
  }
}

/** The status route answers `status`; the settings route answers the stored token, masked. */
function serve(status: SourceCodeStatus, token = '••••••••abcd') {
  let stored = token
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input)
    if (url.includes('/source-code')) return new Response(JSON.stringify(status), { status: 200 })
    if (url.includes('/api/users/user-1/settings')) {
      if (init?.method === 'PUT') stored = '••••••••new1'
      return new Response(JSON.stringify({ githubAccessToken: stored }), { status: 200 })
    }
    return new Response(JSON.stringify({ entries: [] }), { status: 200 })
  })
  vi.stubGlobal('fetch', fetchMock)
  return fetchMock
}

function draw() {
  return render(<SourceCodeSection data={{ agentOpenaiModel: 'provider/model' } as FormData} projectId="proj-1" />)
}

const settingsLinks = () => within(screen.getByTestId('source-code-section'))
  .queryAllByRole('link').filter((a) => (a.getAttribute('href') ?? '').startsWith('/settings'))

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('githubTokenFix', () => {
  test('names a fix for the GitHub failures a token can solve, at every stage', () => {
    expect(githubTokenFix('GitHub: auth_failed')).toMatch(/refused your GitHub Access Token/)
    expect(githubTokenFix('GitHub download: rate_limited')).toMatch(/hourly limit/)
    expect(githubTokenFix('GitHub archive: auth_failed')).toMatch(/refused/)
    expect(githubTokenFix('GitHub: not_found')).toMatch(/private/)
  })

  test('says nothing for a failure no token fixes', () => {
    expect(githubTokenFix('GitHub: ref_not_found')).toBeNull()
    expect(githubTokenFix('GitHub archive: too_large')).toBeNull()
    expect(githubTokenFix("No folder 'app' in the workspace.")).toBeNull()
    expect(githubTokenFix('')).toBeNull()
  })
})

describe('SourceCodeSection GitHub token field', () => {
  test('a snapshot GitHub refused the token for carries the token field, once on the page, and no settings link', async () => {
    serve({ enabled: true, source: GITHUB_SOURCE, current: null, latest: failed('GitHub: auth_failed'), older: [] })
    draw()

    const fix = await screen.findByTestId('sc-token-fix')
    expect(fix).toHaveTextContent('GitHub refused your GitHub Access Token')
    expect(fix).toHaveTextContent('then press Refresh')
    expect(within(fix).getByLabelText('GitHub Access Token')).toBeInTheDocument()
    expect(screen.getAllByLabelText('GitHub Access Token')).toHaveLength(1)
    expect(screen.queryByTestId('sc-token')).toBeNull()
    expect(settingsLinks()).toHaveLength(0)
    // The raw error stays, for the person who reports it.
    expect(within(screen.getByTestId('sc-latest')).getByText('GitHub: auth_failed')).toBeInTheDocument()
  })

  test('a token saved in the failed card writes the GitHub Access Token, and Refresh retries the download', async () => {
    const fetchMock = serve({ enabled: true, source: GITHUB_SOURCE, current: null, latest: failed('GitHub: auth_failed'), older: [] })
    draw()

    const fix = await screen.findByTestId('sc-token-fix')
    fireEvent.change(within(fix).getByLabelText('GitHub Access Token'), { target: { value: 'ghp_new' } })
    fireEvent.click(within(fix).getByRole('button', { name: 'Replace' }))
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith('/api/users/user-1/settings',
      expect.objectContaining({ method: 'PUT', body: JSON.stringify({ githubAccessToken: 'ghp_new' }) })))
    expect(await within(fix).findByText('Saved to Global Settings.')).toBeInTheDocument()

    fireEvent.click(screen.getByTestId('sc-token-fix-refresh'))
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith('/api/projects/proj-1/source-code/refresh', { method: 'POST' }))
  })

  test('a failure no token fixes shows the error alone, and the Source panel keeps the field', async () => {
    serve({ enabled: true, source: GITHUB_SOURCE, current: null, latest: failed('GitHub: ref_not_found'), older: [] })
    draw()

    expect(await screen.findByTestId('sc-latest')).toHaveTextContent('GitHub: ref_not_found')
    expect(screen.queryByTestId('sc-token-fix')).toBeNull()
    expect(within(screen.getByTestId('sc-token')).getByLabelText('GitHub Access Token')).toBeInTheDocument()
  })

  test('with no token stored the Source panel field says Optional, and saving it turns it Set', async () => {
    serve({ enabled: true, source: GITHUB_SOURCE, current: null, latest: null, older: [] }, '')
    draw()

    const panel = await screen.findByTestId('sc-token')
    expect(within(panel).getByText('Optional')).toBeInTheDocument()
    expect(panel).toHaveTextContent('a private one needs it')
    fireEvent.change(within(panel).getByLabelText('GitHub Access Token'), { target: { value: 'ghp_new' } })
    fireEvent.click(within(panel).getByRole('button', { name: 'Save' }))
    expect(await within(panel).findByText('Set')).toBeInTheDocument()
    expect(settingsLinks()).toHaveLength(0)
  })
})
