'use client'

import { useId, useState, type FormEvent } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { ForbiddenNotice, forbiddenPermission } from '@/components/auth/ForbiddenNotice'
import noticeStyles from '@/components/auth/ForbiddenNotice.module.css'
import { fetchJson, toApiError } from '@/lib/apiError'
import type { AdminShareRow, SharesOverview } from '@/lib/authz/adminShares'
import { useConsoleSections } from '../AdminConsole'
import { SharesTable } from './SharesTable'
import { ConsoleHeader } from '../ConsoleHeader'
import { replaceFilters, useAddressDraft, useAddressFilters } from '../consoleAddress'
import { adminKeys, pagesOf, useConsoleList } from '../consoleList'
import { dropShare } from './shareCache'
import { SECTION_ICONS } from '../consoleIcons'
import consoleStyles from '../admin.module.css'
import pageStyles from '@/app/settings/users/page.module.css'
import styles from '../projects/overview.module.css'

interface Filters {
  q: string
  project: string
  user: string
}

const FILTER_KEYS = ['q', 'project', 'user'] as const

function filtersFrom(params: URLSearchParams): Filters {
  return { q: params.get('q') ?? '', project: params.get('project') ?? '', user: params.get('user') ?? '' }
}

function queryOf(f: Filters, cursor?: string | null, limit?: number | null): string {
  const qs = new URLSearchParams()
  for (const k of FILTER_KEYS) if (f[k].trim()) qs.set(k, f[k].trim())
  if (cursor) qs.set('cursor', cursor)
  if (limit) qs.set('limit', String(limit))
  return qs.toString()
}

/**
 * The admin console's Shares section (step 6.4; GV-05, GV-20): every share between accounts with its
 * project, owner, level, toggles and expiry, searched and paged (`/admin/shares?project=<id>` or
 * `?user=<id>` narrows it), and Root's force-revoke. The console opens it only for users:read while
 * sharing is in force and Root's policy lets administrators see every share; the route checks the
 * same, so a policy changed meanwhile shows here as the hidden state.
 */
export default function AdminSharesPage() {
  const uid = useId()
  const usersOpen = useConsoleSections().some((s) => s.id === 'users')
  const filters = useAddressFilters(filtersFrom)
  const [search, setSearch] = useAddressDraft(filters.q, filters.q)
  const [notice, setNotice] = useState('')
  const queryClient = useQueryClient()

  const list = useConsoleList(adminKeys.shares(), queryOf(filters), (cursor, signal) => fetchJson<SharesOverview>(
    `/api/admin/shares?${queryOf(filters, cursor)}`, { cache: 'no-store', signal },
    cursor ? 'Could not list more shares' : 'Could not list the shares',
  ))
  const failure = list.error ? toApiError(list.error, 'Could not list the shares') : null
  const nextPageFailed = list.isFetchNextPageError
  const denied = failure && !nextPageFailed ? forbiddenPermission(failure) : null
  // Sharing went out of force, or Root's policy now hides others' shares, after the console read it.
  const hidden = !!failure && !nextPageFailed && (failure.code === 'shares_hidden' || failure.status === 404)
  const shown = list.isPlaceholderData || denied || hidden ? null : pagesOf(list.data, (p) => p.shares)
  const moreError = failure && shown && (nextPageFailed || list.isRefetchError) ? failure.message : null

  function apply(next: Filters) {
    replaceFilters('/admin/shares', queryOf(next))
  }

  function submitSearch(e: FormEvent) {
    e.preventDefault()
    if (search.trim() !== filters.q.trim()) apply({ ...filters, q: search })
  }

  const filtered = FILTER_KEYS.some((k) => filters[k].trim() !== '')
  const narrowed = filters.project || filters.user

  // In place: every page "Load more" reached stays, with the scroll position.
  function revoked(s: AdminShareRow, socketsClosed: boolean) {
    setNotice(`Revoked ${s.collaborator.name}'s share of ${s.project.name}.${socketsClosed ? '' : ' The agent did not confirm closing their open sessions on it.'}`)
    dropShare(queryClient, s)
  }

  return (
    <div className={consoleStyles.page}>
      <ConsoleHeader
        icon={SECTION_ICONS.shares}
        title="Shares"
        lead="Every share between accounts on this instance. Expired shares give nothing and are removed by the next sweep."
      />

      <form className={styles.filters} onSubmit={submitSearch} role="search" aria-label="Find shares">
        <div className={styles.filter}>
          <label className={pageStyles.label} htmlFor={`${uid}-q`}>Project, owner or person</label>
          <input id={`${uid}-q`} type="search" className={pageStyles.input} value={search} onChange={(e) => setSearch(e.target.value)} maxLength={200} />
        </div>
        <button type="submit" className={pageStyles.actionButton}>Search</button>
        {filtered && (
          <button type="button" className={pageStyles.actionButton} onClick={() => { setSearch(''); apply({ q: '', project: '', user: '' }) }}>
            Clear filters
          </button>
        )}
      </form>
      {narrowed && <p className={styles.filterTag}>{filters.project ? "Showing one project's shares only." : "Showing one account's shares only."}</p>}
      {notice && <p className={styles.notice} role="status">{notice}</p>}

      {denied && <ForbiddenNotice permission={denied} />}
      {hidden && (
        <div role="alert" className={noticeStyles.notice}>
          <p className={noticeStyles.title}>Shares are not listed here now.</p>
          <p className={noticeStyles.body}>
            This section lists every share only while sharing is in force and Root&apos;s sharing policy lets administrators see every share.
          </p>
        </div>
      )}
      {!denied && !hidden && !shown && (failure && !list.isFetching ? (
        <div className={pageStyles.errorState}>
          <div className={pageStyles.error} role="alert">{failure.message}</div>
          <button type="button" className={pageStyles.actionButton} onClick={() => void list.refetch()}>Retry</button>
        </div>
      ) : <p className={consoleStyles.state} role="status">Loading the shares…</p>)}
      {shown && (
        shown.rows.length === 0 ? (
          <p className={consoleStyles.state}>{filtered ? 'No share matches these filters.' : 'No project is shared yet.'}</p>
        ) : (
          <>
            <p className={styles.count} aria-live="polite">
              Showing {shown.rows.length} of {shown.last.total} share{shown.last.total === 1 ? '' : 's'}
            </p>
            <SharesTable shares={shown.rows} canRevoke={shown.last.actions.revoke} linkUsers={usersOpen} caption="Shares" onRevoked={revoked} />
            {list.hasNextPage && (
              <div className={styles.more}>
                <button type="button" className={pageStyles.actionButton} onClick={() => void list.fetchNextPage()} disabled={list.isFetchingNextPage}>
                  {list.isFetchingNextPage ? 'Loading…' : 'Load more'}
                </button>
              </div>
            )}
            {moreError && <div className={pageStyles.error} role="alert">{moreError}</div>}
          </>
        )
      )}
    </div>
  )
}
