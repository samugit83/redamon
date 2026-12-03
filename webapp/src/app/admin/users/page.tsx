'use client'

import { useCallback, useId, useState, type FormEvent } from 'react'
import Link from 'next/link'
import { useQueryClient } from '@tanstack/react-query'
import { useAuth } from '@/providers/AuthProvider'
import { useCan } from '@/hooks/useCan'
import { usePasswordPolicy } from '@/hooks/usePasswordPolicy'
import { useUsers } from '@/hooks/useUsers'
import { ForbiddenNotice, forbiddenPermission } from '@/components/auth/ForbiddenNotice'
import { LegacyAccessCard } from '@/components/admin/LegacyAccessCard'
import { WhatChangedCard } from '@/components/admin/WhatChangedCard'
import { InviteUserModal } from '@/components/admin/InviteUserModal'
import { RootTransferAction } from '@/components/admin/RootTransferAction'
import { fetchJson, toApiError } from '@/lib/apiError'
import type { DirectoryPage, DirectoryRow } from '@/lib/authz/userDirectory'
import { LastLogin, SetsCell, StatusCell, TypeBadge } from './UserFacts'
import { UserRowActions } from './UserRowActions'
import { ConsoleHeader } from '../ConsoleHeader'
import { replaceFilters, useAddressDraft, useAddressFilters } from '../consoleAddress'
import { adminKeys, pagesOf, useConsoleList } from '../consoleList'
import { directoryChanged, forgetAccount, rereadAccount } from './accountCache'
import { SECTION_ICONS } from '../consoleIcons'
import consoleStyles from '../admin.module.css'
import pageStyles from '@/app/settings/users/page.module.css'
import styles from './users.module.css'

interface Filters {
  q: string
  status: string
  type: string
  set: string
}

const FILTER_KEYS = ['q', 'status', 'type', 'set'] as const

function filtersFrom(params: URLSearchParams): Filters {
  return { q: params.get('q') ?? '', status: params.get('status') ?? '', type: params.get('type') ?? '', set: params.get('set') ?? '' }
}

function queryOf(f: Filters, cursor?: string | null, limit?: number | null): string {
  const qs = new URLSearchParams()
  for (const k of FILTER_KEYS) if (f[k].trim()) qs.set(k, f[k].trim())
  if (cursor) qs.set('cursor', cursor)
  if (limit) qs.set('limit', String(limit))
  return qs.toString()
}

/**
 * The admin console's users directory (step 6.2; GV-01, ID-27): every account with its type,
 * status, permission sets or admin profile, last sign-in and project counts, searched and filtered
 * (the filters live in the address, so `/admin/users?set=<id>` lists a set's holders), a page at a
 * time. Each row offers what the server says the signed-in person may do on that account. The
 * legacy access review and the update notes stay at the top, as on the Users page; the console
 * shows the denied state to anyone without users:read before this page renders.
 */
export default function AdminUsersPage() {
  const uid = useId()
  const { user: me } = useAuth()
  const canInvite = useCan('users:create')
  const policy = usePasswordPolicy(true)
  const filters = useAddressFilters(filtersFrom)
  const [search, setSearch] = useAddressDraft(filters.q, filters.q)
  const [inviting, setInviting] = useState(false)
  // A row action whose re-read of its account failed: said below the rows, which stay as they were.
  const [rowError, setRowError] = useState<string | null>(null)
  const queryClient = useQueryClient()

  const list = useConsoleList(adminKeys.users(), queryOf(filters), (cursor, signal) => fetchJson<DirectoryPage>(
    `/api/admin/users?${queryOf(filters, cursor)}`, { cache: 'no-store', signal },
    cursor ? 'Could not list more accounts' : 'Could not list the accounts',
  ))
  // A new filter's rows show only once read; until then the previous answer lends its set options.
  const shown = list.isPlaceholderData ? null : pagesOf(list.data, (p) => p.users)
  const setOptions = list.data?.pages.at(-1)?.setOptions ?? []
  const failure = list.error ? toApiError(list.error, 'Could not list the accounts') : null
  // A refused "Load more" is said below the rows; a refused list replaces them.
  const denied = failure && !list.isFetchNextPageError ? forbiddenPermission(failure) : null
  const moreError = failure && shown && (list.isFetchNextPageError || list.isRefetchError) ? failure.message : rowError

  function apply(next: Filters) {
    if (queryOf(next) === queryOf(filters)) return
    replaceFilters('/admin/users', queryOf(next))
  }

  function submitSearch(e: FormEvent) {
    e.preventDefault()
    if (search.trim() !== filters.q.trim()) apply({ ...filters, q: search })
  }

  const rowChanged = useCallback((id: string) => {
    setRowError(null)
    rereadAccount(queryClient, id).catch((err) => setRowError(toApiError(err, 'Could not read the account again').message))
  }, [queryClient])
  const rowDeleted = useCallback((id: string) => forgetAccount(queryClient, id), [queryClient])
  // A new account is a new row on page one: the loaded pages are read again, kept on screen meanwhile.
  const invited = () => {
    void queryClient.invalidateQueries({ queryKey: adminKeys.users() })
    directoryChanged(queryClient)
  }

  const filtered = FILTER_KEYS.some((k) => filters[k].trim() !== '')
  const confirmedRoot = me?.accountType === 'root' && me?.rbac?.root?.confirmed === true

  return (
    <div className={consoleStyles.page}>
      <ConsoleHeader
        icon={SECTION_ICONS.users}
        title="Users"
        wiki="adminUsers"
        lead="Every account on this instance: invitations, status, permission sets and sign-ins."
        actions={(confirmedRoot && me) || canInvite ? (
          <>
            {confirmedRoot && me && <RootTransfer selfId={me.id} />}
            {canInvite && (
              <button type="button" className="primaryButton" onClick={() => setInviting(true)}>Invite user</button>
            )}
          </>
        ) : undefined}
      />

      <WhatChangedCard />
      <LegacyAccessCard />

      <form className={styles.filters} onSubmit={submitSearch} role="search" aria-label="Find accounts">
        <div className={`${styles.filter} ${styles.search}`}>
          <label className={pageStyles.label} htmlFor={`${uid}-q`}>Name or email</label>
          <input
            id={`${uid}-q`}
            type="search"
            className={pageStyles.input}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            maxLength={200}
          />
        </div>
        <div className={styles.filter}>
          <label className={pageStyles.label} htmlFor={`${uid}-status`}>Status</label>
          <select id={`${uid}-status`} className={pageStyles.select} value={filters.status} onChange={(e) => apply({ ...filters, status: e.target.value })}>
            <option value="">Any status</option>
            <option value="active">Active</option>
            <option value="invited">Invited</option>
            <option value="disabled">Disabled</option>
          </select>
        </div>
        <div className={styles.filter}>
          <label className={pageStyles.label} htmlFor={`${uid}-type`}>Type</label>
          <select id={`${uid}-type`} className={pageStyles.select} value={filters.type} onChange={(e) => apply({ ...filters, type: e.target.value })}>
            <option value="">Any type</option>
            <option value="root">Root</option>
            <option value="admin">Admin</option>
            <option value="member">Member</option>
          </select>
        </div>
        <div className={styles.filter}>
          <label className={pageStyles.label} htmlFor={`${uid}-set`}>Set or profile</label>
          <select id={`${uid}-set`} className={pageStyles.select} value={filters.set} onChange={(e) => apply({ ...filters, set: e.target.value })}>
            <option value="">Any set</option>
            {filters.set && !setOptions.some((s) => s.id === filters.set) && <option value={filters.set}>{filters.set}</option>}
            <optgroup label="Member sets">
              {setOptions.filter((s) => s.kind === 'member').map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
            </optgroup>
            <optgroup label="Admin profiles">
              {setOptions.filter((s) => s.kind === 'admin').map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
            </optgroup>
          </select>
        </div>
        <button type="submit" className={pageStyles.actionButton}>Search</button>
        {filtered && (
          <button type="button" className={pageStyles.actionButton} onClick={() => { setSearch(''); apply({ q: '', status: '', type: '', set: '' }) }}>
            Clear filters
          </button>
        )}
      </form>

      {denied ? <ForbiddenNotice permission={denied} /> : !shown && (failure && !list.isFetching ? (
        <div className={pageStyles.errorState}>
          <div className={pageStyles.error} role="alert">{failure.message}</div>
          <button type="button" className={pageStyles.actionButton} onClick={() => void list.refetch()}>Retry</button>
        </div>
      ) : <p className={consoleStyles.state} role="status">Loading the accounts…</p>)}
      {shown && !denied && (
        shown.rows.length === 0 ? (
          <p className={consoleStyles.state}>{filtered ? 'No account matches these filters.' : 'No accounts yet.'}</p>
        ) : (
          <>
            <p className={styles.count} aria-live="polite">
              Showing {shown.rows.length} of {shown.last.total} account{shown.last.total === 1 ? '' : 's'}
            </p>
            <div className={styles.tableWrap}>
              <table className={pageStyles.table} aria-label="Accounts">
                <thead>
                  <tr>
                    <th scope="col" className={pageStyles.th}>Account</th>
                    <th scope="col" className={pageStyles.th}>Type</th>
                    <th scope="col" className={pageStyles.th}>Status</th>
                    <th scope="col" className={pageStyles.th}>Sets or profile</th>
                    <th scope="col" className={pageStyles.th}>Last sign-in</th>
                    <th scope="col" className={pageStyles.th}>Projects</th>
                    <th scope="col" className={pageStyles.th}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.rows.map((row) => (
                    <DirectoryRowView key={row.id} row={row} sharing={shown.last.sharing} policy={policy}
                      onChanged={rowChanged} onDeleted={rowDeleted} />
                  ))}
                </tbody>
              </table>
            </div>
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

      <InviteUserModal isOpen={inviting} onClose={() => setInviting(false)} onInvited={invited} selfId={me?.id} />
    </div>
  )
}

function DirectoryRowView({ row, sharing, policy, onChanged, onDeleted }: {
  row: DirectoryRow
  sharing: boolean
  policy: ReturnType<typeof usePasswordPolicy>
  onChanged: (id: string) => void
  onDeleted: (id: string) => void
}) {
  return (
    <tr className={pageStyles.tr}>
      <td className={pageStyles.td}>
        <span className={pageStyles.cellStack}>
          <Link href={`/admin/users/${encodeURIComponent(row.id)}`} className={styles.nameLink}>
            {row.name}
          </Link>
          <span className={pageStyles.email}>
            {row.email}
            {row.self && <span className={pageStyles.selfLabel}>(you)</span>}
          </span>
        </span>
      </td>
      <td className={pageStyles.td}><TypeBadge type={row.accountType} /></td>
      <td className={pageStyles.td}><StatusCell status={row.status} mustChange={row.mustChangePassword} /></td>
      <td className={pageStyles.td}><SetsCell row={row} /></td>
      <td className={pageStyles.td}><LastLogin at={row.lastLoginAt} /></td>
      <td className={pageStyles.td}>
        <span title="Projects owned">{row.projects.owned}</span>
        {sharing && <span className={styles.muted}> · {row.projects.shared ?? 0} shared</span>}
      </td>
      <td className={pageStyles.td}>
        <UserRowActions row={row} policy={policy} permissionsLink onChanged={() => onChanged(row.id)} onDeleted={() => onDeleted(row.id)} />
      </td>
    </tr>
  )
}

/**
 * "Transfer Root" for the confirmed Root (step 2.6), which the Users page offered on its own row:
 * its candidates are the admins who can sign in, read from the Users page's list.
 */
function RootTransfer({ selfId }: { selfId: string }) {
  const { data: users } = useUsers()
  if (!users) return null
  return <RootTransferAction selfId={selfId} users={users} className={pageStyles.actionButton} />
}

