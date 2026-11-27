/**
 * The Logs tab's table (LOGS_MANAGEMENT §7.3, D5): newest first; a delete refused up front says why
 * in useRefusal('logs:delete')'s words, on the row and on the bulk button; an entry still being
 * written cannot be deleted; and the selection is exactly what the zip and the delete receive.
 *
 * Run: npx vitest run --no-file-parallelism src/app/graph/components/LogsView/LogsTable.test.tsx
 */
import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, cleanup, fireEvent, within } from '@testing-library/react'
import type { LogEntry } from '@/lib/logs/types'
import { entry } from './__testing__/logEntries'

const h = vi.hoisted(() => ({
  refusal: null as null | { kind: 'level' | 'permission'; permission: string; text: string },
  asked: [] as [string, string | null | undefined][],
}))
vi.mock('@/hooks/useRefusal', () => ({
  useRefusal: (permission: string, projectId?: string | null) => {
    h.asked.push([permission, projectId])
    return permission === 'logs:delete' ? h.refusal : null
  },
}))

import { LogsTable, STILL_RUNNING } from './LogsTable'

const OLD = entry({ group: 'recon', stem: '20261120T100000Z_run-old', startedAt: '2026-11-20T10:00:00Z', runId: 'run-old' })
const NEW = entry({ group: 'gvm', stem: '20261126T100000Z_0123456789abcdef', startedAt: '2026-11-26T10:00:00Z' })
const LIVE = entry({
  group: 'agent', stem: 'sess-live', title: 'Live chat', startedAt: '2026-11-25T10:00:00Z',
  inUse: true, status: 'running', finishedAt: null,
})
const NO_START = entry({ group: 'triage', stem: '20261101T000000Z_nostart', startedAt: null })

let onZip: ReturnType<typeof vi.fn<(ids: string[]) => void>>
let onDelete: ReturnType<typeof vi.fn<(entries: LogEntry[]) => void>>

function table(entries: LogEntry[]) {
  onZip = vi.fn<(ids: string[]) => void>()
  onDelete = vi.fn<(entries: LogEntry[]) => void>()
  render(
    <LogsTable projectId="p1" entries={entries} viewingId={null}
      onView={vi.fn()} onDownload={vi.fn()} onZip={onZip} onDelete={onDelete} />,
  )
}

const rowOf = (e: LogEntry) => document.querySelector(`tr[data-log-id="${e.id}"]`) as HTMLElement
const deleteButtonOf = (e: LogEntry) => within(rowOf(e)).getByRole('button', { name: /^Delete / })
const select = (e: LogEntry) => fireEvent.click(within(rowOf(e)).getByRole('checkbox'))
const bulkZip = () => screen.getByRole('button', { name: /Download selected/ })
const bulkDelete = () => screen.getByRole('button', { name: /Delete selected/ })

beforeEach(() => {
  h.refusal = null
  h.asked = []
})
afterEach(() => cleanup())

describe('LogsTable', () => {
  test('sorted by started, newest first, an entry with no start last, whatever order it is given', () => {
    table([OLD, NO_START, NEW, LIVE])
    const ids = [...document.querySelectorAll('tbody tr[data-log-id]')].map((r) => r.getAttribute('data-log-id'))
    expect(ids).toEqual([NEW.id, LIVE.id, OLD.id, NO_START.id])
  })

  test('a refused delete shows useRefusal(\'logs:delete\')\'s text on every row and on the bulk button', () => {
    h.refusal = { kind: 'level', permission: 'logs:delete', text: 'Read access, shared by Alice' }
    table([OLD, NEW])
    expect(h.asked).toContainEqual(['logs:delete', 'p1'])
    for (const e of [OLD, NEW]) {
      expect(deleteButtonOf(e)).toBeDisabled()
      expect(deleteButtonOf(e)).toHaveAttribute('title', 'Read access, shared by Alice')
    }
    select(OLD)
    expect(bulkDelete()).toBeDisabled()
    expect(bulkDelete()).toHaveAttribute('title', 'Read access, shared by Alice')
    // Reading is not refused: the zip of the same selection stays available.
    expect(bulkZip()).toBeEnabled()
  })

  test('an entry still being written cannot be deleted; the others can', () => {
    table([OLD, LIVE])
    expect(deleteButtonOf(LIVE)).toBeDisabled()
    expect(deleteButtonOf(LIVE)).toHaveAttribute('title', STILL_RUNNING)
    expect(deleteButtonOf(OLD)).toBeEnabled()
    fireEvent.click(deleteButtonOf(OLD))
    expect(onDelete).toHaveBeenCalledWith([OLD])
  })

  test('the selection feeds the zip and the delete, the delete leaving out what still runs', () => {
    table([OLD, NEW, LIVE])
    expect(bulkZip()).toBeDisabled()
    expect(bulkDelete()).toBeDisabled()
    select(OLD)
    select(LIVE)
    fireEvent.click(bulkZip())
    expect(onZip).toHaveBeenCalledWith([LIVE.id, OLD.id])
    fireEvent.click(bulkDelete())
    expect(onDelete).toHaveBeenCalledWith([OLD])
  })

  test('select-all takes every row shown; clicking it again clears them', () => {
    table([OLD, NEW])
    const all = screen.getByRole('checkbox', { name: 'Select every log shown' })
    fireEvent.click(all)
    fireEvent.click(bulkZip())
    expect(onZip).toHaveBeenLastCalledWith([NEW.id, OLD.id])
    fireEvent.click(all)
    expect(bulkZip()).toBeDisabled()
  })

  test('a selection made only of running entries offers no delete', () => {
    table([OLD, LIVE])
    select(LIVE)
    expect(bulkDelete()).toBeDisabled()
    expect(bulkDelete()).toHaveAttribute('title', 'Every selected log is still running')
  })
})
