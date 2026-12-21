/**
 * The agent's full-screen tab: its link, the split between the Workspace and the chat (each kept to
 * its minimum, saved in this browser), and the agent's graph writes told to the graph pages of the
 * same browser while the tab holds the session's socket.
 *
 * Run: npx vitest run src/app/graph/agent/agentTab.test.tsx
 */
import { describe, test, expect, vi, afterEach } from 'vitest'
import { renderHook, waitFor } from '@testing-library/react'
import { agentTabHref, parseAgentTabSession } from '../deepLinks'
import {
  AGENT_MIN_PX, DEFAULT_SPLIT, SPLITTER_PX, SPLIT_STORAGE_KEY, WORKSPACE_MIN_PX, WORKSPACE_STORAGE_KEY,
  announceAgentGraphWrite, readSplit, readWorkspaceShown, splitRatio, useAgentGraphWrites, workspaceWidth,
  writeSplit, writeWorkspaceShown,
} from './agentTab'

afterEach(() => {
  localStorage.clear()
  vi.restoreAllMocks()
})

describe('the tab\'s link', () => {
  test('names the project, and the session when there is one', () => {
    expect(agentTabHref('p1', 'session_abc')).toBe('/graph/agent?project=p1&session=session_abc')
    expect(agentTabHref('p1')).toBe('/graph/agent?project=p1')
    expect(agentTabHref('p1', null)).toBe('/graph/agent?project=p1')
  })

  test('a session id no socket would accept is left out, both ways', () => {
    expect(agentTabHref('p1', 'bad\nid')).toBe('/graph/agent?project=p1')
    expect(parseAgentTabSession(new URLSearchParams('project=p1&session=bad%0Aid'))).toBeNull()
    expect(parseAgentTabSession(new URLSearchParams('project=p1&session=session_abc'))).toBe('session_abc')
    expect(parseAgentTabSession(new URLSearchParams('project=p1'))).toBeNull()
  })
})

describe('the split', () => {
  const total = 1920
  const room = total - SPLITTER_PX

  test('the ratio of the room, kept between both minimums', () => {
    expect(workspaceWidth(0.5, total)).toBe(Math.round(room / 2))
    expect(workspaceWidth(0.01, total)).toBe(WORKSPACE_MIN_PX)
    expect(workspaceWidth(0.99, total)).toBe(room - AGENT_MIN_PX)
  })

  test('a window too narrow for both keeps the ratio', () => {
    expect(workspaceWidth(0.4, 600)).toBe(Math.round((600 - SPLITTER_PX) * 0.4))
  })

  test('width and ratio round-trip', () => {
    expect(splitRatio(workspaceWidth(0.38, total), total)).toBeCloseTo(0.38, 2)
  })

  test('saved in this browser; a missing or broken value is the default', () => {
    expect(readSplit()).toBe(DEFAULT_SPLIT)
    writeSplit(0.55)
    expect(readSplit()).toBeCloseTo(0.55)
    localStorage.setItem(SPLIT_STORAGE_KEY, 'NaN')
    expect(readSplit()).toBe(DEFAULT_SPLIT)
    localStorage.setItem(SPLIT_STORAGE_KEY, '3')
    expect(readSplit()).toBe(DEFAULT_SPLIT)
  })

  test('the Workspace shows unless it was hidden', () => {
    expect(readWorkspaceShown()).toBe(true)
    writeWorkspaceShown(false)
    expect(localStorage.getItem(WORKSPACE_STORAGE_KEY)).toBe('0')
    expect(readWorkspaceShown()).toBe(false)
    writeWorkspaceShown(true)
    expect(readWorkspaceShown()).toBe(true)
  })
})

describe('the agent\'s graph writes, from the tab to the graph page', () => {
  test('reach the page of the same project only', async () => {
    const onWrite = vi.fn()
    const onOther = vi.fn()
    renderHook(() => useAgentGraphWrites('p1', onWrite))
    renderHook(() => useAgentGraphWrites('p2', onOther))

    announceAgentGraphWrite('p1')

    await waitFor(() => expect(onWrite).toHaveBeenCalledOnce())
    await new Promise((r) => setTimeout(r, 20))
    expect(onOther).not.toHaveBeenCalled()
  })

  test('without a project nothing listens', async () => {
    const onWrite = vi.fn()
    renderHook(() => useAgentGraphWrites(null, onWrite))
    announceAgentGraphWrite('p1')
    await new Promise((r) => setTimeout(r, 20))
    expect(onWrite).not.toHaveBeenCalled()
  })
})

describe('the graph page listens', () => {
  test('a write told by a tab of its project refreshes it as one of its own drawer\'s', async () => {
    const { readFileSync } = await import('node:fs')
    const { join } = await import('node:path')
    const src = readFileSync(join(__dirname, '..', 'page.tsx'), 'utf8')
    expect(src).toContain('useAgentGraphWrites(projectId, refreshAfterAgentWrite)')
  })
})
